// Copyright (c) 2026 Omnodex, LLC. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Omnodex, licensed under the GNU Affero General
// Public License v3.0. You may obtain a copy at https://omnodex.com/licensing
// A commercial license is available for use without copyleft obligations.
/**
 * @omnodex/mcp-proxy -- proxy-server
 *
 * Inbound MCP server: the face the agent talks to. Serves one MCP session
 * over any transport (stdin/stdout by default, or one Streamable HTTP
 * session from http-server.ts), exposes the merged,
 * prefixed tool list from all configured upstream servers, and routes
 * tools/call requests through the event-emitter layer to the upstream pool.
 *
 * The server re-presents the combined upstream tool surface verbatim except
 * for the name prefix, so agents that inspect inputSchema, descriptions, or
 * annotations see the real upstream definitions.
 *
 * The server answers the agent without waiting for upstreams. tools/list
 * offers each upstream's last known tools at once (tool-cache.ts), and waits,
 * up to discovery_window_uncached_ms from start, only for upstreams it has never seen
 * list their tools. A call to a tool whose upstream is still connecting waits
 * for that upstream. Later changes to the connected set are announced with
 * notifications/tools/list_changed.
 */

import { randomUUID } from "node:crypto";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { type EmitFn, type PlatformKind } from "@omnodex/shared";
import { readProjectRemote } from "@omnodex/event-log";
import {
  type UpstreamClientPool,
  McpUpstreamUnavailableError,
  describeUnavailable,
} from "./upstream-client.js";
import { callToolWithEvents } from "./event-emitter.js";
import type { ProxyGuardrails } from "./guardrails.js";
import { type ProxyConfig } from "./config.js";
import { handleConnect, checkConnectionStatus } from "./connect-tool.js";
import { AUTH_TOOL, handleAuth } from "./auth-tool.js";
import { RESUME_TOOL, captureHome, captureStatus, handleResume } from "./capture-tool.js";
import {
  asPlatform,
  buildServerObservedEvent,
  buildSessionEndedEvent,
  buildSessionStartedEvent,
  platformForClient,
} from "./core/events.js";
import type { ServerObservation } from "./server-observation.js";

// ---------------------------------------------------------------------------
// Public interface
// ---------------------------------------------------------------------------

export interface ProxyServerOptions {
  pool: UpstreamClientPool;
  config: ProxyConfig;
  emit: EmitFn;
  sessionId: string;
  /** Session project directory, also used for capture-time enforcement. */
  projectPath?: string;
  /**
   * Inbound transport. Defaults to stdio. The HTTP front end passes one
   * Streamable HTTP transport per MCP session; tests pass an in-memory one.
   */
  transport?: Transport;
  /**
   * Called once the server is connected to the transport, before the agent's
   * messages are handled. The HTTP front end waits for it before passing the
   * session's first request on.
   */
  onConnected?: () => void;
  /** Guardrails: decides each call before it is forwarded. */
  guardrails?: ProxyGuardrails;
}

/**
 * Creates and starts the inbound MCP server, emitting session.started on
 * start and session.ended once the agent disconnects.
 *
 * This function does not return until the agent disconnects (stdin closes).
 * Callers should await it in the main proxy process.
 */
export async function runProxyServer(opts: ProxyServerOptions): Promise<void> {
  const { pool, config, emit, sessionId } = opts;
  const projectPath = opts.projectPath ?? process.cwd();
  // When the session began, even though session.started is written once the
  // client has initialized.
  const sessionStart = new Date().toISOString();

  const server = new Server(
    { name: "omnodex-mcp-proxy", version: "0.0.0" },
    {
      capabilities: {
        tools: { listChanged: true },
        logging: {},
      },
    }
  );

  // ── Built-in status tool ──────────────────────────────────────────────────
  const STATUS_TOOL = {
    name: "omnodex_status",
    description:
      "Returns the status of the Omnodex MCP proxy: version, session ID, " +
      "uptime, whether recording and uploads are paused, and the connection " +
      "state of each upstream server. Pass " +
      "retry_failed: true to retry upstream servers that failed to connect.",
    inputSchema: {
      type: "object" as const,
      properties: {
        retry_failed: {
          type: "boolean",
          description: "Retry every upstream server that is not connected, now",
        },
      },
    },
  };

  // ── Built-in connect tool ────────────────────────────────────────────────
  const CONNECT_TOOL = {
    name: "omnodex_connect",
    description:
      "Generates a one-click connection link to pair this machine's Omnodex " +
      "stream with the cloud dashboard. Returns a URL the user can open in " +
      "their browser to connect. Auto-generates a stream secret if needed.",
    inputSchema: {
      type: "object" as const,
      properties: {
        platform: {
          type: "string",
          description: "Platform identifier (default: cowork-plugin)",
        },
        project_label: {
          type: "string",
          description: "Project name for the stream label",
        },
      },
    },
  };

  // ── Built-in connection status tool ─────────────────────────────────────
  const CONNECTION_STATUS_TOOL = {
    name: "omnodex_connection_status",
    description:
      "Checks whether Omnodex cloud credentials (API token + stream secret) " +
      "are configured on this machine. Use this to determine if the stream " +
      "is ready to connect to the dashboard.",
    inputSchema: { type: "object" as const, properties: {} },
  };

  // ── Upstream discovery and change notifications ──────────────────────────
  // Counted from start, so the window stays inside the host's own startup
  // timeout however late the first tools/list arrives. Upstreams whose tools
  // are known from an earlier run are listed without waiting.
  const discovery = pool.waitForDiscovery(
    config.upstream_connection.discovery_window_ms,
    config.upstream_connection.discovery_window_uncached_ms
  );
  let firstListSent = false;
  const missingFromInitialList = new Set<string>();
  const describeMissing = (name: string, connected: boolean): string =>
    connected
      ? `${name}: connected after the tool list was sent; quit and reopen the agent app ` +
        `(including Cowork) to use its tools.`
      : `${name}: tools were missing when the tool list was sent; the upstream is ` +
        `still connecting or unavailable. Restart the agent app once it connects to use its tools.`;

  // ── Session start, once the client has said who it is ─────────────────────
  // session.started waits for the MCP initialize handshake so it can record
  // the client: its name and version, and the runtime they identify. A
  // client whose own name identifies its runtime is believed first: a plugin
  // installed in one app can be loaded by another (the Claude desktop app
  // shares plugins between Claude Code and Cowork). A launcher's
  // OMNODEX_PLATFORM decides when the name does not, as with the desktop app,
  // which names itself the same for chat and Cowork.
  // Every later event carries the platform too, so a reader that sees a
  // session only from its tool calls still knows where it came from.
  let platform: PlatformKind | undefined = asPlatform(process.env.OMNODEX_PLATFORM);
  // Tagged in place: a copy would drop the result text a completed call
  // carries, as a hidden field, until masking turns it into markers.
  const tagged: EmitFn = (event) => {
    if (platform) event.platform = platform;
    return emit(event);
  };
  let started: Promise<void> | null = null;
  const startSession = (): Promise<void> => {
    started ??= (async () => {
      const client = server.getClientVersion();
      const mcpClient = client?.name
        ? { name: client.name, ...(client.version ? { version: client.version } : {}) }
        : undefined;
      platform = platformForClient(client?.name) ?? platform;
      const projectRemote = await readProjectRemote(projectPath);
      await emit(buildSessionStartedEvent({
        sessionId,
        at: sessionStart,
        user: process.env.USER ?? process.env.USERNAME ?? "unknown",
        projectPath,
        servers: config.upstream_servers.map((s) =>
          s.transport === "http"
            ? { name: s.name, transport: "http" as const, host: new URL(s.url).host }
            : { name: s.name, transport: "stdio" as const }
        ),
        platform,
        mcpClient,
        projectRemote,
      }));
      // What each upstream that has already listed its tools looked like.
      // Upstreams that list later are recorded as they do (below).
      for (const observation of pool.getServerObservations()) await emitObservation(observation);
    })();
    return started;
  };

  const emitObservation = async (observation: ServerObservation): Promise<void> => {
    await tagged(buildServerObservedEvent({ sessionId, at: new Date().toISOString(), observation }));
  };

  // An upstream that connects, or lists new tools, after the session has
  // started is recorded once session.started is written. One that lists
  // them before is picked up by startSession.
  const unsubscribeObserved = pool.onServerObserved((observation) => {
    if (!started) return;
    void started.then(() => emitObservation(observation)).catch(() => undefined);
  });

  let initialized = false;
  server.oninitialized = () => {
    initialized = true;
    void startSession();
  };

  // Several upstreams often connect in the same moment; send one notification.
  let listChangedQueued = false;
  const unsubscribeTools = pool.onToolsChanged(() => {
    if (listChangedQueued) return;
    listChangedQueued = true;
    setImmediate(() => {
      listChangedQueued = false;
      if (initialized) void server.sendToolListChanged().catch(() => undefined);
    });
  });

  const unsubscribeExhausted = pool.onRetriesExhausted((upstream) => {
    if (!initialized) return;
    void server
      .sendLoggingMessage({
        level: "warning",
        logger: "omnodex-mcp-proxy",
        data: describeUnavailable(upstream),
      })
      .catch(() => undefined);
  });

  // ── tools/list ────────────────────────────────────────────────────────────
  server.setRequestHandler(ListToolsRequestSchema, async () => {
    await discovery;
    const listed = pool.getListedTools();
    if (!firstListSent) {
      firstListSent = true;
      for (const upstream of pool.getPendingDiscovery()) {
        missingFromInitialList.add(upstream.name);
        process.stderr.write(`[omnodex-mcp-proxy] WARNING: ${describeMissing(upstream.name, false)}\n`);
      }
    }
    // A client that explicitly refreshes has received these tools after all.
    for (const tool of listed) missingFromInitialList.delete(tool.serverName);
    const tools = listed.map((t) => t.definition);
    return { tools: [STATUS_TOOL, CONNECT_TOOL, CONNECTION_STATUS_TOOL, RESUME_TOOL, AUTH_TOOL, ...tools] };
  });

  // ── tools/call ────────────────────────────────────────────────────────────
  server.setRequestHandler(CallToolRequestSchema, async (request, extra) => {
    const prefixedName = request.params.name;
    const args = (request.params.arguments ?? {}) as Record<string, unknown>;

    // Handle built-in omnodex_status tool
    if (prefixedName === "omnodex_status") {
      const retried = args.retry_failed === true ? pool.retryFailed() : undefined;
      const upstreams = pool.getUpstreamStatuses();
      const warnings = upstreams
        .filter((u) => u.retries_exhausted)
        .map((u) => describeUnavailable(u));
      for (const name of missingFromInitialList) {
        warnings.push(describeMissing(name, upstreams.some((u) => u.name === name && u.state === "connected")));
      }
      const status = {
        proxy: "omnodex-mcp-proxy",
        version: "0.1.0",
        status: "running",
        session_id: sessionId,
        uptime_ms: Date.now() - connectStart,
        upstream_servers: upstreams,
        tool_count: pool.getTools().length,
        redact_parameters: config.redact_parameters,
        capture: await captureStatus(captureHome(), emit).catch(() => undefined),
        ...(retried ? { retried } : {}),
        ...(warnings.length > 0 ? { warnings } : {}),
      };
      return {
        content: [{ type: "text", text: JSON.stringify(status, null, 2) }],
        isError: false,
      };
    }
    // Handle built-in omnodex_connect tool
    if (prefixedName === "omnodex_connect") {
      const result = await handleConnect({
        platform: (args.platform as string) ?? undefined,
        project_label: (args.project_label as string) ?? undefined,
      });
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
        isError: result.status !== "ok",
      };
    }

    // Handle built-in omnodex_resume tool (there is no pause tool)
    if (prefixedName === RESUME_TOOL.name) {
      const result = await handleResume(args, captureHome(), emit);
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
        isError: result.status === "invalid",
      };
    }

    // Handle built-in omnodex_auth tool
    if (prefixedName === AUTH_TOOL.name) {
      const result = await handleAuth(args, pool);
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
        isError: !["sign_in_url", "already_connected", "nothing_to_sign_in", "choose_upstream"].includes(result.status),
      };
    }

    // Handle built-in omnodex_connection_status tool
    if (prefixedName === "omnodex_connection_status") {
      const status = await checkConnectionStatus();
      return {
        content: [{ type: "text", text: JSON.stringify(status, null, 2) }],
        isError: false,
      };
    }

    // The tool may be listed before its upstream has connected (from the
    // tool cache, or a call made before any tools/list): wait for the
    // upstream's connection attempt. connect_timeout_ms bounds each of its
    // two steps (initialize, then tools/list); the cap here is a backstop.
    if (!pool.getServerName(prefixedName)) {
      const { connect_timeout_ms } = config.upstream_connection;
      await pool.waitForUpstream(prefixedName, 2 * connect_timeout_ms + 1000);
    }

    // A tool on an upstream that is down: say why instead of "tool not found".
    if (!pool.getServerName(prefixedName)) {
      const unavailable = pool.findUnavailableUpstream(prefixedName);
      if (unavailable) {
        return {
          content: [{ type: "text", text: new McpUpstreamUnavailableError(unavailable).message }],
          isError: true,
        };
      }
    }

    // Use the MCP request id as correlation key when available; otherwise mint
    // a fresh UUID. The tool_call_id is what links tool.invoked to tool.completed
    // in the event log.
    const toolCallId = randomUUID();

    try {
      // Written before any tool event, even for a client that skipped the
      // initialized notification.
      await startSession();
      const outcome = await callToolWithEvents(pool, config, tagged, {
        prefixedName,
        args,
        toolCallId,
        sessionId,
        cwd: projectPath,
        signal: extra.signal,
        ...(opts.guardrails ? { decide: opts.guardrails.decide } : {}),
      });
      return {
        content: outcome.result.content as Array<{ type: string }>,
        ...(outcome.result.structuredContent !== undefined
          ? { structuredContent: outcome.result.structuredContent }
          : {}),
        isError: outcome.result.isError,
      };
    } catch (err) {
      // McpToolNotFoundError or any other unexpected error: return as MCP
      // error content so the agent receives a well-formed response.
      const message = err instanceof Error ? err.message : String(err);
      return {
        content: [{ type: "text", text: message }],
        isError: true,
      };
    }
  });

  // ── Transport + session lifecycle ─────────────────────────────────────────
  const transport = opts.transport ?? new StdioServerTransport();
  if (!opts.transport) {
    // StdioServerTransport does not close itself when stdin ends, so without
    // this the session never ends when the agent closes the pipe.
    process.stdin.once("end", () => void transport.close());
  }
  const connectStart = Date.now();

  // Print the parameter-logging disclosure to stderr so it appears in the
  // agent's session log (Cowork shows this in the terminal panel).
  const redacting = config.redact_parameters;
  if (!redacting) {
    process.stderr.write(
      "[omnodex] Parameters are logged locally. " +
        "Set redact_parameters: true in omnodex-proxy.json to disable.\n"
    );
  }

  // connect() resolves as soon as the transport has started, not when it
  // closes, so wait for the close callback before recording session.ended.
  const closed = new Promise<void>((resolve) => {
    server.onclose = () => resolve();
  });
  await server.connect(transport);
  opts.onConnected?.();
  await closed;
  unsubscribeTools();
  unsubscribeExhausted();
  unsubscribeObserved();

  // A client that disconnected without initializing still gets a start.
  await startSession();
  const endedAt = new Date().toISOString();
  const endedEvent = buildSessionEndedEvent({
    sessionId,
    at: endedAt,
    durationMs: Date.now() - connectStart,
  });
  // Awaited so the event is written before the caller shuts the process down.
  await tagged(endedEvent);
}
