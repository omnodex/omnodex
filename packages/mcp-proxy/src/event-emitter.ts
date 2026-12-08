// Copyright (c) 2026 Omnodex, LLC. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Omnodex, licensed under the GNU Affero General
// Public License v3.0. You may obtain a copy at https://omnodex.com/licensing
// A commercial license is available for use without copyleft obligations.
/**
 * @omnodex/mcp-proxy -- event-emitter
 *
 * Wraps upstream tool calls with TraceEvent generation. Emits tool.invoked
 * before forwarding the call and tool.completed (with timing and status)
 * after the upstream responds. Respects the redact_parameters flag.
 *
 * This is deliberately a thin layer -- it delegates the actual upstream call
 * to UpstreamClientPool and the actual event write to the EmitFn from
 * @omnodex/shared. No buffering, no retry logic.
 */

import { type EmitFn, type ToolInvokedEvent } from "@omnodex/shared";
import type { ProxyDecision } from "./guardrails.js";
import {
  type UpstreamClientPool,
  type UpstreamCallResult,
  McpToolNotFoundError,
} from "./upstream-client.js";
import { type ProxyConfig, shouldRedactParams } from "./config.js";
import { buildToolCompletedEvent, buildToolInvokedEvent } from "./core/events.js";
import { attachOutputScan } from "@omnodex/analyzer/capture";

// ---------------------------------------------------------------------------
// Public interface
// ---------------------------------------------------------------------------

export interface CallToolOptions {
  /** Prefixed tool name as seen by the agent, e.g. "filesystem__read_file" */
  prefixedName: string;
  /** Raw arguments from the agent's tools/call request */
  args: Record<string, unknown>;
  /** Identifies this call in the event log and for correlation */
  toolCallId: string;
  /** Session the call belongs to */
  sessionId: string;
  /** The session's project directory, for project-scoped policy evaluation. */
  cwd?: string;
  /** Aborts the upstream call when the agent cancels its request. */
  signal?: AbortSignal;
  /**
   * Guardrails: decides the call before it is forwarded. Given the call as
   * logged and the same call with nothing redacted.
   */
  decide?: (full: ToolInvokedEvent, logged: ToolInvokedEvent) => Promise<ProxyDecision>;
}

export interface CallToolOutcome {
  result: UpstreamCallResult;
  /** Duration of the upstream round-trip in milliseconds */
  durationMs: number;
}

/**
 * Calls an upstream tool via the pool, emitting tool.invoked and
 * tool.completed TraceEvents around the call.
 *
 * The returned outcome contains the raw upstream result so proxy-server.ts
 * can forward it verbatim to the agent.
 *
 * Never throws for upstream errors: if the upstream call fails, the error is
 * captured in the tool.completed event and the outcome has isError: true.
 * McpToolNotFoundError re-throws immediately (before tool.invoked) because
 * there is no upstream call to wrap.
 */
export async function callToolWithEvents(
  pool: UpstreamClientPool,
  config: ProxyConfig,
  emit: EmitFn,
  opts: CallToolOptions
): Promise<CallToolOutcome> {
  const { prefixedName, args, toolCallId, sessionId, signal, decide } = opts;

  const serverName = pool.getServerName(prefixedName);
  // Resolve before emitting -- if the tool doesn't exist we bail early.
  if (!serverName) {
    throw new McpToolNotFoundError(
      prefixedName,
      pool.getTools().map((t) => t.prefixedName)
    );
  }

  // Determine whether to redact parameters for this upstream server.
  const server = config.upstream_servers.find((s) => s.name === serverName);
  const redact = server ? shouldRedactParams(server, config) : config.redact_parameters;

  const now = () => new Date().toISOString();
  const invokedAt = now();

  // Emit tool.invoked (fire-and-forget, non-blocking).
  const invokedEvent = buildToolInvokedEvent({
    sessionId,
    toolCallId,
    at: invokedAt,
    // The unshortened name, so events match across platform name limits.
    toolName: pool.getFullToolName(prefixedName) ?? prefixedName,
    mcpServer: serverName,
    args,
    redact,
  });
  if (opts.cwd !== undefined) invokedEvent.cwd = opts.cwd;
  // Guardrails decide before anything is forwarded or written.
  const fullEvent = redact
    ? buildToolInvokedEvent({ sessionId, toolCallId, at: invokedAt, toolName: invokedEvent.tool_name, mcpServer: serverName, args, redact: false })
    : invokedEvent;
  if (opts.cwd !== undefined) fullEvent.cwd = opts.cwd;
  const decision = decide ? await decide(fullEvent, invokedEvent) : undefined;

  // Emit tool.invoked (fire-and-forget, non-blocking), then the decision's
  // findings after it.
  const invokedWritten = emit(invokedEvent);
  if (decision && decision.events.length > 0) {
    void Promise.resolve(invokedWritten).then(async () => {
      for (const event of decision.events) await emit(event);
    }).catch(() => undefined);
  } else {
    void invokedWritten;
  }

  // Call upstream and measure duration.
  const startMs = Date.now();
  let result: UpstreamCallResult;
  let status: "success" | "error" = "success";
  let errorMessage: string | undefined;

  try {
    if (decision?.blocked) {
      // Never forwarded: the agent gets the reason, the log the rules.
      status = "error";
      errorMessage = `Blocked by Omnodex guardrails (${(decision.ruleIds ?? []).join(", ") || "could not check"})`;
      result = { content: [{ type: "text", text: decision.reason ?? errorMessage }], isError: true };
    } else {
      result = await pool.callTool(prefixedName, args, signal ? { signal } : undefined);
      if (result.isError) {
        status = "error";
        errorMessage = extractErrorMessage(result.content);
      }
    }
  } catch (err) {
    // Upstream threw (network error, process crash, etc.).
    status = "error";
    errorMessage = err instanceof Error ? err.message : String(err);
    // Re-package as an MCP error result so proxy-server.ts can forward it.
    result = {
      content: [{ type: "text", text: errorMessage }],
      isError: true,
    };
  }

  const durationMs = Date.now() - startMs;
  const completedAt = now();

  // Estimate response bytes from JSON serialisation of content.
  const responseBytes = Buffer.byteLength(
    JSON.stringify(result.content),
    "utf8"
  );

  const completedEvent = buildToolCompletedEvent({
    sessionId,
    toolCallId,
    at: completedAt,
    durationMs,
    status,
    responseBytes,
    ...(errorMessage !== undefined ? { errorMessage } : {}),
  });
  // Scanned for credentials, then replaced by markers, before writing.
  // A blocked call's result is our own message, not the server's.
  if (!decision?.blocked) attachOutputScan(completedEvent, result.content);
  void emit(completedEvent);

  return { result, durationMs };
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

/**
 * Tries to extract a human-readable error string from an MCP error content
 * array. Falls back to a generic message if the content is not in a
 * recognisable shape.
 */
function extractErrorMessage(content: unknown[]): string {
  if (content.length === 0) return "upstream returned an error";
  const first = content[0];
  if (
    first !== null &&
    typeof first === "object" &&
    "text" in first &&
    typeof (first as { text: unknown }).text === "string"
  ) {
    return (first as { text: string }).text;
  }
  return JSON.stringify(first);
}
