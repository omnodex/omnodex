#!/usr/bin/env node
// Copyright (c) 2026 Omnodex, LLC. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Omnodex, licensed under the GNU Affero General
// Public License v3.0. You may obtain a copy at https://omnodex.com/licensing
// A commercial license is available for use without copyleft obligations.
/**
 * claude-hook-shim
 *
 * The process Claude Code spawns for every hook event we subscribe to.
 * Reads the hook payload JSON from stdin, maps it into TraceEvents via
 * the pure mapper in `../claude-code-payload.ts`, and appends each event
 * to the Omnodex event log.
 *
 * Contract (enforced by Claude Code):
 *
 *   - stdin: JSON payload (one object, one invocation)
 *   - stdout: empty, except a PreToolUse decision in guardrails
 *             enforcement mode (deny, or ask for the user's confirmation),
 *             written before anything slow. Claude Code reads stdout as a
 *             hook decision, so nothing else ever goes there; use stderr
 *             for diagnostics.
 *   - exit code 0: success. Any other code is a non-blocking error
 *             except 2, which blocks the tool call. A decision goes on
 *             stdout instead, so we always exit 0 unless we are about to
 *             crash, and a crash lets the call run.
 *
 * In guardrails mode Claude Code waits for PreToolUse, so that hook writes
 * its decision first and defers its cloud push to the next hook's push.
 *
 * Environment:
 *
 *   - OMNODEX_HOME      location of the event log, defaults to ~/.omnodex
 *   - OMNODEX_DEBUG     set to "1" to get verbose stderr logging
 *   - OMNODEX_CAPTURE_DETECT  set to "0" to skip judging tool calls here
 *                             (the background pass still judges them)
 *
 * When a session ends, the shim starts a detached copy of itself with
 * OMNODEX_AUTO_SYNC_CHILD=1, which pushes an encrypted sync blob and exits
 * (see startBackgroundSync in @omnodex/sync-encryptor).
 */

import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { Buffer } from "node:buffer";
import { applyCapturePause, EventLog, isPauseMarker, newEventId, readJsonlTail, sessionModelChangedIfChanged, sessionRenamedIfChanged, withProjectRemote } from "@omnodex/event-log";
import { CaptureTimeoutError, captureDetectEnabled, judgeCaptured, judgedForm, maskCaptured } from "@omnodex/analyzer/capture";
import { enforceCapturedCall, stampCaptured } from "@omnodex/analyzer/stamp";
import type { TraceEvent } from "@omnodex/shared";
import type { ClaudeCodeHookPayload } from "../claude-code-payload.js";
import { mapClaudeCodePayload } from "../claude-code-payload.js";
import { copilotCaptureInstalled, looksLikeCopilotRun } from "../copilot-run.js";
import { TITLE_HOOKS, titleFromTranscript } from "../session-title.js";
import { MODEL_HOOKS, modelFromTranscript } from "../session-model.js";
import { settingsSecretFinding } from "../settings-secret-check.js";
import {
  AUTO_SYNC_CHILD_ENV,
  backgroundPassDue,
  includesSessionEnd,
  deferLivePush,
  pushEventsToCloud,
  runAutoSync,
  startBackgroundSync,
} from "@omnodex/sync-encryptor";

async function main(): Promise<number> {
  const debug = process.env.OMNODEX_DEBUG === "1";
  const home = process.env.OMNODEX_HOME ?? path.join(os.homedir(), ".omnodex");
  const eventLogRoot = path.join(home, "event-log");

  // Detached background sync started by a SessionEnd hook, not a hook call.
  if (process.env[AUTO_SYNC_CHILD_ENV] === "1") {
    await runAutoSync(home, {
      // The analyzer loads here only, never on the per-event hook path.
      detect: async () => (await import("@omnodex/analyzer")).runBackgroundDetect(home),
    });
    return 0;
  }

  const timingDir = path.join(home, "timing");
  await fs.mkdir(timingDir, { recursive: true });

  /**
   * Persist the invoke timestamp for a tool call so PostToolUse can
   * compute a real duration_ms. Claude Code does not send duration_ms
   * on PostToolUse, so we measure it ourselves from wall-clock deltas.
   */
  async function saveInvokeTime(toolUseId: string): Promise<void> {
    const p = path.join(timingDir, `${toolUseId}.ts`);
    await fs.writeFile(p, String(Date.now()), "utf8");
  }

  /**
   * Read the saved invoke timestamp, compute elapsed ms, then delete the
   * timing file. Returns null if the file is missing (e.g. shim restarted).
   */
  async function consumeInvokeTime(toolUseId: string): Promise<number | null> {
    const p = path.join(timingDir, `${toolUseId}.ts`);
    try {
      const raw = await fs.readFile(p, "utf8");
      await fs.unlink(p).catch(() => undefined);
      const invokedAt = parseInt(raw, 10);
      if (isNaN(invokedAt)) return null;
      return Math.max(0, Date.now() - invokedAt);
    } catch {
      return null;
    }
  }

  /** Timing file key for a subagent; ids are opaque, so keep it filename-safe. */
  function subagentTimingKey(agentId: string): string {
    return `subagent-${agentId.replace(/[^A-Za-z0-9_-]/g, "_")}`;
  }

  const raw = await readStdin();
  if (!raw.trim()) {
    if (debug) console.error("[omnodex-hook] empty stdin, nothing to do");
    return 0;
  }

  let payload: ClaudeCodeHookPayload;
  try {
    payload = JSON.parse(raw) as ClaudeCodeHookPayload;
  } catch (err) {
    console.error(
      `[omnodex-hook] could not parse stdin as JSON: ${(err as Error).message}`,
    );
    // Exit 0 so we never block Claude, even on malformed input.
    return 0;
  }

  if (!payload || typeof payload !== "object" || !payload.hook_event_name) {
    if (debug)
      console.error(
        `[omnodex-hook] payload missing hook_event_name, discarding`,
      );
    return 0;
  }

  // Copilot runs the hooks in a project's .claude/settings.json too. Where
  // Omnodex records Copilot itself, that run is recorded there, as Copilot.
  if (looksLikeCopilotRun(payload) && (await copilotCaptureInstalled(home))) {
    if (debug) console.error("[omnodex-hook] this is a Copilot run, which the Copilot hooks record");
    return 0;
  }

  try {
    // --- duration_ms tracking ---
    // On PreToolUse: record the wall-clock invoke time.
    // On PostToolUse: compute elapsed time and inject it so the mapper
    // produces a real duration_ms instead of always emitting 0.
    if (payload.hook_event_name === "PreToolUse") {
      await saveInvokeTime(payload.tool_use_id);
    } else if (
      payload.hook_event_name === "PostToolUse" ||
      payload.hook_event_name === "PostToolUseFailure"
    ) {
      if (!payload.duration_ms) {
        const computed = await consumeInvokeTime(payload.tool_use_id);
        if (computed !== null) {
          payload.duration_ms = computed;
        }
      }
    } else if (payload.hook_event_name === "SubagentStart" && payload.agent_id) {
      // Subagents are timed the same way, under their own key.
      await saveInvokeTime(subagentTimingKey(payload.agent_id));
    } else if (payload.hook_event_name === "SubagentStop" && payload.agent_id) {
      const computed = await consumeInvokeTime(subagentTimingKey(payload.agent_id));
      if (computed !== null) payload.duration_ms = computed;
    }
    // ----------------------------

    const events = await withProjectRemote(mapClaudeCodePayload(payload, { newEventId }));
    // The session's title lives in its transcript; record it when it changes.
    // The title and the model live in the transcript, not the payload; one
    // read of its tail serves both checks.
    const wantsTitle = TITLE_HOOKS.has(payload.hook_event_name);
    const wantsModel = MODEL_HOOKS.has(payload.hook_event_name);
    if ((wantsTitle || wantsModel) && payload.transcript_path) {
      const records = await readJsonlTail(payload.transcript_path);
      if (wantsTitle) {
        const renamed = await sessionRenamedIfChanged(titleFromTranscript(records), {
          home,
          sessionId: payload.session_id,
          interceptor: "claude-code-hook",
          newEventId,
        });
        if (renamed) events.push(renamed);
      }
      if (wantsModel) {
        const changed = await sessionModelChangedIfChanged(modelFromTranscript(records), {
          home,
          sessionId: payload.session_id,
          interceptor: "claude-code-hook",
          source: "transcript",
          newEventId,
        });
        if (changed) events.push(changed);
      }
    }
    if (events.length === 0) {
      await removeReceipt(home);
      if (debug)
        console.error(
          `[omnodex-hook] mapper produced zero events for ${payload.hook_event_name}`,
        );
      return 0;
    }
    const log = new EventLog({ root: eventLogRoot });
    await log.init();
    // A capture pause drops the events (record) or keeps them on this
    // machine only (sync); pause markers are always written.
    // Masked as written: the rules below still judge the call as captured.
    const written = await maskCaptured(await applyCapturePause(events, home), home);
    for (const event of written) {
      await log.append(event);
    }
    // Judge the call against the per-event rules here, so its findings are
    // written and pushed with it. Capped in time; on a timeout or error
    // the background pass judges it instead.
    let failure: "timeout" | "error" | undefined;
    // Judged even while recording is paused, so a pause never switches
    // guardrails off; what a pause keeps out of the log is dropped below.
    const findings = captureDetectEnabled()
      ? await judgeCaptured(judgedForm(events.filter((e) => !isPauseMarker(e)), written), {
          newEventId,
          onError: (err) => {
            failure = err instanceof CaptureTimeoutError ? "timeout" : "error";
            if (debug) console.error(`[omnodex-hook] rule evaluation skipped: ${(err as Error).message}`);
          },
        })
      : [];
    const onEnforcementError = (err: unknown) => {
      if (debug) console.error(`[omnodex-hook] enforcement skipped: ${(err as Error).message}`);
    };
    // PreToolUse can still act on the call: in guardrails mode, decide it
    // and tell Claude Code before anything else. Elsewhere, record on each
    // finding what enforcement would have done (shadow mode).
    let deferPush = false;
    let stamped = findings;
    let extra: TraceEvent[] = [];
    if (payload.hook_event_name === "PreToolUse") {
      const result = await enforceCapturedCall(findings, events, {
        host: "claude-code", home, newEventId, failure, onError: onEnforcementError,
      });
      if (result.output) process.stdout.write(JSON.stringify(result.output));
      ({ findings: stamped, extra } = result);
      deferPush = result.mode === "guardrails";
    } else {
      stamped = await stampCaptured(findings, events, { home, onError: onEnforcementError });
    }
    // At session start, report a credential Claude Code saved to the
    // project's settings.local.json: it writes that file outside any call.
    const settingsFindings: TraceEvent[] = [];
    if (payload.hook_event_name === "SessionStart" && payload.cwd) {
      const started = events.find((e) => e.event_type === "session.started");
      const found = await withinMs(
        settingsSecretFinding({
          project: payload.cwd,
          sessionId: payload.session_id,
          relatedEventId: started?.event_id ?? payload.session_id,
          home,
          newEventId,
        }),
        SETTINGS_CHECK_TIMEOUT_MS,
      );
      if (found) settingsFindings.push(found);
    }
    const keptFindings = await applyCapturePause([...stamped, ...extra, ...settingsFindings], home);
    for (const finding of keptFindings) {
      await log.append(finding);
    }
    await log.close();
    // Drop the receipt only after capture and findings reached the log.
    await removeReceipt(home);
    if (debug) {
      console.error(
        `[omnodex-hook] wrote ${events.length} event(s) for ${payload.hook_event_name}`,
      );
    }

    // Push to cloud in real time. pushEventsToCloud reads cached credentials
    // and streaming key from disk, encrypts, and POSTs with a short timeout.
    // It never throws -- errors are swallowed silently. On cache hit the
    // typical overhead is ~50-100ms; Argon2id only runs on first use.
    // The agent waits on a guardrails PreToolUse, so its events go out with
    // the next push instead of making it wait on the network now.
    if (deferPush) await deferLivePush([...written, ...keptFindings], home);
    else await pushEventsToCloud([...written, ...keptFindings], home);

    // Refresh the hosted dashboard's sync blob in the background.
    // The same detached child runs detection first, so it also starts
    // mid-session once the last pass is older than the timer period.
    if (includesSessionEnd(events) || (await backgroundPassDue(home))) {
      const decision = await startBackgroundSync({
        home,
        scriptPath: process.argv[1] ?? "",
        detect: true,
      });
      if (debug) console.error(`[omnodex-hook] background pass: ${decision}`);
    }

    return 0;
  } catch (err) {
    console.error(
      `[omnodex-hook] failed to write event: ${(err as Error).message}`,
    );
    // Never block Claude.
    return 0;
  }
}

/** Longest the session start settings check may hold the hook. */
const SETTINGS_CHECK_TIMEOUT_MS = 2000;

/** The promise's value, or null when it takes longer than the time given. */
async function withinMs<T>(work: Promise<T>, ms: number): Promise<T | null> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      work,
      new Promise<null>((resolve) => {
        timer = setTimeout(() => resolve(null), ms);
      }),
    ]);
  } catch {
    return null;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function readStdin(): Promise<string> {
  const worker = process.argv.indexOf("--capture-worker");
  if (worker !== -1) {
    const id = process.argv[worker + 1] ?? "";
    if (!/^[a-f0-9-]{36}$/.test(id)) throw new Error("invalid capture receipt");
    const home = process.env.OMNODEX_HOME ?? path.join(os.homedir(), ".omnodex");
    return fs.readFile(path.join(home, "hook-spool", `${id}.json`), "utf8");
  }
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function removeReceipt(home: string): Promise<void> {
  const worker = process.argv.indexOf("--capture-worker");
  if (worker !== -1) await fs.unlink(path.join(home, "hook-spool", `${process.argv[worker + 1]}.json`));
}

main()
  .then((code) => {
    process.exit(code);
  })
  .catch((err) => {
    console.error(`[omnodex-hook] unhandled: ${err}`);
  });
