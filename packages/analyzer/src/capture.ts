// Copyright (c) 2026 Omnodex, LLC. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Omnodex, licensed under the GNU Affero General
// Public License v3.0. You may obtain a copy at https://omnodex.com/licensing
// A commercial license is available for use without copyleft obligations.
/**
 * Capture-time evaluation: judging events in the process that captured them.
 *
 * A hook shim is a fresh process per hook event. It runs the event-class
 * rules on the tool.invoked events it has just written, under a hard time
 * cap, and never fails the hook: on a timeout or an error it returns no
 * findings and the background pass judges the event later. Its
 * deduplication is seeded from the log, so nothing is written twice.
 *
 * This module is imported statically by the shims, so it loads nothing
 * itself. The evaluator is imported only when a batch holds a tool.invoked
 * (or a completed call whose result showed a credential) and capture
 * evaluation is on, so session hooks and ordinary completions pay nothing,
 * and the time cap covers the import as well as the evaluation.
 *
 * CAPTURE_HOSTS records which capture paths evaluate what, so a host that
 * sees their events later (the local dashboard's live loop) runs only the
 * rule classes they did not.
 *
 * Environment:
 *
 *   OMNODEX_CAPTURE_DETECT=0                 turns capture evaluation off
 *   OMNODEX_CAPTURE_DETECT_TIMEOUT_MS=<ms>   the time cap (default 1000)
 */

import type { RiskDetectedEvent, ToolCompletedEvent, TraceEvent } from "@omnodex/shared";
import type { EvaluatorHost, EvaluatorOptions, Evaluator } from "./evaluator.js";

export const CAPTURE_DETECT_ENV = "OMNODEX_CAPTURE_DETECT";
export const CAPTURE_TIMEOUT_ENV = "OMNODEX_CAPTURE_DETECT_TIMEOUT_MS";

/**
 * Comfortably above the measured cost of loading and running the evaluator
 * on the slowest layout we support (an unbundled checkout on a Windows
 * drive under WSL, about 300 ms), and short enough that a stuck load never
 * holds a synchronous hook for long.
 */
export const DEFAULT_CAPTURE_TIMEOUT_MS = 1000;

/**
 * The evaluator host each capture path runs as, by interceptor. Findings
 * for these interceptors' events of the host's classes are written at
 * capture time.
 */
export const CAPTURE_HOSTS: Readonly<Record<string, EvaluatorHost>> = {
  "claude-code-hook": "hook",
  "codex-hook": "hook",
  "antigravity-hook": "hook",
  "copilot-hook": "hook",
  "cursor-hook": "hook",
  "opencode-plugin": "hook",
  "mcp-proxy": "proxy",
};

/** Whether capture evaluation is on. */
export function captureDetectEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env[CAPTURE_DETECT_ENV] !== "0";
}

/** The time cap from the environment, or the default. */
export function captureTimeoutMs(env: NodeJS.ProcessEnv = process.env): number {
  const raw = env[CAPTURE_TIMEOUT_ENV];
  const ms = raw ? Number.parseInt(raw, 10) : NaN;
  return Number.isFinite(ms) && ms > 0 ? ms : DEFAULT_CAPTURE_TIMEOUT_MS;
}

export interface JudgeCapturedOptions {
  newEventId: () => string;
  /** Defaults to captureTimeoutMs(). */
  timeoutMs?: number;
  /** Error and timeout reporting. Defaults to silence. */
  onError?: (err: unknown) => void;
  /** Loads the evaluator factory. Defaults to importing the evaluator module. */
  load?: () => Promise<{ createEvaluator: (opts: EvaluatorOptions) => Evaluator }>;
}

/** A call, or a completed call whose result showed a credential. */
function isJudgedAtCapture(e: TraceEvent): boolean {
  return e.event_type === "tool.invoked" || (e.event_type === "tool.completed" && Boolean(e.output_credentials?.length));
}

export class CaptureTimeoutError extends Error {
  constructor(ms: number) {
    super(`capture evaluation exceeded ${ms} ms`);
    this.name = "CaptureTimeoutError";
  }
}

/**
 * Judge the events a hook has just written with the event-class rules.
 * Resolves to the findings, or to none on a timeout or error. Never rejects.
 */
export async function judgeCaptured(
  events: readonly TraceEvent[],
  opts: JudgeCapturedOptions,
): Promise<RiskDetectedEvent[]> {
  if (!events.some(isJudgedAtCapture)) return [];
  const timeoutMs = opts.timeoutMs ?? captureTimeoutMs();
  const onError = opts.onError ?? (() => undefined);

  let timedOut = false;
  let timer: NodeJS.Timeout | undefined;
  const deadline = new Promise<RiskDetectedEvent[]>((resolve) => {
    timer = setTimeout(() => {
      timedOut = true;
      onError(new CaptureTimeoutError(timeoutMs));
      resolve([]);
    }, timeoutMs);
  });

  const work = (async (): Promise<RiskDetectedEvent[]> => {
    const { createEvaluator } = await (opts.load ?? (() => import("./evaluator.js")))();
    if (timedOut) return [];
    const evaluator = createEvaluator({ host: "hook", newEventId: opts.newEventId });
    const findings: RiskDetectedEvent[] = [];
    for (const event of events) findings.push(...evaluator.evaluate(event));
    return findings;
  })().catch((err: unknown) => {
    if (!timedOut) onError(err);
    return [];
  });

  try {
    return await Promise.race([work, deadline]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * The events as they are written: every credential in a tool call's
 * parameters replaced by its marker, and a completed call's result text
 * replaced by the markers of the credentials it showed (see mask-secrets.ts). Call it after
 * judging, since the rules read the value, and before anything is appended
 * or pushed. Never rejects: if masking cannot run, the parameters are
 * dropped instead of written.
 */
export async function maskCaptured<T extends TraceEvent>(events: readonly T[], home: string): Promise<T[]> {
  const needsMasking = (e: TraceEvent): boolean =>
    e.event_type === "tool.invoked" ||
    (e.event_type === "tool.completed" && (e.output_scan !== undefined || e.error_message !== undefined));
  if (!events.some(needsMasking)) return [...events];
  try {
    const [{ maskEventSecrets }, { credentialFingerprinter }] = await Promise.all([
      import("./mask-secrets.js"),
      import("./known-secrets.js"),
    ]);
    const fingerprint = credentialFingerprinter(home);
    return events.map((e) => maskEventSecrets(e, fingerprint));
  } catch {
    return events.map((e) => {
      if (e.event_type === "tool.invoked" && "parameters" in e) {
        return { ...e, parameters: { _omnodex_masking_failed: true } } as T;
      }
      if (e.event_type === "tool.completed") {
        const { output_scan: _scan, error_message: _error, ...rest } = e;
        return rest as T;
      }
      return e;
    });
  }
}

/** The most of a tool result scanned for credentials, in characters. */
export const OUTPUT_SCAN_LIMIT = 256 * 1024;

/**
 * The text of a tool result to scan for credentials: its serialized form,
 * cut to OUTPUT_SCAN_LIMIT characters. Undefined when there is nothing to
 * scan. The text is carried on the completed call only until maskCaptured
 * turns it into markers.
 */
export function outputScanText(result: unknown): string | undefined {
  if (result === undefined || result === null) return undefined;
  try {
    const text = typeof result === "string" ? result : JSON.stringify(result);
    if (!text) return undefined;
    return text.length > OUTPUT_SCAN_LIMIT ? text.slice(0, OUTPUT_SCAN_LIMIT) : text;
  } catch {
    return undefined;
  }
}

/**
 * Attach a tool result's text to its completed call for scanning. The field
 * is not enumerable, so a path that writes or pushes the event without
 * masking it (JSON.stringify skips such fields) drops the text instead of
 * writing it; maskCaptured reads it and replaces it with markers.
 */
export function attachOutputScan<T extends ToolCompletedEvent>(event: T, result: unknown): T {
  const text = outputScanText(result);
  if (text !== undefined) {
    Object.defineProperty(event, "output_scan", { value: text, enumerable: false, writable: true, configurable: true });
  }
  return event;
}

/**
 * The events to judge at capture: completed calls as masked, since the
 * rules on a tool result read its markers, and everything else as captured.
 * Pairs each completed call with its masked copy by event id.
 */
export function judgedForm<T extends TraceEvent>(captured: readonly T[], masked: readonly T[]): T[] {
  const byId = new Map(masked.filter((e) => e.event_type === "tool.completed").map((e) => [e.event_id, e]));
  return captured.map((e) => (e.event_type === "tool.completed" ? (byId.get(e.event_id) ?? e) : e));
}
