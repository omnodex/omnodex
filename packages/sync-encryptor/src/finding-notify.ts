// Copyright (c) 2026 Omnodex, LLC. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Omnodex, licensed under the GNU Affero General
// Public License v3.0. You may obtain a copy at https://omnodex.com/licensing
// A commercial license is available for use without copyleft obligations.
/**
 * @omnodex/sync-encryptor -- telling the owner about findings
 *
 * The background pass calls this after detection. It reads the findings
 * recorded since the last pass, matches them against the account's
 * notification rules (notification-rules.ts), and asks the gateway to
 * deliver them with minimal requests. A pass sends one grouped request per
 * mode and destination list:
 *
 *   POST /api/v1/notify/findings
 *     { occurred_at, mode, destination_ids,
 *       groups: [{ rule_id, severity, count, refs }] }
 *
 * where count is how many findings the group stands for and refs holds up to
 * three finding references, newest first. A gateway without that route (404)
 * is sent one request per finding instead, and is not asked about the grouped
 * route again for a day:
 *
 *   POST /api/v1/notify/finding
 *     { rule_id, severity, occurred_at, finding_ref, mode, destination_ids }
 *
 * Nothing else about a finding is sent: no path, command, host, tool
 * argument or machine name. The gateway refuses a request with any other
 * field, and its message holds only these values and a link to the
 * dashboard, where the finding opens from the person's own decrypted data.
 *
 * What counts: the finding's effective severity (the user's, when a policy
 * entry changed it), never a muted finding, and only findings recorded in
 * the last few hours, so an old log never floods anyone. The first pass on
 * a machine only records where each session's log ends, so installing the
 * feature never notifies about history. Hosted accounts get the default
 * rule (HIGH and CRITICAL, in the digest and the dashboard list); Pro and
 * above follow their saved rules. A free account sends nothing.
 *
 * Failures never reach the agent. A request that could not be answered
 * leaves every session's position where it was and remembers the findings the
 * gateway already accepted, so the next pass resumes there and never sends
 * again what was accepted. A daily-limit refusal (429)
 * pauses sending until the next UTC day instead of retrying every pass; the
 * gateway also ignores a finding it already has.
 */

import { promises as fs } from "node:fs";
import * as path from "node:path";
import { readPulledPolicy } from "./account-policy.js";
import {
  DEFAULT_RULE,
  deliveriesFor,
  findingRef,
  needsCall,
  type NotificationRule,
} from "./notification-rules.js";

export const FINDING_NOTIFY_STATE_FILE = "finding-notify-state.json";
/** Set to "0" to send no finding notifications. */
export const FINDING_NOTIFY_ENV = "OMNODEX_FINDING_NOTIFY";

const REQUEST_TIMEOUT_MS = 10_000;
/** Findings older than this at the time of the pass are not worth a message. */
const MAX_FINDING_AGE_MS = 6 * 3_600_000;
/** Requests one pass may make. */
const MAX_REQUESTS_PER_PASS = 40;
/** Groups one grouped request carries (the gateway's limit). */
const MAX_GROUPS_PER_REQUEST = 50;
/** Finding references one group carries (the gateway's limit). */
const MAX_REFS_PER_GROUP = 3;
/** After a gateway answers 404 to the grouped route, it is not asked again for this long. */
const BATCH_RETRY_MS = 24 * 3_600_000;
const FULL_TIERS = new Set(["pro", "enterprise"]);
const LICENSED_TIERS = new Set(["hosted", "pro", "enterprise"]);

export type NotifyOutcome = "disabled" | "no-credentials" | "not-entitled" | "seeded" | "done" | "stopped";

export interface NotifyResult {
  outcome: NotifyOutcome;
  /** Requests the gateway accepted. */
  sent: number;
}

export interface FindingNotifyOptions {
  fetchFn?: typeof fetch;
  now?: () => Date;
  /** Folder the machine's findings are read from. Defaults to the home's event log. */
  logRoot?: string;
  /** Answers whether a call touched a path or host. Defaults to the analyzer's matcher. */
  touches?: TouchesFactory;
}

type Touches = (kind: "path" | "destination", value: string) => boolean;
export type TouchesFactory = (call: Record<string, unknown> | undefined) => Touches;

interface State {
  v: 1;
  /** Bytes of each session log already looked at. */
  sessions: Record<string, number>;
  /** Requests the gateway accepted for the finding a session is stopped on, so a retry skips them. */
  accepted?: Record<string, string[]>;
  /** No requests are made before this time (the start of the next UTC day after a daily-limit refusal). */
  pausedUntil?: string;
  /** The gateway has no grouped route; use the per-finding route until this time. */
  batchRetryAt?: string;
}

async function readJson(file: string): Promise<Record<string, unknown> | null> {
  try {
    const parsed = JSON.parse(await fs.readFile(file, "utf8")) as unknown;
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

async function readState(home: string): Promise<State | null> {
  const raw = await readJson(path.join(home, FINDING_NOTIFY_STATE_FILE));
  if (!raw || raw.v !== 1 || typeof raw.sessions !== "object" || raw.sessions === null) return null;
  const state: State = { v: 1, sessions: raw.sessions as Record<string, number> };
  if (raw.accepted && typeof raw.accepted === "object") state.accepted = raw.accepted as Record<string, string[]>;
  if (typeof raw.pausedUntil === "string") state.pausedUntil = raw.pausedUntil;
  if (typeof raw.batchRetryAt === "string") state.batchRetryAt = raw.batchRetryAt;
  return state;
}

/** Start of the UTC day after `now`. */
function nextUtcDay(now: Date): Date {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1));
}

async function writeState(home: string, state: State): Promise<void> {
  const file = path.join(home, FINDING_NOTIFY_STATE_FILE);
  const tmp = `${file}.${process.pid}.tmp`;
  await fs.writeFile(tmp, JSON.stringify(state) + "\n", "utf8");
  await fs.rename(tmp, file);
}

/** The analyzer's matcher, loaded only when a rule asks about a path or host. */
async function analyzerTouches(): Promise<TouchesFactory | null> {
  try {
    const { targetMatches } = await import("@omnodex/analyzer");
    return (call) => (kind, value) =>
      call !== undefined &&
      targetMatches(kind === "path" ? { path: value } : { destination: value }, { call: call as never }, "any");
  } catch {
    return null;
  }
}

interface LogEvent {
  event_type?: string;
  session_id?: string;
  occurred_at?: string;
  recorded_at?: string;
  severity?: string;
  rule_id?: string;
  category?: string;
  related_event_id?: string;
  tool_call_id?: string;
  enforcement?: { muted?: boolean };
  evidence?: unknown;
  /** Offset in the session log just after this event's line (set by parseLines). */
  end?: number;
}

function parseLines(text: string, base = 0): LogEvent[] {
  const out: LogEvent[] = [];
  let pos = base;
  for (const line of text.split("\n")) {
    pos += Buffer.byteLength(line, "utf8") + 1;
    if (!line.trim()) continue;
    try {
      const ev = JSON.parse(line) as LogEvent;
      if (ev && typeof ev === "object") { ev.end = pos; out.push(ev); }
    } catch {
      // A torn or foreign line is not ours to report.
    }
  }
  return out;
}

/** Complete lines appended to a file after `offset`, and the offset after them. */
async function readAppended(file: string, offset: number, size: number): Promise<{ text: string; next: number }> {
  const fh = await fs.open(file, "r");
  try {
    const buf = Buffer.alloc(size - offset);
    await fh.read(buf, 0, buf.length, offset);
    const cut = buf.lastIndexOf(0x0a);
    if (cut < 0) return { text: "", next: offset };
    return { text: buf.subarray(0, cut + 1).toString("utf8"), next: offset + cut + 1 };
  } finally {
    await fh.close();
  }
}

/** Looks at the findings recorded since the last pass and asks the gateway to deliver the ones the rules want. */
export async function sendFindingNotifications(home: string, opts: FindingNotifyOptions = {}): Promise<NotifyResult> {
  if (process.env[FINDING_NOTIFY_ENV] === "0") return { outcome: "disabled", sent: 0 };
  try {
    const config = await readJson(path.join(home, "stream-config.json"));
    const apiToken = typeof config?.api_token === "string" ? config.api_token : "";
    if (!apiToken) return { outcome: "no-credentials", sent: 0 };
    const license = (await readJson(path.join(home, "license-cache.json")))?.response as { tier?: unknown } | undefined;
    const tier = typeof license?.tier === "string" ? license.tier : "";
    if (!LICENSED_TIERS.has(tier)) return { outcome: "not-entitled", sent: 0 };
    const apiUrl = (typeof config?.api_url === "string" && config.api_url ? config.api_url : "https://api.omnodex.com").replace(/\/$/, "");

    // Hosted follows the default rule; Pro follows what the dashboard saved, or the default before any is.
    const pulled = FULL_TIERS.has(tier) ? await readPulledPolicy(home) : null;
    const rules: readonly NotificationRule[] = pulled?.notifications ?? [DEFAULT_RULE];
    if (rules.every((r) => !r.enabled)) return { outcome: "done", sent: 0 };

    const root = opts.logRoot ?? path.join(home, "event-log");
    const sessionsDir = path.join(root, "sessions");
    const files = (await fs.readdir(sessionsDir).catch(() => [] as string[])).filter((f) => f.endsWith(".jsonl"));
    const sizes = new Map<string, number>();
    for (const f of files) sizes.set(f, (await fs.stat(path.join(sessionsDir, f)).catch(() => null))?.size ?? 0);

    const held = await readState(home);
    if (!held) {
      // First pass on this machine: remember where every log ends, notify about nothing old.
      await writeState(home, { v: 1, sessions: Object.fromEntries(sizes) });
      return { outcome: "seeded", sent: 0 };
    }

    const now = (opts.now?.() ?? new Date());
    if (held.pausedUntil) {
      if (now.getTime() < Date.parse(held.pausedUntil)) return { outcome: "stopped", sent: 0 };
      delete held.pausedUntil;
    }
    const minutes = now.getHours() * 60 + now.getMinutes();
    const wantsCall = rules.some((r) => r.enabled && (needsCall(r.match) || r.exclude.some(needsCall)));
    const touchesFactory: TouchesFactory | null = wantsCall ? (opts.touches ?? (await analyzerTouches())) : null;
    const none: Touches = () => false;

    const next: State = { v: 1, sessions: { ...held.sessions }, accepted: { ...held.accepted } };
    if (held.batchRetryAt) next.batchRetryAt = held.batchRetryAt;
    let requests = 0;
    let sent = 0;
    let stopped = false;

    interface Candidate {
      file: string;
      ref: string;
      at: number;
      ruleId: string;
      severity: string;
    }
    /** Findings to tell about, by mode and destination list. */
    const units = new Map<string, { mode: "now" | "digest"; ids: string[]; items: Candidate[] }>();
    /** Where each session's log is read to, once everything in it is dealt with. */
    const reachedEnd = new Map<string, number>();
    const accepted = new Map<string, Set<string>>();
    for (const [file, keys] of Object.entries(held.accepted ?? {})) accepted.set(file, new Set(keys));

    for (const [file, size] of sizes) {
      const offset = held.sessions[file] ?? 0;
      if (size <= offset) { next.sessions[file] = size; continue; }
      const appended = await readAppended(path.join(sessionsDir, file), offset, size);
      reachedEnd.set(file, appended.next);
      const findings = parseLines(appended.text, offset).filter(
        (e) => e.event_type === "risk.detected" && !e.enforcement?.muted && e.rule_id && e.severity && e.related_event_id,
      );
      let calls: Map<string, Record<string, unknown>> | null = null;
      const done = accepted.get(file);

      for (const f of findings) {
        const at = Date.parse(f.occurred_at ?? f.recorded_at ?? "");
        if (!Number.isFinite(at) || now.getTime() - at > MAX_FINDING_AGE_MS) continue;
        let touches: Touches = none;
        if (touchesFactory) {
          if (!calls) {
            calls = new Map();
            const whole = parseLines((await fs.readFile(path.join(sessionsDir, file), "utf8").catch(() => "")));
            for (const e of whole) if (e.event_type === "tool.invoked" && e.tool_call_id) calls.set(e.tool_call_id, e as Record<string, unknown>);
          }
          touches = touchesFactory(calls.get(f.related_event_id!));
        }
        const deliveries = deliveriesFor(rules, { severity: f.severity!, rule_id: f.rule_id!, category: f.category ?? "", investigation: f.evidence !== undefined && f.evidence !== null }, touches, minutes);
        const ref = findingRef({ session_id: f.session_id ?? file.replace(/\.jsonl$/, ""), related_event_id: f.related_event_id!, rule_id: f.rule_id! });
        const candidate: Candidate = { file, ref, at, ruleId: f.rule_id!, severity: f.severity! };
        for (const [mode, ids] of [["now", deliveries.now], ["digest", deliveries.digest]] as const) {
          if (ids.length === 0 || done?.has(`${ref}|${mode}`)) continue;
          const key = `${mode}|${ids.join(",")}`;
          const unit = units.get(key) ?? { mode, ids, items: [] };
          unit.items.push(candidate);
          units.set(key, unit);
        }
      }
    }

    const markAccepted = (c: Candidate, mode: string): void => {
      const keys = accepted.get(c.file) ?? new Set<string>();
      keys.add(`${c.ref}|${mode}`);
      accepted.set(c.file, keys);
    };
    /** One request. "ok" is taken, "refused" will not be taken however often it is sent, "retry" is tried next pass. */
    const post = async (route: "/api/v1/notify/findings" | "/api/v1/notify/finding", body: unknown): Promise<"ok" | "refused" | "missing" | "retry"> => {
      requests++;
      let res: Response;
      try {
        res = await (opts.fetchFn ?? fetch)(`${apiUrl}${route}`, {
          method: "POST",
          headers: { Authorization: `Bearer ${apiToken}`, "Content-Type": "application/json" },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        });
      } catch {
        stopped = true; return "retry";
      }
      if (res.ok) return "ok";
      // The gateway said no. The daily limit pauses sending until the next UTC day. An outage, or a gateway
      // that does not have the route yet (404), is retried next pass; a refusal of this request is not.
      if (res.status === 429) { next.pausedUntil = nextUtcDay(now).toISOString(); stopped = true; return "retry"; }
      if (res.status === 404) return "missing";
      if (res.status >= 500 || res.status === 403 || res.status === 401) { stopped = true; return "retry"; }
      return "refused";
    };

    for (const unit of units.values()) {
      if (stopped) break;
      let rest = unit.items;
      const useBatch = !next.batchRetryAt || now.getTime() >= Date.parse(next.batchRetryAt);
      if (useBatch) {
        // One request per 50 rule and severity pairs, nearly always one in all.
        const byGroup = new Map<string, Candidate[]>();
        for (const c of unit.items) byGroup.set(`${c.ruleId}|${c.severity}`, [...(byGroup.get(`${c.ruleId}|${c.severity}`) ?? []), c]);
        const groups = [...byGroup.values()];
        let used = 0;
        for (let i = 0; i < groups.length && !stopped; i += MAX_GROUPS_PER_REQUEST) {
          const chunk = groups.slice(i, i + MAX_GROUPS_PER_REQUEST);
          const items = chunk.flat();
          if (requests >= MAX_REQUESTS_PER_PASS) { stopped = true; break; }
          const newest = Math.max(...items.map((c) => c.at));
          const outcome = await post("/api/v1/notify/findings", {
            occurred_at: new Date(newest).toISOString(),
            mode: unit.mode,
            destination_ids: unit.ids,
            groups: chunk.map((g) => {
              const byNewest = [...g].sort((a, b) => b.at - a.at);
              return { rule_id: g[0]!.ruleId, severity: g[0]!.severity, count: g.length, refs: byNewest.slice(0, MAX_REFS_PER_GROUP).map((c) => c.ref) };
            }),
          });
          if (outcome === "ok") { sent++; for (const c of items) markAccepted(c, unit.mode); used = i + chunk.length; continue; }
          if (outcome === "retry") break;
          // 404: an older gateway. Anything else refused: send this chunk finding by finding to isolate the one it dislikes.
          if (outcome === "missing") next.batchRetryAt = new Date(now.getTime() + BATCH_RETRY_MS).toISOString();
          rest = groups.slice(used).flat();
          used = -1;
          break;
        }
        if (used >= 0) rest = [];
        if (stopped) continue;
      }
      for (const c of rest) {
        if (requests >= MAX_REQUESTS_PER_PASS) { stopped = true; break; }
        const outcome = await post("/api/v1/notify/finding", {
          rule_id: c.ruleId,
          severity: c.severity,
          occurred_at: new Date(c.at).toISOString(),
          finding_ref: c.ref,
          mode: unit.mode,
          destination_ids: unit.ids,
        });
        if (outcome === "ok") sent++;
        if (outcome === "retry" || outcome === "missing") { stopped = true; break; }
        markAccepted(c, unit.mode);
      }
    }

    // A pass that finished moves every session to the end of what it read. One that stopped leaves them where
    // they were and keeps the findings the gateway took, so the next pass sends only the rest.
    next.accepted = {};
    for (const [file, end] of reachedEnd) {
      if (!stopped) { next.sessions[file] = end; continue; }
      const keys = accepted.get(file);
      if (keys && keys.size > 0) next.accepted[file] = [...keys];
    }
    if (Object.keys(next.accepted).length === 0) delete next.accepted;
    await writeState(home, next);
    return { outcome: stopped ? "stopped" : "done", sent };
  } catch {
    return { outcome: "stopped", sent: 0 };
  }
}
