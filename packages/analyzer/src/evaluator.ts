// Copyright (c) 2026 Omnodex, LLC. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Omnodex, licensed under the GNU Affero General
// Public License v3.0. You may obtain a copy at https://omnodex.com/licensing
// A commercial license is available for use without copyleft obligations.
/**
 * Evaluator -- the one place a risk.detected event is made.
 *
 * Every host that judges events uses this: batch detection over a log
 * (detectRisks, `omnodex detect`, the background pass), the local
 * dashboard's live loop, and, as they adopt it, the MCP proxy and the hook
 * shims. A finding therefore means the same thing wherever it was produced,
 * and hosts that share a log never repeat each other's findings.
 *
 * Rules are classified by the state they need:
 *
 *   event    -- judges one tool.invoked on its own
 *   session  -- needs earlier events of the session (first-seen, rate,
 *               sequence conditions)
 *   machine  -- needs state that outlives a session
 *
 * A host runs the classes it can afford. A hook shim is a fresh process per
 * event, so it runs event-class rules only; long-lived hosts and batch
 * passes run everything.
 *
 * Deduplication is on rule plus the anchoring tool_call_id, and is seeded
 * from every risk.detected the evaluator is shown, so findings written by
 * another host are never written again.
 *
 * Import from "@omnodex/analyzer/evaluator" on hot paths: that entry point
 * does not load the event log or batch helpers.
 */

import type { PolicyEntry, RiskDetectedEvent, ServerObservedEvent, TraceEvent, ToolCompletedEvent, ToolInvokedEvent } from "@omnodex/shared";
import { SCHEMA_VERSION } from "@omnodex/shared";
export { RULE_FORMAT_VERSION } from "@omnodex/shared";
import { RuleEngine, STATEFUL_CONDITION_TYPES } from "./engine.js";
import * as os from "node:os";
import { RuleRegistry } from "./registry.js";
import { COMMUNITY_RULES } from "./rules/index.js";
import type { Condition, EvaluationContext, RememberedSecretCondition, RiskFinding, RuleDefinition } from "./types.js";
import { createWorkspaceResolver, type WorkspaceRootsFn } from "./workspace.js";
import { memoryMachineState, reachedHosts, type MachineState } from "./machine-state.js";
import type { McpServerTransport } from "@omnodex/shared";
import { findCredentials } from "./conditions/credential-match.js";
import { CAPTURE_HOSTS } from "./capture.js";
import { loadAdvancedRules } from "./bundle.js";
import { credentialFingerprinter } from "./known-secrets.js";
import { watchEntriesLoader } from "./enforcement/config.js";

export type EvaluationClass = "event" | "session" | "machine";
export type EvaluatorHost = "hook" | "proxy" | "batch";
export type RuleTier = "community" | "advanced";

/** Which rule classes each host runs. */
export const HOST_CLASSES: Readonly<Record<EvaluatorHost, readonly EvaluationClass[]>> = {
  hook: ["event"],
  proxy: ["event", "session", "machine"],
  batch: ["event", "session", "machine"],
};

/**
 * Which rule tiers each host runs.
 *
 * A hook shim is a process per tool call, so it never opens an advanced
 * bundle: it would pay the cost on every call, would want the opened rules
 * cached in the clear, and could not run the sequence rules that make up
 * most of an advanced set anyway. Long-lived hosts open the bundle once and
 * hold the rules in memory.
 */
export const HOST_TIERS: Readonly<Record<EvaluatorHost, readonly RuleTier[]>> = {
  hook: ["community"],
  proxy: ["community", "advanced"],
  batch: ["community", "advanced"],
};

const CLASS_ORDER: readonly EvaluationClass[] = ["event", "session", "machine"];

/**
 * The classes a host should still run for an event, given what the event's
 * capture path already evaluated (see CAPTURE_HOSTS). A host that tails
 * events after capture uses this so it does not race the capture process to
 * write the same finding.
 */
export function classesLeftAfterCapture(event: TraceEvent, host: EvaluatorHost): EvaluationClass[] {
  const captureHost = CAPTURE_HOSTS[event.interceptor];
  const done = new Set<EvaluationClass>(captureHost ? HOST_CLASSES[captureHost] : []);
  return HOST_CLASSES[host].filter((c) => !done.has(c));
}

/** Every condition type this analyzer evaluates. */
const CONDITION_TYPES: Readonly<Record<Condition["type"], true>> = {
  path_match: true,
  credential_match: true,
  outbound_call: true,
  ip_destination: true,
  tool_name_match: true,
  session_first_seen: true,
  rate_threshold: true,
  domain_match: true,
  cwd_boundary: true,
  sequence: true,
  staging: true,
  destination_first_seen: true,
  remembered_secret: true,
  file_edit: true,
  watched_path: true,
  server_drift: true,
  output_credential: true,
};

const EVIDENCE_ROLES = new Set(["source", "staging", "sink", "context"]);

/**
 * Why this analyzer cannot run a rule, or null when it can: a condition
 * type it does not know, a sequence with neither form, or a sequence step
 * whose conditions keep state, which the engine cannot re-evaluate against
 * events that have already passed. A rule from a newer rule format reads
 * as one of these, and is skipped rather than stopping every other rule.
 */
export function ruleProblem(rule: RuleDefinition): string | null {
  if (!Array.isArray(rule.conditions) || !Array.isArray(rule.event_types)) return "no conditions or event types";
  const check = (conditions: unknown, nested: boolean): string | null => {
    if (!Array.isArray(conditions)) return "conditions are not a list";
    for (const c of conditions as Condition[]) {
      if (!c || !Object.hasOwn(CONDITION_TYPES, c.type)) return `unknown condition type ${String(c?.type)}`;
      if (nested && STATEFUL_CONDITION_TYPES.has(c.type)) {
        return `sequence step conditions must be stateless, got ${c.type}`;
      }
      if (c.type !== "sequence") continue;
      if (nested) return "a sequence cannot be nested";
      if (c.steps !== undefined) {
        if (!Array.isArray(c.steps) || c.steps.length < 2) return "a sequence needs at least two steps";
        for (const step of c.steps) {
          if (!step || !EVIDENCE_ROLES.has(step.as)) return `unknown sequence step role ${String(step?.as)}`;
          const problem = check(step.match, true);
          if (problem) return problem;
        }
      } else {
        const problem = check(c.prior, true);
        if (problem) return problem.replace("step conditions", "prior conditions");
      }
    }
    return null;
  };
  return check(rule.conditions, false);
}

/**
 * The state a rule needs, derived from its conditions. Throws for a rule
 * this analyzer cannot run (see ruleProblem).
 */
export function classifyRule(rule: RuleDefinition): EvaluationClass {
  const problem = ruleProblem(rule);
  if (problem) throw new Error(`${rule.rule_id}: ${problem}`);
  let cls: EvaluationClass = "event";
  const raise = (to: EvaluationClass): void => {
    if (CLASS_ORDER.indexOf(to) > CLASS_ORDER.indexOf(cls)) cls = to;
  };
  for (const condition of rule.conditions) {
    switch (condition.type) {
      case "sequence":
        raise("session");
        break;
      case "rate_threshold":
        raise("session");
        break;
      case "session_first_seen":
        raise(condition.scope === "machine" ? "machine" : "session");
        break;
      case "destination_first_seen":
      case "remembered_secret":
      case "server_drift":
        raise("machine");
        break;
      default:
        break;
    }
  }
  return cls;
}

export interface LoadRegistryOptions {
  /**
   * Advanced rules to run alongside the community set, already opened from a
   * bundle. Nothing here fetches or decrypts: the caller decides whether this
   * host and this installation may run them.
   */
  advanced?: readonly RuleDefinition[] | null;
}

/**
 * The rule set for this installation: community rules, plus any advanced
 * rules handed in. The one place rules reach an evaluator, so paid delivery
 * changes this function and nothing else.
 */
export function loadRegistry(_home?: string, opts: LoadRegistryOptions = {}): RuleRegistry {
  const advanced = opts.advanced ?? [];
  return advanced.length === 0
    ? new RuleRegistry()
    : new RuleRegistry([...COMMUNITY_RULES, ...advanced]);
}

/**
 * The rule set a given host may run, opening the installation's advanced
 * bundle when the host is allowed advanced rules and one is present. A host
 * that is not, or an installation with no usable bundle, gets the community
 * set: never an error, because detection working is worth more than an
 * advanced rule firing.
 */
export function registryForHost(host: EvaluatorHost, home?: string): RuleRegistry {
  if (!HOST_TIERS[host].includes("advanced")) return loadRegistry(home);
  const result = loadAdvancedRules(home);
  return loadRegistry(home, { advanced: result.rules });
}

export interface EvaluatorOptions {
  host: EvaluatorHost;
  newEventId: () => string;
  /** Defaults to registryForHost(host, home). */
  registry?: RuleRegistry;
  /** OMNODEX_HOME, for the advanced bundle when this host runs one. */
  home?: string;
  /** Recent events kept per session for sequence rules. */
  windowSize?: number;
  /**
   * Workspace roots for a working directory. Defaults to a cached resolver
   * over the cwd, its git checkouts, and configured workspace_roots.
   */
  workspaceRoots?: WorkspaceRootsFn;
  /**
   * Persistent state for machine-scope rules. Without it they fall back to
   * session scope.
   */
  machineState?: MachineState;
  /** The user's home directory, for ~ in paths. Defaults to the OS's. */
  userHome?: string;
  /**
   * Fingerprints matched credential values, so policy entries can name one.
   * Defaults to this machine's salted fingerprint when `home` is set; null
   * records none.
   */
  fingerprint?: ((value: string) => string) | null;
  /** The user's watch entries. Defaults to reading them from OMNODEX_HOME, again when they change. */
  watches?: () => readonly PolicyEntry[];
}

export interface EvaluatorStats {
  /** tool.invoked events evaluated (not counting observe()). */
  evaluated: number;
  /** Findings emitted. */
  findings: number;
  /** Findings suppressed because they were already recorded. */
  skipped: number;
  /** Emitted findings per rule_id. */
  byRule: Record<string, number>;
  /** Emitted findings per rule tier. */
  byTier: Record<string, number>;
  /** Rules this analyzer cannot run, left out of the set, with the reason. */
  unreadableRules: { rule_id: string; reason: string }[];
}

export interface EvaluateOptions {
  /**
   * Emit findings only for rules of these classes (of the ones this host
   * runs). Stateful rules still take the event in, so their state stays
   * current.
   */
  classes?: readonly EvaluationClass[];
}

export interface Evaluator {
  /** The rules this host runs, in registry order. */
  readonly rules: readonly RuleDefinition[];
  /**
   * Judge one event. tool.invoked may produce findings; risk.detected seeds
   * deduplication; session.ended releases the session's state; anything
   * else is ignored.
   */
  evaluate(event: TraceEvent, options?: EvaluateOptions): RiskDetectedEvent[];
  /**
   * Take in an event from history without emitting: warms session state
   * (first-seen sets, rate windows, sequence windows) and deduplication, so
   * a host that starts mid-session does not re-fire what it has missed.
   */
  observe(event: TraceEvent): void;
  /** Release everything held for a session. */
  endSession(sessionId: string): void;
  stats(): EvaluatorStats;
}

export function createEvaluator(opts: EvaluatorOptions): Evaluator {
  const allowed = new Set(HOST_CLASSES[opts.host]);
  const unreadableRules: EvaluatorStats["unreadableRules"] = [];
  const readable = (opts.registry ?? registryForHost(opts.host, opts.home)).getRules().filter((r) => {
    const reason = ruleProblem(r);
    if (reason) unreadableRules.push({ rule_id: String(r?.rule_id), reason });
    return !reason;
  });
  const rules = readable.filter((r) => allowed.has(classifyRule(r)));
  const order = new Map(rules.map((r, i) => [r.rule_id, i]));

  // Stateless and stateful rules run in separate engines so observe() can
  // warm state without paying for the stateless majority.
  const ruleClass = new Map(rules.map((r) => [r.rule_id, classifyRule(r)]));
  const eventRules = rules.filter((r) => classifyRule(r) === "event");
  const statefulRules = rules.filter((r) => classifyRule(r) !== "event");
  const fingerprint =
    opts.fingerprint === null ? undefined : (opts.fingerprint ?? (opts.home ? credentialFingerprinter(opts.home) : undefined));
  const eventEngine = new RuleEngine(eventRules, { fingerprint });
  const statefulEngine = new RuleEngine(statefulRules, { windowSize: opts.windowSize, fingerprint });

  const workspaceRoots = opts.workspaceRoots ?? createWorkspaceResolver();
  const home = opts.userHome ?? os.homedir();
  const tempDirs = [os.tmpdir()];
  // How each session's MCP servers are reached, from its session.started.
  const transports = new Map<string, Map<string, McpServerTransport>>();
  // Where each session started: its session.started project path, or the
  // first working directory a call reports. An agent that runs cd moves the
  // cwd its later calls report, but the workspace is still where it began.
  const startDirs = new Map<string, string>();
  const noteStart = (sessionId: string, dir: string | undefined): void => {
    if (dir && !startDirs.has(sessionId) && !isTooBroadForWorkspace(dir, home)) startDirs.set(sessionId, dir);
  };
  // Secrets are remembered by the patterns the remembering rule names; a
  // host with no machine state still remembers them for the length of its run.
  const secretPatterns = rules.flatMap((r) => r.conditions).find((c): c is RememberedSecretCondition => c.type === "remembered_secret")?.patterns;
  const secretState = opts.machineState ?? (secretPatterns ? memoryMachineState() : undefined);
  const contextFor = (event: ToolInvokedEvent): EvaluationContext => {
    if (event.cwd) noteStart(event.session_id, event.cwd);
    const start = startDirs.get(event.session_id);
    // The current directory counts too, unless the agent has moved to the
    // filesystem root or home, which would cover every write.
    const cwdCounts = event.cwd && !(start && isTooBroadForWorkspace(event.cwd, home));
    const roots = [
      ...(cwdCounts ? workspaceRoots(event.cwd!) : []),
      ...(start && start !== event.cwd ? workspaceRoots(start) : []),
    ];
    return {
      workspaceRoots: roots.length ? [...new Set(roots)] : undefined,
      home,
      tempDirs,
      machineState: opts.machineState,
      secretState,
      mcpServerTransport: transports.get(event.session_id)?.get(event.mcp_server),
    };
  };
  const noteSession = (event: TraceEvent): void => {
    if (event.event_type !== "session.started") return;
    noteStart(event.session_id, event.project_path);
    if (event.mcp_server_transports?.length) {
      transports.set(event.session_id, new Map(event.mcp_server_transports.map((t) => [t.name, t])));
    }
  };

  // Read only when a rule looks at them, and only for a call being judged.
  const watches = rules.some((r) => r.conditions.some((c) => c.type === "watched_path"))
    ? (opts.watches ?? watchEntriesLoader(opts.home))
    : null;

  const recorded = new Set<string>();
  const stats: EvaluatorStats = { evaluated: 0, findings: 0, skipped: 0, byRule: {}, byTier: {}, unreadableRules };

  function seed(event: RiskDetectedEvent): void {
    recorded.add(`${event.rule_id}::${event.related_event_id}`);
  }

  function emit(event: ToolInvokedEvent | ToolCompletedEvent | ServerObservedEvent, finding: RiskFinding): RiskDetectedEvent | null {
    // A finding on a call or its result points at the call; one on a server
    // observation, which has no call, at the observation event.
    const related = event.event_type === "server.observed" ? event.event_id : event.tool_call_id;
    const key = `${finding.rule_id}::${related}`;
    if (recorded.has(key)) {
      stats.skipped++;
      return null;
    }
    recorded.add(key);

    const now = new Date().toISOString();
    const risk: RiskDetectedEvent = {
      schema_version: SCHEMA_VERSION,
      event_id: opts.newEventId(),
      session_id: event.session_id,
      occurred_at: now,
      recorded_at: now,
      interceptor: "analyzer",
      event_type: "risk.detected",
      severity: finding.severity,
      category: finding.category,
      description: finding.description,
      related_event_id: related,
      rule_id: finding.rule_id,
      rule_tier: finding.tier,
    };
    if (finding.related_event_ids?.length) {
      risk.related_event_ids = [...finding.related_event_ids, related];
    }
    if (finding.evidence) {
      risk.evidence = { ...finding.evidence, found_at: opts.host === "proxy" ? "capture" : "background" };
    }
    if (finding.credential_fingerprints?.length) risk.credential_fingerprints = finding.credential_fingerprints;

    stats.findings++;
    stats.byRule[finding.rule_id] = (stats.byRule[finding.rule_id] ?? 0) + 1;
    stats.byTier[finding.tier] = (stats.byTier[finding.tier] ?? 0) + 1;
    return risk;
  }

  // After every rule has judged a call, so the call that first reaches a
  // host reads as new to all of them, and whether or not any rule looked.
  const tracksDestinations = rules.some((r) => r.conditions.some((c) => c.type === "destination_first_seen"));
  // Server observations are recorded once per event, for every drift rule.
  // Without machine state they are compared within this evaluator's run, as
  // machine-scope first-seen rules fall back to session scope.
  const tracksServers = rules.some((r) => r.conditions.some((c) => c.type === "server_drift"));
  const serverState = opts.machineState ?? memoryMachineState();
  function noteReached(event: ToolInvokedEvent): void {
    if (!tracksDestinations || !opts.machineState) return;
    const hosts = reachedHosts(event);
    if (hosts.length) opts.machineState.noteDestinations(hosts, event.occurred_at);
  }

  // Secrets are remembered the same way: after every rule has judged the call.
  function noteSecrets(event: ToolInvokedEvent): void {
    if (!secretPatterns || !secretState) return;
    const sightings = findCredentials(JSON.stringify(event.parameters ?? {}), secretPatterns);
    if (sightings.length) secretState.noteSecrets(sightings, reachedHosts(event), event.occurred_at);
  }

  function endSession(sessionId: string): void {
    transports.delete(sessionId);
    startDirs.delete(sessionId);
    eventEngine.endSession(sessionId);
    statefulEngine.endSession(sessionId);
  }

  return {
    rules,

    evaluate(event: TraceEvent, options: EvaluateOptions = {}): RiskDetectedEvent[] {
      switch (event.event_type) {
        case "risk.detected":
          seed(event);
          return [];
        case "session.started":
          noteSession(event);
          return [];
        case "session.ended":
          endSession(event.session_id);
          return [];
        case "tool.invoked": {
          stats.evaluated++;
          const context = { ...contextFor(event), ...(watches ? { watches: watches() } : {}) };
          const wanted = options.classes ? new Set(options.classes) : null;
          const findings = [
            ...(!wanted || wanted.has("event") ? eventEngine.evaluate(event, context) : []),
            ...statefulEngine.evaluate(event, context),
          ].filter((f) => !wanted || wanted.has(ruleClass.get(f.rule_id) ?? "event"));
          noteReached(event);
          noteSecrets(event);
          // Registry order, as a single engine would have produced them.
          findings.sort((a, b) => (order.get(a.rule_id) ?? 0) - (order.get(b.rule_id) ?? 0));
          const out: RiskDetectedEvent[] = [];
          for (const finding of findings) {
            const risk = emit(event, finding);
            if (risk) out.push(risk);
          }
          return out;
        }
        case "tool.completed": {
          // Results are judged by stateless rules only, on the markers
          // capture recorded for them.
          if (!event.output_credentials?.length) return [];
          if (options.classes && !options.classes.includes("event")) return [];
          const out: RiskDetectedEvent[] = [];
          for (const finding of eventEngine.evaluateCompletion(event)) {
            const risk = emit(event, finding);
            if (risk) out.push(risk);
          }
          return out;
        }
        case "server.observed": {
          // A host told to leave machine rules to the capture path does not
          // record the observation either: recording it first would make
          // the capture path's comparison see no change.
          if (!tracksServers || (options.classes && !options.classes.includes("machine"))) return [];
          const drift = serverState.noteServerObservation(event);
          const out: RiskDetectedEvent[] = [];
          for (const finding of statefulEngine.evaluateObservation(event, drift)) {
            const risk = emit(event, finding);
            if (risk) out.push(risk);
          }
          return out;
        }
        default:
          return [];
      }
    },

    observe(event: TraceEvent): void {
      noteSession(event);
      if (event.event_type === "risk.detected") seed(event);
      else if (event.event_type === "tool.invoked") {
        statefulEngine.evaluate(event, contextFor(event));
        noteReached(event);
        noteSecrets(event);
      }
    },

    endSession,

    stats(): EvaluatorStats {
      return {
        ...stats,
        byRule: { ...stats.byRule },
        byTier: { ...stats.byTier },
        unreadableRules: [...stats.unreadableRules],
      };
    },
  };
}

/**
 * A starting directory too broad to be a workspace: the filesystem root or
 * the user's home. Desktop apps can start an MCP server there, and taking
 * it as the workspace would put almost every write inside it.
 */
function isTooBroadForWorkspace(dir: string, home: string): boolean {
  const norm = (p: string) => p.replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();
  const d = norm(dir);
  return d === "" || /^[a-z]:$/.test(d) || d === norm(home);
}
