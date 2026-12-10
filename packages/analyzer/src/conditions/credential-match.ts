// Copyright (c) 2026 Omnodex, LLC. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Omnodex, licensed under the GNU Affero General
// Public License v3.0. You may obtain a copy at https://omnodex.com/licensing
// A commercial license is available for use without copyleft obligations.
/**
 * credential_match condition evaluator.
 *
 * Scans the JSON-serialized event parameters for credential-like patterns.
 * Returns a single MatchContext with all found credential type labels joined,
 * or an empty array when no credentials are detected.
 *
 * The actual credential values are never stored. Only the type labels (e.g.
 * "aws-key", "bearer") appear in risk findings so the event log itself never
 * becomes a credential store.
 */

import type { ToolInvokedEvent } from "@omnodex/shared";
import type { CredentialMatchCondition, MatchContext } from "../types.js";
import { compiled } from "./regex-cache.js";
import { credentialRole, isCredentialProvider, normalizeAction, urlDestinations } from "../action.js";
import { extractStagedContent } from "./scope.js";
import { SECRET_MARKER_PREFIX, findSecretMarkers } from "../secret-marker.js";

/**
 * Scan a string for credential patterns and return the unique set of
 * matched type labels.
 *
 * Patterns are global and case-insensitive unless case_sensitive is set.
 * When a group index is specified, that capture group's value is used to
 * determine whether the match is non-trivially short, reducing false
 * positives on key= assignments with empty values.
 */
export function findCredentialTypes(
  text: string,
  patterns: CredentialMatchCondition["patterns"],
): string[] {
  return [...new Set(findCredentials(text, patterns).map((c) => c.type))];
}

/** One credential found in a text: its type label and the matched value. */
export interface CredentialSighting {
  type: string;
  value: string;
}

/**
 * The credentials in a text, with their values, by pattern and then by
 * position. A value is reported once, under the first pattern that matches
 * it, so a list that puts vendor formats before generic ones labels a key
 * by its vendor rather than as a bearer token or assignment. For showing a
 * user their own data locally (the dashboard masks the value); risk
 * findings record only the type labels.
 */
export function findCredentials(
  text: string,
  patterns: CredentialMatchCondition["patterns"],
): CredentialSighting[] {
  const found: CredentialSighting[] = [];
  for (const { regex, type, group, check, case_sensitive } of patterns) {
    const re = compiled(regex, case_sensitive ? "g" : "gi");
    let m;
    while ((m = re.exec(text)) !== null) {
      const value = group !== undefined ? (m[group] ?? "") : m[0];
      // Skip trivially short matches to reduce noise from partial patterns.
      if (value.length < 4) continue;
      if (check === "secret" && !looksLikeSecret(value)) continue;
      if (check === "placeholder" && isPlaceholder(value)) continue;
      if (check === "prefixed" && !looksLikeVendorKey(value)) continue;
      if (check === "generated" && !looksGenerated(value)) continue;
      if (found.some((c) => c.value === value)) continue;
      found.push({ type, value });
    }
  }
  // A credential masked at capture reads as one of its type, with the marker
  // as its value, but only for patterns that look for that type: a rule
  // about wallet commands or reverse shells must not match a masked token.
  if (text.includes(SECRET_MARKER_PREFIX)) {
    const types = new Set(patterns.map((p) => p.type));
    for (const { marker, type } of findSecretMarkers(text)) {
      if (!types.has(type)) continue;
      if (!found.some((c) => c.value === marker)) found.push({ type, value: marker });
    }
  }
  return found;
}

/**
 * Words that mark a value as a stand-in rather than a secret. Matched
 * case-insensitively anywhere in the value.
 */
const PLACEHOLDER_WORDS = [
  "example", "sample", "placeholder", "dummy", "fake", "notreal", "notareal",
  "redacted", "changeme", "your", "xxxx", "****", "...",
];

/**
 * Vendor documentation keys that appear in docs, tutorials and tests, never
 * as live credentials. Stored without their vendor prefix so the literal is
 * not itself a credential-shaped string.
 */
const DOCUMENTATION_KEYS = [
  "4eC39HqLyjWDarjtT1zdp7dc", // Stripe API docs
  "16C7e42F292c6912E7710c838347Ae178B4a", // GitHub token docs
  "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", // jwt.io example signature
];

/**
 * Values that name something in code rather than hold a secret, as in
 * `argon2id({ password: passphrase })` or `password = null`.
 */
const CODE_REFERENCES = new Set([
  "passphrase", "password", "passwd", "pass", "pwd", "secret", "token", "value", "input",
  "undefined", "null", "none", "true", "false", "required", "string",
]);

/**
 * True when a value is a stand-in: a variable or template reference, an
 * angle-bracket or placeholder word, one character repeated, a run of
 * consecutive letters or digits ("abcdef", "123456"), words joined by
 * underscores or hyphens ("dev_stream_token_1"), or a code identifier.
 */
export function isPlaceholder(value: string): boolean {
  // A masked credential is reported as its own type, not as a password.
  if (value.includes(SECRET_MARKER_PREFIX)) return true;
  if (/^[$%]|\$\{|\$\(|\{\{|<|>/.test(value)) return true;
  if (/(.)\1{5,}/.test(value)) return true;
  if (hasSequentialRun(value, 6)) return true;
  // Readable words, optionally ending in a short number: an identifier.
  if (/^[a-z]+(?:[_-][a-z]+)+(?:[_-]?\d{1,4})?$/i.test(value)) return true;
  if (CODE_REFERENCES.has(value.toLowerCase()) || /^[a-z]+(?:[A-Z][a-z]+)+$/.test(value)) return true;
  const lower = value.toLowerCase();
  return PLACEHOLDER_WORDS.some((w) => lower.includes(w));
}

/** True when the value holds `length` consecutive ascending letters or digits. */
function hasSequentialRun(value: string, length: number): boolean {
  const lower = value.toLowerCase();
  let run = 1;
  for (let i = 1; i < lower.length; i++) {
    const step = lower.charCodeAt(i) - lower.charCodeAt(i - 1);
    const sameClass = /[a-z]/.test(lower[i]!) === /[a-z]/.test(lower[i - 1]!);
    run = step === 1 && sameClass && /[a-z0-9]/.test(lower[i]!) ? run + 1 : 1;
    if (run >= length) return true;
  }
  return false;
}

/**
 * True when a matched value plausibly is a live secret: not a placeholder,
 * not a documentation key, and a mix of letters and digits, which every
 * generated token has and prose does not.
 */
export function looksLikeSecret(value: string): boolean {
  if (isPlaceholder(value)) return false;
  if (DOCUMENTATION_KEYS.some((k) => value.includes(k))) return false;
  return /[A-Za-z]/.test(value) && /[0-9]/.test(value);
}

/**
 * True when a vendor-format match plausibly is a live key. The prefix and
 * fixed length already rule out prose, so only stand-ins are skipped:
 * references, runs, placeholder words and documentation keys. Unlike
 * looksLikeSecret it accepts letters alone, as Hugging Face tokens are.
 */
export function looksLikeVendorKey(value: string): boolean {
  if (/\$\{|\$\(|\{\{|<|>/.test(value)) return false;
  if (/(.)\1{5,}/.test(value) || hasSequentialRun(value, 6)) return false;
  if (DOCUMENTATION_KEYS.some((k) => value.includes(k))) return false;
  const lower = value.toLowerCase();
  return !PLACEHOLDER_WORDS.some((w) => lower.includes(w));
}

/**
 * Shapes of generated values that are not secrets: git object and sha256
 * hashes, UUIDs, and package integrity strings.
 */
const NOT_SECRET_SHAPES = [
  /^[0-9a-f]{40}$/i,
  /^[0-9a-f]{64}$/i,
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
  /^sha(?:1|256|384|512)-/i,
];

/** Shannon entropy of a string, in bits per character. */
function entropy(value: string): number {
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let bits = 0;
  for (const n of counts.values()) {
    const p = n / value.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

/**
 * True when a value with no vendor format looks machine-made enough to be a
 * key or token: it passes looksLikeSecret, has at least three bits of
 * entropy per character, and is not a hash, UUID, integrity string or file
 * path.
 */
export function looksGenerated(value: string): boolean {
  if (!looksLikeSecret(value)) return false;
  if (NOT_SECRET_SHAPES.some((re) => re.test(value))) return false;
  if (/^(?:\.{0,2}\/|~)/.test(value) || /\.[a-z]{2,4}$/i.test(value)) return false;
  return entropy(value) >= 3;
}

/**
 * Evaluate a credential_match condition against a tool.invoked event.
 *
 * Returns a single-element array with the matched credential types when
 * credentials are found, or an empty array when none are detected.
 *
 * With scope "all" (the default) every parameter is scanned. With a list of
 * scopes only those texts are: "exec" is the command a shell tool runs,
 * "staged" is content written into a script or config file, "target" is
 * the file paths the call reads or writes. A staged match
 * carries the file's path, so the engine can report it as written, not run.
 */
export function evaluateCredentialMatch(
  condition: CredentialMatchCondition,
  event: ToolInvokedEvent,
): Partial<MatchContext>[] {
  const scope = condition.scope ?? "all";
  if (scope === "all") {
    let text = JSON.stringify(event.parameters);
    if (condition.include_destination_hosts) {
      // Keep the original literal/text checks, including staged scripts and
      // metadata-bearing names. Add canonical URL hosts from every field,
      // plus hosts in executable network arguments and /dev/tcp paths.
      const hosts = [...urlDestinations(text), ...normalizeAction(event).destinations].map((d) => d.host);
      text += `\n${[...new Set(hosts)].join("\n")}`;
    }
    let sightings = findCredentials(text, condition.patterns);
    if (condition.provider_auth === "skip") sightings = withoutProviderAuth(event, sightings);
    if (condition.report) sightings = sightings.filter((s) => condition.report!.includes(s.type));
    return found(sightings);
  }

  if (scope.includes("sql")) {
    // Inspect statement values individually. Joining fields could invent a
    // signature across two unrelated statements. Never scan documentation,
    // bindings, labels or metadata, even if they contain SQL examples.
    const types = new Set<string>();
    for (const key of ["sql", "query", "statement", "sql_query", "query_text", "statements", "queries"]) {
      const value = event.parameters[key];
      const statements = typeof value === "string" ? [value] : Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
      for (const text of statements) {
        for (const type of findCredentialTypes(text, condition.patterns)) types.add(type);
      }
    }
    if (types.size > 0) return [{ credential_types: [...types] }];
  }

  if (scope.includes("exec")) {
    const command = normalizeAction(event).command;
    if (command !== null) {
      const hit = found(findCredentials(command, condition.patterns));
      if (hit.length > 0) return hit;
    }
  }
  if (scope.includes("target")) {
    const hit = found(findCredentials(normalizeAction(event).paths.join("\n"), condition.patterns));
    if (hit.length > 0) return hit;
  }
  if (scope.includes("staged")) {
    for (const { path, text } of extractStagedContent(event)) {
      const normalized = path.replace(/\\/g, "/");
      const patterns = condition.patterns.filter((p) =>
        !p.exclude_staged_paths?.some((regex) => compiled(regex).test(normalized)),
      );
      const hit = found(findCredentials(text, patterns));
      if (hit.length > 0) return [{ ...hit[0], staged_path: path }];
    }
  }
  return [];
}

/**
 * The sightings left once credentials the call sends as authentication (a
 * header or the URL) to their own service are dropped. Every host the call
 * reaches must belong to that service, and every label for the same value
 * goes with it.
 */
function withoutProviderAuth(event: ToolInvokedEvent, sightings: CredentialSighting[]): CredentialSighting[] {
  const hosts = normalizeAction(event).destinations
    .filter((d) => d.ipClass !== "loopback")
    .map((d) => d.host);
  if (hosts.length === 0) return sightings;
  const routine = new Set<string>();
  for (const { type, value } of sightings) {
    if (!hosts.every((h) => isCredentialProvider(type, h))) continue;
    const role = credentialRole(event, value);
    if (role === "auth-header" || role === "url") routine.add(value);
  }
  return sightings.filter((s) => !routine.has(s.value));
}

/**
 * One context for a set of sightings: the unique type labels, and the
 * sightings themselves for sequence bindings. Empty when nothing matched.
 */
function found(sightings: CredentialSighting[]): Partial<MatchContext>[] {
  if (sightings.length === 0) return [];
  return [{ credential_types: [...new Set(sightings.map((c) => c.type))], credential_sightings: sightings }];
}
