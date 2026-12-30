// Copyright (c) 2026 Omnodex, LLC. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Omnodex, licensed under the GNU Affero General
// Public License v3.0. You may obtain a copy at https://omnodex.com/licensing
// A commercial license is available for use without copyleft obligations.
/**
 * @omnodex/sync-encryptor -- shim cloud push
 *
 * Lightweight cloud event push for hook shims. Encrypts a single event
 * with a cached streaming key and POSTs it to the cloud API. Designed
 * for short-lived shim processes: reads credentials and cached key from
 * disk, avoids expensive Argon2id re-derivation on every invocation.
 *
 * Fire-and-forget: errors are swallowed so the shim never blocks the
 * host AI agent. The local JSONL event log remains the source of truth;
 * cloud push is best-effort real-time delivery.
 *
 * Gated: while the relay reports that no dashboard is watching, pushes are
 * skipped for a growing back-off window (see live-gate.ts), so an unwatched
 * machine costs a few requests an hour rather than one per event.
 *
 * Deferred: a hook the agent waits on (a synchronous PreToolUse in
 * guardrails mode) queues its events with deferLivePush instead of pushing,
 * so the agent never waits on the network. The next push from this machine
 * sends the queue first.
 *
 * Key caching:
 *   - Derived streaming key (raw bytes + key_id) is cached to
 *     OMNODEX_HOME/streaming-key-cache.json.
 *   - Cache is keyed by SHA-256(passphrase || customer_id). If
 *     credentials change, the cache is invalidated and re-derived.
 *   - Argon2id (64MB, 3 iterations) runs only on cache miss (~200-500ms).
 *   - Cache hit path is <5ms (JSON parse + AES-GCM import).
 */

import { resolveApiUrl } from "./api-url.js";
import { appendFile, readFile, rename, unlink, writeFile, mkdir } from "node:fs/promises";
import { join } from "node:path";
import { webcrypto } from "node:crypto";
import type { TraceEvent } from "@omnodex/shared";
import { outboundEvents } from "@omnodex/event-log";
import { deriveStreamingKey, computeKeyId } from "./crypto.js";
import type { AesGcmKey } from "./crypto.js";
import { encrypt } from "./crypto.js";
import { readOrFetchLicense } from "./license-cache.js";
import { livePushAllowed, livePushOutcome, recordLivePush } from "./live-gate.js";

const subtle = webcrypto.subtle;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

interface StreamConfig {
  api_token: string;
  passphrase: string;
  api_url?: string;
}

interface KeyCache {
  /** SHA-256 hex of (passphrase + customer_id) for invalidation. */
  credentials_hash: string;
  /** Base64-encoded raw AES-256-GCM key bytes. */
  key_raw: string;
  /** First 8 hex chars of SHA-256(key). */
  key_id: string;
  /** ISO timestamp of when the key was derived. */
  cached_at: string;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async function sha256Hex(input: string): Promise<string> {
  const hash = await subtle.digest(
    "SHA-256",
    new TextEncoder().encode(input),
  );
  return Array.from(new Uint8Array(hash), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}

function uint8ToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  // Use Buffer in Node.js for reliable base64
  return Buffer.from(bytes).toString("base64");
}

function base64ToUint8(b64: string): Uint8Array {
  return new Uint8Array(Buffer.from(b64, "base64"));
}

// ---------------------------------------------------------------------------
// Credential + cache readers
// ---------------------------------------------------------------------------

async function readStreamConfig(
  omnodexHome: string,
): Promise<StreamConfig | null> {
  try {
    const raw = await readFile(join(omnodexHome, "stream-config.json"), "utf-8");
    const parsed = JSON.parse(raw) as StreamConfig & { stream_secret?: string };
    // `stream_secret` is the current key; `passphrase` is the older name.
    const passphrase = parsed.stream_secret || parsed.passphrase;
    if (!parsed.api_token || !passphrase) return null;
    return { ...parsed, passphrase };
  } catch {
    return null;
  }
}

async function readKeyCache(omnodexHome: string): Promise<KeyCache | null> {
  try {
    const raw = await readFile(
      join(omnodexHome, "streaming-key-cache.json"),
      "utf-8",
    );
    return JSON.parse(raw) as KeyCache;
  } catch {
    return null;
  }
}

async function writeKeyCache(
  omnodexHome: string,
  cache: KeyCache,
): Promise<void> {
  await mkdir(omnodexHome, { recursive: true });
  await writeFile(
    join(omnodexHome, "streaming-key-cache.json"),
    JSON.stringify(cache, null, 2) + "\n",
    { mode: 0o600 },
  );
}

// ---------------------------------------------------------------------------
// Key resolution (cached or freshly derived)
// ---------------------------------------------------------------------------

async function resolveStreamingKey(
  passphrase: string,
  customerId: string,
  omnodexHome: string,
): Promise<{ key: AesGcmKey; keyId: string }> {
  const credHash = await sha256Hex(passphrase + "\0" + customerId);

  // Try cached key
  const cached = await readKeyCache(omnodexHome);
  if (cached && cached.credentials_hash === credHash) {
    const rawBytes = base64ToUint8(cached.key_raw);
    const key = await subtle.importKey(
      "raw",
      rawBytes,
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt"],
    );
    return { key, keyId: cached.key_id };
  }

  // Cache miss: derive (expensive Argon2id + HKDF)
  const key = await deriveStreamingKey(passphrase, customerId);
  const keyId = await computeKeyId(key);

  // Export and cache for future shim invocations
  const rawExported = new Uint8Array(await subtle.exportKey("raw", key));
  const cacheEntry: KeyCache = {
    credentials_hash: credHash,
    key_raw: Buffer.from(rawExported).toString("base64"),
    key_id: keyId,
    cached_at: new Date().toISOString(),
  };
  await writeKeyCache(omnodexHome, cacheEntry).catch(() => {});

  return { key, keyId };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Push a single trace event to the Omnodex cloud API.
 *
 * Designed for hook shims: reads credentials from disk, uses a cached
 * streaming key, encrypts the event, and POSTs it. Fire-and-forget --
 * never throws or blocks the caller. Returns true if the push was
 * attempted, false if skipped (no credentials, wrong tier, the live gate
 * is closed because no one is watching, etc.).
 *
 * @param events - One or more trace events to push.
 * @param omnodexHome - Path to OMNODEX_HOME (e.g. ~/.omnodex).
 * @param timeoutMs - Network timeout in ms. Default: 3000.
 */
export const DEFERRED_PUSH_FILE = "live-push-deferred.jsonl";
/** Most deferred events kept; older ones are left to the sync blob. */
const MAX_DEFERRED = 500;

/**
 * Queue events for the next live push from this machine, with no network
 * request. Appending a few lines is safe across concurrent hook processes.
 * Never throws.
 */
export async function deferLivePush(events: TraceEvent[], omnodexHome: string): Promise<void> {
  if (events.length === 0) return;
  try {
    await mkdir(omnodexHome, { recursive: true });
    await appendFile(join(omnodexHome, DEFERRED_PUSH_FILE), events.map((e) => JSON.stringify(e) + "\n").join(""));
  } catch {
    // Best effort: the events are in the local log and the next sync blob.
  }
}

/**
 * Take the deferred events, oldest first. The queue is renamed before it is
 * read, so events deferred meanwhile wait for the push after this one.
 */
export async function takeDeferredPush(omnodexHome: string): Promise<TraceEvent[]> {
  const file = join(omnodexHome, DEFERRED_PUSH_FILE);
  const taking = `${file}.${process.pid}.take`;
  try {
    await rename(file, taking);
  } catch {
    return [];
  }
  let text = "";
  try {
    text = await readFile(taking, "utf8");
  } catch {
    return [];
  } finally {
    await unlink(taking).catch(() => undefined);
  }
  const events: TraceEvent[] = [];
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    try {
      events.push(JSON.parse(line) as TraceEvent);
    } catch {
      // A torn line from a crash mid-append: skip it.
    }
  }
  return events.slice(-MAX_DEFERRED);
}

export async function pushEventsToCloud(
  events: TraceEvent[],
  omnodexHome: string,
  timeoutMs = 3000,
): Promise<boolean> {
  try {
    // Events a hook deferred go out first, in the order they happened.
    const deferred = await takeDeferredPush(omnodexHome);
    if (deferred.length > 0) events = [...deferred, ...events];
    // 0. Nothing recorded under a capture pause leaves the machine.
    events = await outboundEvents(events, omnodexHome);
    if (events.length === 0) return false;

    // Skip while the relay has said no one is watching (one small read)
    if (!(await livePushAllowed(omnodexHome))) return false;

    // 1. Read credentials
    const config = await readStreamConfig(omnodexHome);
    if (!config) return false;

    const apiUrl = (await resolveApiUrl(omnodexHome)).apiUrl.replace(/\/$/, "");

    // 2. Read the cached license for customer_id and feature check,
    //    fetching it once if this home has none yet
    const license = await readOrFetchLicense(omnodexHome, {
      apiToken: config.api_token,
      apiUrl,
      timeoutMs,
    });
    if (!license) return false;

    const { customer_id, features } = license;
    if (!features.includes("live_streaming")) return false;

    // 3. Resolve streaming key (cached or freshly derived)
    const { key, keyId } = await resolveStreamingKey(
      config.passphrase,
      customer_id,
      omnodexHome,
    );

    // 4. Encrypt each event
    const encryptedEvents: Array<{
      event_id: string;
      iv: string;
      ct: string;
      key_id: string;
      ts: number;
    }> = [];

    for (const event of events) {
      const plaintext = new TextEncoder().encode(JSON.stringify(event));
      const { ciphertext, iv } = await encrypt(key, plaintext);
      encryptedEvents.push({
        event_id: event.event_id,
        iv: uint8ToBase64(iv),
        ct: uint8ToBase64(ciphertext),
        key_id: keyId,
        ts: Date.now(),
      });
    }

    // 5. POST to cloud API (fire-and-forget with timeout)
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const res = await fetch(apiUrl + "/api/v1/sync/events", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer " + config.api_token,
        },
        body: JSON.stringify({
          key_id: keyId,
          events: encryptedEvents,
        }),
        signal: controller.signal,
      });
      await recordLivePush(omnodexHome, await livePushOutcome(res));
    } catch (err) {
      await recordLivePush(omnodexHome, "failed");
      throw err;
    } finally {
      clearTimeout(timer);
    }

    return true;
  } catch {
    // Fire-and-forget: silently swallow all errors
    return false;
  }
}
