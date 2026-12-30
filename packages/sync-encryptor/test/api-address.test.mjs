// Validation: which API address the background paths use
//
// Live push, background sync and the refresh jobs resolve the address the same
// way the CLI commands do: OMNODEX_API_URL, then the saved api_url, then the
// default. fetch is replaced for the whole file, so nothing is contacted.
//
// Run: node --test packages/sync-encryptor/test/api-address.test.mjs

import { after, afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { appendFile, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { randomUUID } from "node:crypto";
import { DEFAULT_API_URL } from "../dist/api-url.js";
import { refreshStaleLicense, sendHeartbeat, startBackgroundSync, submitSignals, submitUsage } from "../dist/auto-sync.js";
import { pushEventsToCloud } from "../dist/shim-push.js";
import { refreshRuleBundle } from "../dist/rules-refresh.js";
import { refreshGuardrailsModule } from "../dist/guardrails-refresh.js";
import { pullAccountPolicy } from "../dist/account-policy.js";
import { sendFindingNotifications } from "../dist/finding-notify.js";
import { addAdvancedUsage } from "../dist/advanced-usage.js";
import { RULE_SIGNALS_LOG } from "../dist/rule-signals.js";

const ENV_URL = "http://localhost:1";
const SAVED_URL = "http://localhost:2";

const realFetch = globalThis.fetch;
const envBefore = process.env.OMNODEX_API_URL;
let requested = [];
globalThis.fetch = async (url) => {
  requested.push(String(url));
  return new Response("{}", { status: 503 });
};

const homes = [];
afterEach(async () => {
  requested = [];
  await Promise.all(homes.splice(0).map((h) => rm(h, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 })));
});
after(() => {
  globalThis.fetch = realFetch;
  if (envBefore === undefined) delete process.env.OMNODEX_API_URL;
  else process.env.OMNODEX_API_URL = envBefore;
});

/** A connected home; `tier` also writes a fresh license cache. */
async function connectedHome({ savedUrl, tier } = {}) {
  const home = await mkdtemp(path.join(os.tmpdir(), "omnodex-api-address-"));
  homes.push(home);
  const config = { api_token: "omx_test_case", passphrase: "case-passphrase", ...(savedUrl ? { api_url: savedUrl } : {}) };
  await writeFile(path.join(home, "stream-config.json"), JSON.stringify(config));
  if (tier) {
    const response = { customer_id: "cust_case", tier, features: ["encrypted_sync", "live_streaming"] };
    await writeFile(path.join(home, "license-cache.json"), JSON.stringify({ response, fetched_at: Date.now() }));
  }
  return home;
}

const event = () => ({ event_id: randomUUID(), event_type: "session.started", session_id: "s1", occurred_at: new Date().toISOString() });

const PATHS = {
  "live push": async (opts) => pushEventsToCloud([event()], await connectedHome({ ...opts, tier: "hosted" })),
  "live push with no license cached": async (opts) => pushEventsToCloud([event()], await connectedHome(opts)),
  "background sync gate": async (opts) =>
    startBackgroundSync({ home: await connectedHome(opts), scriptPath: "unused", spawnFn: () => {} }),
  "license refresh": async (opts) => refreshStaleLicense(await connectedHome(opts)),
  "usage submission": async (opts) => {
    const home = await connectedHome(opts);
    await addAdvancedUsage(home, { evaluated: 1, findings: 0 });
    await submitUsage(home);
  },
  "rule signal submission": async (opts) => {
    const home = await connectedHome(opts);
    const line = { day: new Date().toISOString().slice(0, 10), rule_id: "RULE_A", kind: "would_block" };
    await writeFile(path.join(home, RULE_SIGNALS_LOG), JSON.stringify(line) + "\n");
    await submitSignals(home);
  },
  "monitoring heartbeat": async (opts) => sendHeartbeat(await connectedHome(opts)),
  "rule bundle refresh": async (opts) => refreshRuleBundle(await connectedHome({ ...opts, tier: "pro" })),
  "guardrails refresh": async (opts) => refreshGuardrailsModule(await connectedHome({ ...opts, tier: "pro" })),
  "account policy pull": async (opts) => pullAccountPolicy(await connectedHome({ ...opts, tier: "pro" })),
  "finding notifications": async (opts) => {
    const home = await connectedHome({ ...opts, tier: "hosted" });
    const sessions = path.join(home, "event-log", "sessions");
    await mkdir(sessions, { recursive: true });
    await sendFindingNotifications(home);
    const finding = {
      event_type: "risk.detected", session_id: "s1", severity: "CRITICAL", category: "credential_exfil",
      rule_id: "RULE_A", related_event_id: "call-1", occurred_at: new Date().toISOString(),
    };
    await appendFile(path.join(sessions, "s1.jsonl"), JSON.stringify(finding) + "\n");
    await sendFindingNotifications(home);
  },
};

const CASES = [
  { name: "OMNODEX_API_URL with nothing saved", env: ENV_URL, expected: ENV_URL },
  { name: "OMNODEX_API_URL over the saved default", env: ENV_URL, savedUrl: DEFAULT_API_URL, expected: ENV_URL },
  { name: "OMNODEX_API_URL over another saved address", env: ENV_URL, savedUrl: SAVED_URL, expected: ENV_URL },
  { name: "the saved address", savedUrl: SAVED_URL, expected: SAVED_URL },
  { name: "the default when neither is set", expected: DEFAULT_API_URL },
];

for (const c of CASES) {
  describe(`background requests use ${c.name}`, () => {
    for (const [label, run] of Object.entries(PATHS)) {
      it(label, async () => {
        if (c.env) process.env.OMNODEX_API_URL = c.env;
        else delete process.env.OMNODEX_API_URL;
        await run({ savedUrl: c.savedUrl });
        assert.ok(requested.length > 0, "the path made no request");
        for (const url of requested) assert.equal(new URL(url).origin, c.expected, url);
      });
    }
  });
}
