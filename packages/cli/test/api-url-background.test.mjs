/**
 * A hook run with only OMNODEX_API_URL set pushes and syncs to that address,
 * including from the detached worker it starts, even when the home was
 * connected with the default address.
 */

import { test } from "node:test";
import * as assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { promises as fs } from "node:fs";
import { createServer } from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_API_URL } from "../../sync-encryptor/dist/api-url.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const SHIM = path.join(here, "..", "..", "hooks-provider", "dist", "bin", "claude-hook-shim.js");
const PRELOAD = path.join(here, "helpers", "loopback-only.cjs").replace(/\\/g, "/");

/** A gateway that licenses the stream and accepts everything else. */
async function localGateway(t) {
  const paths = [];
  const server = createServer((req, res) => {
    paths.push(new URL(req.url, "http://localhost").pathname);
    req.resume();
    const license = { customer_id: "cust_case", tier: "hosted", features: ["encrypted_sync", "live_streaming"], ttl_seconds: 86400 };
    res.writeHead(200, { "content-type": "application/json", connection: "close" });
    res.end(JSON.stringify(req.url === "/api/v1/license/validate" ? license : {}));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  return { url: `http://127.0.0.1:${server.address().port}`, paths };
}

async function waitFor(check) {
  const deadline = Date.now() + 60000;
  while (!(await check()) && Date.now() < deadline) await new Promise((r) => setTimeout(r, 100));
}

test("a session's hooks and background worker stay on OMNODEX_API_URL", async (t) => {
  const gateway = await localGateway(t);
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "omnodex-api-url-bg-"));
  t.after(() => fs.rm(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));
  const home = path.join(root, "home");
  const omnodexHome = path.join(home, ".omnodex");
  const outbound = path.join(root, "outbound.log");
  await fs.mkdir(omnodexHome, { recursive: true });
  await fs.writeFile(
    path.join(omnodexHome, "stream-config.json"),
    JSON.stringify({ api_token: "omx_test_case", passphrase: "case-passphrase", api_url: DEFAULT_API_URL }),
  );

  const env = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    OMNODEX_HOME: omnodexHome,
    OMNODEX_SINGLE_ROOT: "1",
    OMNODEX_NO_UPDATE_CHECK: "1",
    OMNODEX_API_URL: gateway.url,
    OMNODEX_TEST_OUTBOUND: outbound,
    NODE_OPTIONS: `${process.env.NODE_OPTIONS ?? ""} --require "${PRELOAD}"`,
  };
  for (const name of ["OMNODEX_API_TOKEN", "OMNODEX_STREAM_SECRET", "OMNODEX_SYNC_PASSPHRASE", "OMNODEX_AUTO_SYNC", "OMNODEX_AUTO_SYNC_CHILD", "CLAUDE_CONFIG_DIR"]) delete env[name];

  for (const hook_event_name of ["SessionStart", "SessionEnd"]) {
    const child = spawn(process.execPath, [SHIM], { env, cwd: root, stdio: ["pipe", "ignore", "ignore"] });
    child.stdin.end(JSON.stringify({ hook_event_name, session_id: "s1", cwd: root }));
    await new Promise((resolve) => child.on("close", resolve));
  }

  const lock = path.join(omnodexHome, "auto-sync.lock");
  const synced = () => gateway.paths.some((p) => p.startsWith("/api/v1/sync/") && p !== "/api/v1/sync/events" && p !== "/api/v1/sync/monitoring/heartbeat");
  await waitFor(async () => synced() && !(await fs.stat(lock).catch(() => null)));

  assert.equal(await fs.readFile(outbound, "utf-8").catch(() => ""), "");
  assert.ok(gateway.paths.includes("/api/v1/license/validate"), gateway.paths.join(" "));
  assert.ok(gateway.paths.includes("/api/v1/sync/events"), `no live push: ${gateway.paths.join(" ")}`);
  assert.ok(synced(), `the background sync never reached the gateway: ${gateway.paths.join(" ")}`);
});
