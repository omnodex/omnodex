/**
 * An address given to the CLI is honored on a machine that has never
 * connected, and it is not replaced by the one a device code reply names.
 */

import { test } from "node:test";
import * as assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { promises as fs } from "node:fs";
import { createServer } from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { apiUrlAfterDeviceReply, DEFAULT_API_URL, resolveApiUrl } from "../../sync-encryptor/dist/api-url.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(here, "..", "dist", "index.js");
const PRELOAD = path.join(here, "helpers", "loopback-only.cjs").replace(/\\/g, "/");

async function tmpDir(t) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "omnodex-api-url-"));
  t.after(() => fs.rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));
  return dir;
}

/** A gateway that approves the device code at once and names the production API in its reply. */
async function localGateway(t) {
  const paths = [];
  const server = createServer((req, res) => {
    paths.push(req.url);
    req.resume();
    const reply = (status, body) => {
      res.writeHead(status, { "content-type": "application/json", connection: "close" });
      res.end(JSON.stringify(body));
    };
    if (req.url === "/api/v1/device/code") {
      reply(200, { device_code: "dc", user_code: "ABCD-EFGH", verification_url: "http://localhost/device", expires_in: 60, interval: 0 });
    } else if (req.url === "/api/v1/device/token") {
      reply(200, { api_token: "omx_test_local", customer_id: "cus_test", api_url: DEFAULT_API_URL });
    } else {
      reply(404, { message: "not found" });
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  return { url: `http://127.0.0.1:${server.address().port}`, paths };
}

/** Run the built CLI in a fresh home and report every outbound connection it tried. */
async function runCli(root, args, extraEnv = {}) {
  const home = path.join(root, "home");
  const outbound = path.join(root, "outbound.log");
  const env = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    OMNODEX_HOME: path.join(home, ".omnodex"),
    OMNODEX_SINGLE_ROOT: "1",
    OMNODEX_NO_UPDATE_CHECK: "1",
    OMNODEX_TEST_OUTBOUND: outbound,
    NODE_OPTIONS: `${process.env.NODE_OPTIONS ?? ""} --require "${PRELOAD}"`,
  };
  for (const name of ["OMNODEX_API_URL", "OMNODEX_API_TOKEN", "OMNODEX_STREAM_SECRET", "OMNODEX_SYNC_PASSPHRASE", "CLAUDE_CONFIG_DIR"]) delete env[name];
  Object.assign(env, extraEnv);

  const child = spawn(process.execPath, [CLI, ...args], { env, cwd: root, stdio: ["pipe", "pipe", "pipe"] });
  child.stdin.end();
  let out = "";
  child.stdout.on("data", (d) => (out += d));
  child.stderr.on("data", (d) => (out += d));
  const timer = setTimeout(() => child.kill(), 60000);
  await new Promise((resolve) => child.on("close", resolve));
  clearTimeout(timer);
  return {
    out,
    outbound: await fs.readFile(outbound, "utf-8").catch(() => ""),
    saved: async () => JSON.parse(await fs.readFile(path.join(env.OMNODEX_HOME, "stream-config.json"), "utf-8")),
  };
}

async function assertStayedLocal(run, gateway) {
  assert.equal(run.outbound, "", run.out);
  assert.ok(gateway.paths.includes("/api/v1/device/token"), run.out);
  const config = await run.saved();
  assert.equal(config.api_token, "omx_test_local", run.out);
  assert.equal(config.api_url, gateway.url);
}

test("connect in a fresh home uses OMNODEX_API_URL and keeps it after approval", async (t) => {
  const gateway = await localGateway(t);
  const run = await runCli(await tmpDir(t), ["connect"], { OMNODEX_API_URL: gateway.url });
  await assertStayedLocal(run, gateway);
});

test("--api is kept over the address in the device reply", async (t) => {
  const gateway = await localGateway(t);
  const run = await runCli(await tmpDir(t), ["connect", "--api", gateway.url]);
  await assertStayedLocal(run, gateway);
});

test("connect uses a saved api_url that has no token beside it", async (t) => {
  const gateway = await localGateway(t);
  const root = await tmpDir(t);
  const home = path.join(root, "home", ".omnodex");
  await fs.mkdir(home, { recursive: true });
  await fs.writeFile(path.join(home, "stream-config.json"), JSON.stringify({ api_url: gateway.url }));
  await assertStayedLocal(await runCli(root, ["connect"]), gateway);
});

test("the connect step after install uses OMNODEX_API_URL", async (t) => {
  const gateway = await localGateway(t);
  const root = await tmpDir(t);
  const project = path.join(root, "project");
  await fs.mkdir(project);
  const run = await runCli(root, ["install", "--hooks", "--this-project", "claude-code", project], { OMNODEX_API_URL: gateway.url, OMNODEX_TEST_TTY: "1" });
  await assertStayedLocal(run, gateway);
});

test("flag, then environment, then saved address, then default", async (t) => {
  const home = await tmpDir(t);
  const before = process.env.OMNODEX_API_URL;
  t.after(() => {
    if (before === undefined) delete process.env.OMNODEX_API_URL;
    else process.env.OMNODEX_API_URL = before;
  });
  delete process.env.OMNODEX_API_URL;
  const save = (api_url) => fs.writeFile(path.join(home, "stream-config.json"), JSON.stringify({ api_token: "", api_url }));

  assert.deepEqual(await resolveApiUrl(home), { apiUrl: DEFAULT_API_URL, source: "default" });
  await save(DEFAULT_API_URL);
  assert.equal((await resolveApiUrl(home)).source, "default", "connecting saves the default, which nobody chose");
  await save("http://localhost:1");
  assert.deepEqual(await resolveApiUrl(home), { apiUrl: "http://localhost:1", source: "config" });
  process.env.OMNODEX_API_URL = "http://localhost:2";
  assert.deepEqual(await resolveApiUrl(home), { apiUrl: "http://localhost:2", source: "env" });
  assert.deepEqual(await resolveApiUrl(home, "http://localhost:3"), { apiUrl: "http://localhost:3", source: "flag" });

  const unset = { apiUrl: DEFAULT_API_URL, source: "default" };
  assert.equal(apiUrlAfterDeviceReply(unset, "https://other.example"), "https://other.example");
  assert.equal(apiUrlAfterDeviceReply(unset, undefined), DEFAULT_API_URL);
  assert.equal(apiUrlAfterDeviceReply({ apiUrl: "http://localhost:3", source: "flag" }, DEFAULT_API_URL), "http://localhost:3");
});
