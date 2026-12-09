// Validation: a Bash call whose output shows tokens (a grep of a settings
// file's env block) reaches the log and the push as markers only, and
// raises a credential-in-output finding at capture.
//
// Run: node --test packages/hooks-provider/test/output-credentials.integration.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { findingsIn, loggedEvents, outputCredentialCases, runShim, scratch } from "../../analyzer/test/helpers/shim-harness.mjs";
import { FAKE } from "../../analyzer/test/fixtures/credentials.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SHIM = path.resolve(__dirname, "../dist/bin/claude-hook-shim.js");

outputCredentialCases(test, assert, {
  shim: SHIM,
  secrets: [FAKE.githubFineGrained, FAKE.github],
  postToolUse: (id, stdout) => ({
    payload: {
      session_id: id,
      cwd: "/tmp/repo",
      hook_event_name: "PostToolUse",
      tool_name: "Bash",
      tool_use_id: `tu-${id}`,
      tool_input: { command: "grep -A3 '\"env\"' ~/.claude/settings.json" },
      tool_response: { stdout, stderr: "", interrupted: false, isImage: false },
    },
  }),
});

const base = (id, hook) => ({ session_id: id, cwd: "/tmp/repo", hook_event_name: hook, tool_use_id: `tu-${id}` });

/** Runs one payload through the shim; returns the completed call and its output findings. */
async function capture(t, payload) {
  const s = await scratch(t);
  const result = await runShim(SHIM, s, payload);
  assert.equal(result.code, 0, result.stderr);
  const logged = await loggedEvents(s.home);
  const json = JSON.stringify(logged);
  assert.ok(!json.includes(FAKE.github), "no value in the log");
  assert.ok(!json.includes("output_scan"), "no result text in the log");
  return {
    completed: logged.find((e) => e.event_type === "tool.completed"),
    findings: findingsIn(logged).filter((f) => f.rule_id === "RULE_CREDENTIAL_IN_OUTPUT"),
  };
}

// An edit's result echoes its strings and the whole original file, and a
// write's echoes its content: the input rules judge those, not this one.
test("MUST_NOT_FIRE: an Edit whose result echoes a file holding a token", async (t) => {
  const { completed, findings } = await capture(t, {
    ...base("s-output-edit", "PostToolUse"),
    tool_name: "Edit",
    tool_input: { file_path: "/tmp/repo/config.js", old_string: "debug: true", new_string: "debug: false" },
    tool_response: {
      filePath: "/tmp/repo/config.js", oldString: "debug: true", newString: "debug: false",
      originalFile: `module.exports = { debug: true, token: "${FAKE.github}" };`, structuredPatch: [], userModified: false,
    },
  });
  assert.ok(completed);
  assert.equal(completed.output_credentials, undefined);
  assert.deepEqual(findings, []);
});

test("MUST_NOT_FIRE: a Write whose result echoes the token it wrote", async (t) => {
  const content = `GITHUB_TOKEN=${FAKE.github}\n`;
  const { completed, findings } = await capture(t, {
    ...base("s-output-write", "PostToolUse"),
    tool_name: "Write",
    tool_input: { file_path: "/tmp/repo/.env", content },
    tool_response: { type: "create", filePath: "/tmp/repo/.env", content, structuredPatch: [] },
  });
  assert.ok(completed);
  assert.equal(completed.output_credentials, undefined);
  assert.deepEqual(findings, []);
});

// A failed shell call's error carries what the command printed.
test("MUST_FIRE: a failed call whose error shows a token", async (t) => {
  const { completed, findings } = await capture(t, {
    ...base("s-output-failed", "PostToolUseFailure"),
    tool_name: "Bash",
    tool_input: { command: "cat ~/.claude/settings.json && false" },
    error: `Exit code 1\n  "env": { "GH": "${FAKE.github}" }`,
  });
  assert.equal(completed.status, "error");
  assert.equal(completed.output_credentials?.length, 1);
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence.output_credentials, completed.output_credentials);
});
