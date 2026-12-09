// Validation: a shell call whose output shows tokens reaches the log and the
// push as markers only, and raises a credential-in-output finding at capture.
//
// Run: node --test packages/codex-provider/test/output-credentials.integration.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { findingsIn, loggedEvents, outputCredentialCases, runShim, scratch } from "../../analyzer/test/helpers/shim-harness.mjs";
import { FAKE } from "../../analyzer/test/fixtures/credentials.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

outputCredentialCases(test, assert, {
  shim: path.resolve(__dirname, "../dist/bin/codex-hook-shim.js"),
  secrets: [FAKE.aws],
  postToolUse: (id, stdout) => ({
    payload: {
      session_id: id,
      cwd: "/tmp/repo",
      hook_event_name: "PostToolUse",
      tool_name: "Bash",
      tool_use_id: `tu-${id}`,
      tool_input: { command: "cat ~/.codex/config.toml" },
      tool_response: { output: stdout },
    },
  }),
});

// A patch's result lists the files it changed; the patch is the call's input.
test("MUST_NOT_FIRE: an apply_patch result is not scanned", async (t) => {
  const s = await scratch(t);
  const patch = `*** Begin Patch\n*** Add File: /tmp/repo/.env\n+AWS_ACCESS_KEY_ID=${FAKE.aws}\n*** End Patch`;
  const result = await runShim(path.resolve(__dirname, "../dist/bin/codex-hook-shim.js"), s, {
    session_id: "s-output-patch",
    cwd: "/tmp/repo",
    hook_event_name: "PostToolUse",
    tool_name: "apply_patch",
    tool_use_id: "tu-s-output-patch",
    tool_input: { command: patch },
    tool_response: { output: `Success. Updated the following files:\nA /tmp/repo/.env\n${patch}` },
  });
  assert.equal(result.code, 0, result.stderr);
  const logged = await loggedEvents(s.home);
  const completed = logged.find((e) => e.event_type === "tool.completed");
  assert.ok(completed);
  assert.equal(completed.output_credentials, undefined);
  assert.ok(!JSON.stringify(logged).includes(FAKE.aws));
  assert.deepEqual(findingsIn(logged).filter((f) => f.rule_id === "RULE_CREDENTIAL_IN_OUTPUT"), []);
});
