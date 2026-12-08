// Validation: a Bash call whose output shows tokens (a grep of a settings
// file's env block) reaches the log and the push as markers only, and
// raises a credential-in-output finding at capture.
//
// Run: node --test packages/hooks-provider/test/output-credentials.integration.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { outputCredentialCases } from "../../analyzer/test/helpers/shim-harness.mjs";
import { FAKE } from "../../analyzer/test/fixtures/credentials.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

outputCredentialCases(test, assert, {
  shim: path.resolve(__dirname, "../dist/bin/claude-hook-shim.js"),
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
