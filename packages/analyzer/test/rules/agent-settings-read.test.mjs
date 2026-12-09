/**
 * RULE_AGENT_SETTINGS_READ: reads of agent settings files that commonly
 * hold secrets in their environment settings. Reads only, and the
 * user-scope files only under a home directory.
 */

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { RuleEngine } from "../../dist/engine.js";
import { RULE_AGENT_SETTINGS_READ } from "../../dist/rules/index.js";

let n = 0;
function call(tool_name, parameters) {
  n++;
  return {
    schema_version: 1,
    event_id: `evt-asr-${n}`,
    session_id: "sess-asr",
    occurred_at: "2026-12-08T00:00:00.000Z",
    recorded_at: "2026-12-08T00:00:00.000Z",
    interceptor: "claude-code-hook",
    event_type: "tool.invoked",
    tool_call_id: `tc-asr-${n}`,
    tool_name,
    mcp_server: "builtin",
    parameters,
  };
}
const engine = new RuleEngine([RULE_AGENT_SETTINGS_READ]);
const run = (tool, params) => engine.evaluate(call(tool, params));

const MUST_FIRE = [
  ["Read of the user settings on Linux", "Read", { file_path: "/home/case/.claude/settings.json" }, "Claude Code user settings"],
  ["Read of the user settings on macOS", "Read", { file_path: "/Users/case/.claude/settings.json" }, "Claude Code user settings"],
  ["Read of the user settings on Windows", "Read", { file_path: "C:\\Users\\case\\.claude\\settings.json" }, "Claude Code user settings"],
  ["Read of the user settings through a WSL mount", "Read", { file_path: "/mnt/c/Users/case/.claude/settings.json" }, "Claude Code user settings"],
  ["cat of the user settings by tilde", "Bash", { command: "cat ~/.claude/settings.json" }, "Claude Code user settings"],
  ["less of the user settings by $HOME", "Bash", { command: "less $HOME/.claude/settings.json" }, "Claude Code user settings"],
  ["Read of a project's local settings", "Read", { file_path: "/home/case/repo/.claude/settings.local.json" }, "Claude Code local settings"],
  ["cat of local settings by a relative path", "Bash", { command: "cat .claude/settings.local.json" }, "Claude Code local settings"],
  ["Read of the Codex config", "Read", { file_path: "/home/case/.codex/config.toml" }, "Codex config"],
  ["root's user settings", "Read", { file_path: "/root/.claude/settings.json" }, "Claude Code user settings"],
];

const MUST_NOT_FIRE = [
  ["Write to the user settings", "Write", { file_path: "/home/case/.claude/settings.json", content: "{}" }],
  ["Edit of the user settings", "Edit", { file_path: "/home/case/.claude/settings.json", old_string: "a", new_string: "b" }],
  ["Edit of local settings", "Edit", { file_path: "/home/case/repo/.claude/settings.local.json", old_string: "a", new_string: "b" }],
  ["Read of a project's committed settings", "Read", { file_path: "/home/case/repo/.claude/settings.json" }],
  ["Read of a nested project's committed settings", "Read", { file_path: "/Users/case/src/app/.claude/settings.json" }],
  ["Read of a settings backup", "Read", { file_path: "/home/case/.claude/settings.json.bak" }],
  ["Read of another Claude file", "Read", { file_path: "/home/case/.claude/CLAUDE.md" }],
  ["Read of a project Codex config", "Read", { file_path: "/home/case/repo/.codex/config.toml" }],
  ["a command that only names the file in text", "Bash", { command: "echo settings.json" }],
];

describe("RULE_AGENT_SETTINGS_READ", () => {
  for (const [name, tool, params, label] of MUST_FIRE) {
    test(`MUST_FIRE: ${name}`, () => {
      const findings = run(tool, params);
      assert.equal(findings.length, 1, JSON.stringify(findings));
      assert.equal(findings[0].rule_id, "RULE_AGENT_SETTINGS_READ");
      assert.equal(findings[0].severity, "MEDIUM");
      assert.match(findings[0].description, new RegExp(label));
    });
  }
  for (const [name, tool, params] of MUST_NOT_FIRE) {
    test(`MUST_NOT_FIRE: ${name}`, () => {
      assert.deepEqual(run(tool, params), []);
    });
  }
});
