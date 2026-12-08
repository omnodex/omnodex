/**
 * RULE_CREDENTIAL_IN_OUTPUT: a tool result that showed a credential. The
 * rule reads the markers capture records for the result, never the values,
 * and its finding carries only markers and fingerprints.
 */

import "../../../../scripts/test-home.mjs";
import { describe, test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { createEvaluator } from "../../dist/evaluator.js";
import { RuleRegistry } from "../../dist/registry.js";
import { RULE_CREDENTIAL_IN_OUTPUT, RULE_CREDENTIAL_IN_PARAMS } from "../../dist/rules/index.js";
import { outputCredentialMarkers } from "../../dist/mask-secrets.js";
import { credentialFingerprinter } from "../../dist/known-secrets.js";
import { FAKE } from "../fixtures/credentials.mjs";

const HOME = fs.mkdtempSync(path.join(os.tmpdir(), "omnodex-output-cred-"));
const fp = credentialFingerprinter(HOME);

let n = 0;
function completed(fields = {}) {
  n++;
  return {
    schema_version: 1,
    event_id: `evt-out-${n}`,
    session_id: "sess-out",
    occurred_at: "2026-12-08T00:00:00.000Z",
    recorded_at: "2026-12-08T00:00:00.000Z",
    interceptor: "claude-code-hook",
    event_type: "tool.completed",
    tool_call_id: `tc-out-${n}`,
    duration_ms: 12,
    status: "success",
    response_bytes: 100,
    ...fields,
  };
}

function evaluator() {
  const registry = new RuleRegistry([RULE_CREDENTIAL_IN_OUTPUT, RULE_CREDENTIAL_IN_PARAMS]);
  let id = 0;
  return createEvaluator({ host: "batch", registry, newEventId: () => `risk-${++id}`, fingerprint: null });
}

const markersOf = (text) => outputCredentialMarkers(text, fp);

// The incident's shape: grep of a settings file whose env block held tokens.
const settingsOutput = JSON.stringify({
  stdout: `  "env": {\n    "GH_TOKEN": "${FAKE.githubFineGrained}",\n    "GH_TOKEN_PERSONAL": "${FAKE.github}"\n  },`,
  stderr: "",
  interrupted: false,
});

const MUST_FIRE = [
  ["two GitHub tokens in a settings grep", settingsOutput, ["github-pat"], 2],
  ["an AWS key in a printed config", JSON.stringify({ stdout: `aws_access_key_id = ${FAKE.aws}` }), ["aws-key"], 1],
  ["an Anthropic key in an MCP result", JSON.stringify([{ type: "text", text: `ANTHROPIC_API_KEY=${FAKE.anthropic}` }]), ["anthropic"], 1],
  ["a bearer token in a log line", JSON.stringify({ stdout: `Authorization: Bearer ${FAKE.jwt}` }), ["bearer"], 1],
];

const MUST_NOT_FIRE = [
  ["a result with no credential", JSON.stringify({ stdout: "total 12\n-rw-r--r-- 1 case case 120 a.txt" })],
  ["a result that only mentions tokens", JSON.stringify({ stdout: "Set GH_TOKEN in your environment before running." })],
  ["a placeholder password", JSON.stringify({ stdout: "password: <your-password>" })],
  ["a result with masked markers only", JSON.stringify({ stdout: "token [omnodex:secret:github-pat:ghp_.2Ue4:0123456789abcdef]" })],
];

describe("RULE_CREDENTIAL_IN_OUTPUT", () => {
  for (const [name, output, types, count] of MUST_FIRE) {
    test(`MUST_FIRE: ${name}`, () => {
      const markers = markersOf(output);
      assert.equal(markers.length, count);
      const findings = evaluator().evaluate(completed({ output_credentials: markers }));
      assert.equal(findings.length, 1, JSON.stringify(findings));
      const [f] = findings;
      assert.equal(f.rule_id, "RULE_CREDENTIAL_IN_OUTPUT");
      assert.equal(f.severity, "HIGH");
      assert.equal(f.category, "credential_exposure");
      assert.equal(f.related_event_id, `tc-out-${n}`);
      for (const type of types) assert.match(f.description, new RegExp(type));
      assert.deepEqual(f.evidence.output_credentials, markers);
      assert.equal(f.credential_fingerprints.length, count);
      const json = JSON.stringify(f);
      for (const value of Object.values(FAKE)) assert.ok(!json.includes(value), "no value in the finding");
    });
  }

  for (const [name, output] of MUST_NOT_FIRE) {
    test(`MUST_NOT_FIRE: ${name}`, () => {
      const markers = markersOf(output);
      assert.deepEqual(markers, []);
      assert.deepEqual(evaluator().evaluate(completed(markers.length ? { output_credentials: markers } : {})), []);
    });
  }

  test("MUST_NOT_FIRE: a completed call with no recorded markers", () => {
    assert.deepEqual(evaluator().evaluate(completed()), []);
    assert.deepEqual(evaluator().evaluate(completed({ output_credentials: [] })), []);
  });

  test("MUST_NOT_FIRE: text that is not a marker in output_credentials", () => {
    assert.deepEqual(evaluator().evaluate(completed({ output_credentials: ["not a marker"] })), []);
  });

  test("MUST_NOT_FIRE: a tool call, which the input rules judge instead", () => {
    const findings = evaluator().evaluate({
      ...completed(),
      event_type: "tool.invoked",
      tool_name: "Bash",
      mcp_server: "builtin",
      parameters: { command: "ls" },
    });
    assert.deepEqual(findings, []);
  });

  test("one finding per result, however often the evaluator sees it", () => {
    const ev = evaluator();
    const event = completed({ output_credentials: markersOf(settingsOutput) });
    assert.equal(ev.evaluate(event).length, 1);
    assert.equal(ev.evaluate(event).length, 0);
  });

  test("a host told to run only session or machine classes leaves results alone", () => {
    const event = completed({ output_credentials: markersOf(settingsOutput) });
    assert.deepEqual(evaluator().evaluate(event, { classes: ["session", "machine"] }), []);
  });

  test("markers are capped and deduplicated", () => {
    const many = Array.from({ length: 30 }, (_, i) => `AKIA${String(i).padStart(2, "0")}Z7Q3LXKD5N2PWM`).join(" ");
    assert.equal(markersOf(many).length, 20);
    assert.equal(markersOf(`${FAKE.github} and again ${FAKE.github}`).length, 1);
  });
});
