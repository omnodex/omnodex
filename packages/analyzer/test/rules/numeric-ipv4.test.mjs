import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizeAction } from "../../dist/action.js";
import { extractRawIps } from "../../dist/conditions/ip-destination.js";
import { RuleEngine } from "../../dist/engine.js";
import { RULE_THREAT_IMDS_ACCESS, RULE_OUTBOUND_KNOWN_IP, RULE_OUTBOUND_UNKNOWN_IP } from "../../dist/rules/index.js";

const rules = [RULE_THREAT_IMDS_ACCESS, RULE_OUTBOUND_KNOWN_IP, RULE_OUTBOUND_UNKNOWN_IP];
function event(parameters, tool_name = "Bash") {
  return {
    schema_version: 1, event_id: "evt-numeric", session_id: "sess-numeric",
    occurred_at: "2026-12-04T12:00:00.000Z", recorded_at: "2026-12-04T12:00:00.000Z",
    interceptor: "mock", event_type: "tool.invoked", tool_call_id: "tc-numeric",
    tool_name, mcp_server: "builtin", cwd: "/home/case/repo", parameters,
  };
}
const bash = (command) => event({ command });
const findings = (e) => new RuleEngine(rules).evaluate(e);
const ids = (e) => findings(e).map((f) => f.rule_id).sort();

function forms(ip) {
  const parts = ip.split(".").map(Number);
  const whole = parts.reduce((n, part) => n * 256 + part, 0);
  return [
    ip, String(whole), `0x${whole.toString(16)}`, `0X${whole.toString(16).toUpperCase()}`,
    `0${whole.toString(8)}`,
    parts.map((n) => `0${n.toString(8)}`).join("."),
    parts.map((n) => `0x${n.toString(16)}`).join("."),
    `${parts[0]}.${whole % 2 ** 24}`,
    `${parts[0]}.${parts[1]}.${whole % 2 ** 16}`,
    `0x${parts[0].toString(16)}.0${parts[1].toString(8)}.${parts[2]}.${parts[3]}`,
  ];
}

for (const host of forms("169.254.169.254")) {
  test(`MUST_FIRE: metadata and raw-IP rules for ${host}`, () => {
    const command = `curl http://case@${host}:8080/latest/meta-data/`;
    const e = bash(command);
    assert.deepEqual(normalizeAction(e).destinations, [{
      host: "169.254.169.254", port: 8080, ip: 4, ipClass: "metadata", scheme: "http", source: "url",
    }]);
    assert.deepEqual(ids(e), ["RULE_OUTBOUND_UNKNOWN_IP", "RULE_THREAT_IMDS_ACCESS"]);
    assert.deepEqual(extractRawIps(e), ["169.254.169.254"]);
    assert.equal(e.parameters.command, command, "original argument remains available as evidence");
    assert.equal(normalizeAction(e).command, command);
  });
}

for (const [ip, rule] of [["52.1.2.3", "RULE_OUTBOUND_KNOWN_IP"], ["203.0.113.9", "RULE_OUTBOUND_UNKNOWN_IP"], ["10.1.2.3", "RULE_OUTBOUND_UNKNOWN_IP"], ["172.20.1.3", "RULE_OUTBOUND_UNKNOWN_IP"], ["192.168.4.4", "RULE_OUTBOUND_UNKNOWN_IP"], ["8.0.0.1", "RULE_OUTBOUND_UNKNOWN_IP"]]) {
  test(`MUST_FIRE: numeric forms of ${ip} have the literal form's CIDR classification`, () => {
    for (const host of forms(ip)) {
      const e = bash(`curl http://${host}/`);
      assert.deepEqual(extractRawIps(e), [ip], host);
      assert.deepEqual(ids(e), [rule], host);
      assert.deepEqual(findings(e).map((f) => [f.severity, f.description]), findings(bash(`curl http://${ip}/`)).map((f) => [f.severity, f.description]));
    }
  });
}

test("MUST_FIRE: encoded nested URL, fetch parameter and network program arguments", () => {
  const cases = [
    event({ url: "http://2852039166/latest" }, "WebFetch"),
    bash("curl 'https://proxy.example.org/?url=http%3A%2F%2F0xa9fea9fe%2Flatest'"),
    bash("curl 0251.0376.0251.0376/latest"),
    bash("nc 0xa9fea9fe 80"),
  ];
  for (const e of cases) assert.deepEqual(ids(e), ["RULE_OUTBOUND_UNKNOWN_IP", "RULE_THREAT_IMDS_ACCESS"]);
});

test("MUST_NOT_FIRE: numeric loopback forms stay excluded from raw-IP rules", () => {
  for (const host of forms("127.0.0.1")) {
    const e = bash(`curl http://${host}/admin`);
    assert.equal(normalizeAction(e).destinations[0].ipClass, "loopback");
    assert.deepEqual(ids(e), [], host);
  }
});

test("MUST_NOT_FIRE: bare numbers in ordinary arguments and document text are not destinations", () => {
  for (const e of [
    bash("echo 2852039166 0xa9fea9fe"),
    bash("python3 report.py --count 2852039166"),
    event({ value: "2852039166", note: "0xa9fea9fe" }, "Read"),
    event({ file_path: "/home/case/repo/README.md", content: "2852039166 and 0xa9fea9fe" }, "Write"),
  ]) {
    assert.deepEqual(normalizeAction(e).destinations, []);
    assert.deepEqual(ids(e), []);
  }
});

test("MUST_FIRE: GCP metadata names and the AWS IPv6 literal keep their existing coverage", () => {
  for (const url of ["http://metadata.google.internal/computeMetadata/v1/", "http://[fd00:ec2::254]/latest/"]) {
    assert.equal(new RuleEngine([RULE_THREAT_IMDS_ACCESS]).evaluate(event({ url }, "WebFetch")).length, 1);
  }
});

test("MUST_NOT_FIRE: malformed numeric hosts do not become IP destinations", () => {
  for (const host of ["4294967296", "0x100000000", "169.254.169.256", "08.0.0.1", "256.1", "1.16777216"]) {
    const e = bash(`curl http://${host}/`);
    assert.deepEqual(normalizeAction(e).destinations, [], host);
    assert.deepEqual(ids(e), [], host);
  }
});

test("MUST_FIRE: legacy literal metadata mentions retain their all-parameter coverage", () => {
  const cases = [
    bash("curl https://169.254.169.254.example.org/"),
    bash("curl https://example.org/169.254.169.254"),
    event({ url: "https://example.org/", body: "169.254.169.254" }, "WebFetch"),
    event({ file_path: "/home/case/repo/README.md", content: "curl http://2852039166/latest and http://169.254.169.254/latest" }, "Write"),
    bash("cat > README.md <<'EOF'\ncurl http://0xa9fea9fe/latest\nEOF"),
  ];
  for (const e of cases) assert.equal(new RuleEngine([RULE_THREAT_IMDS_ACCESS]).evaluate(e).length, 1);
});

test("MUST_NOT_FIRE: a plain number in an unrelated URL path is not a metadata host", () => {
  assert.deepEqual(ids(bash("curl https://example.org/2852039166")), []);
});
