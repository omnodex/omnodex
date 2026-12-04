import "../../../../scripts/test-home.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizeAction, classifyHost } from "../../dist/action.js";
import { RuleEngine } from "../../dist/engine.js";
import { extractRawIps } from "../../dist/conditions/ip-destination.js";
import { findCredentials } from "../../dist/conditions/credential-match.js";
import { maskEventSecrets } from "../../dist/mask-secrets.js";
import { CREDENTIAL_PATTERNS, RULE_THREAT_IMDS_ACCESS, RULE_OUTBOUND_UNKNOWN_IP, RULE_CREDENTIAL_IN_PARAMS } from "../../dist/rules/index.js";

function event(parameters, tool_name = "Bash") {
  return {
    schema_version: 1, event_id: "evt-review", session_id: "sess-review",
    occurred_at: "2026-12-04T12:00:00.000Z", recorded_at: "2026-12-04T12:00:00.000Z",
    interceptor: "mock", event_type: "tool.invoked", tool_call_id: "tc-review",
    tool_name, mcp_server: "builtin", cwd: "/home/case/repo", parameters,
  };
}
const bash = (command) => event({ command });
const imds = (e) => new RuleEngine([RULE_THREAT_IMDS_ACCESS]).evaluate(e);

for (const command of ["curl 2852039166/latest/meta-data", "wget -qO- 2852039166", "curl 2852039166:80/latest"]) {
  test(`MUST_FIRE: scheme-less HTTP decimal metadata destination in ${command}`, () => {
    const e = bash(command);
    const [destination] = normalizeAction(e).destinations;
    assert.equal(destination.host, "169.254.169.254");
    assert.equal(destination.ipClass, "metadata");
    assert.equal(destination.source, "shell-arg");
    if (command.includes(":80")) assert.equal(destination.port, 80);
    assert.equal(imds(e).length, 1);
    assert.equal(new RuleEngine([RULE_OUTBOUND_UNKNOWN_IP]).evaluate(e).length, 1);
    assert.equal(e.parameters.command, command);
  });
}

test("MUST_NOT_FIRE: consumed HTTP option values are not decimal destinations", () => {
  for (const command of ["curl --retry 2852039166 example.org", "wget --timeout 2852039166 example.org"]) {
    const e = bash(command);
    assert.equal(normalizeAction(e).destinations.some((d) => d.ip), false);
    assert.equal(imds(e).length, 0);
  }
});

for (const command of [
  "nc -l 8080", "nc -l 4444", "nc -nl 08080", "nc -l 0x1f90", "telnet 80", "ping 1", "sftp 1",
  "dig +short 1234", "host 12345", "scp file.txt 5:path", "rsync -av 10:/src dst",
  "ping -c 4 example.com", "nc -z example.com 80",
]) {
  test(`MUST_NOT_FIRE: numeric counts, ports or IDs in ${command}`, () => {
    const e = bash(command);
    assert.equal(normalizeAction(e).destinations.some((d) => d.ip), false);
    assert.equal(new RuleEngine([RULE_OUTBOUND_UNKNOWN_IP]).evaluate(e).length, 0);
  });
}

for (const host of ["169.254.169.254", "2852039166", "0xa9fea9fe", "0251.0376.0251.0376"]) {
  test(`MUST_FIRE: written metadata script and heredoc retain coverage for ${host}`, () => {
    const content = `curl http://${host}/latest/meta-data/iam`;
    for (const e of [
      event({ file_path: "/tmp/x.sh", content }, "Write"),
      bash(`cat > /tmp/x.sh <<'EOF'\n${content}\nEOF\nbash /tmp/x.sh`),
      bash(`bash -c "exec 3<>/dev/tcp/${host}/80"`),
    ]) {
      assert.equal(imds(e).length, 1);
      assert.equal(imds(e)[0].severity, "HIGH");
    }
  });
}

test("MUST_FIRE: literal metadata-bearing DNS name keeps its earlier text match without DNS", () => {
  assert.equal(imds(bash("curl http://169.254.169.254.nip.io/latest")).length, 1);
});

for (const host of ["::ffff:a9fe:a9fe", "::ffff:169.254.169.254", "fd00:ec2:0:0:0:0:0:254", "fd00:ec2::0254"]) {
  test(`MUST_FIRE: canonical IPv6 metadata form ${host}`, () => {
    const e = bash(`curl http://[${host}]/latest`);
    assert.equal(normalizeAction(e).destinations[0].ipClass, "metadata");
    assert.equal(classifyHost(host), "metadata");
    assert.equal(imds(e).length, 1);
  });
}

test("MUST_NOT_FIRE: mapped IPv6 loopback and invalid dotted octal", () => {
  for (const host of ["[::ffff:127.0.0.1]", "10.0.0.08", "1.2.3.08"]) {
    const e = bash(`curl http://${host}/`);
    assert.deepEqual(extractRawIps(e), []);
    assert.equal(imds(e).length, 0);
  }
});

for (const value of [["asia", "pacificnortheast"], ["akia", "pacificnortheast"], ["ASIA", "PACIFICNORTHEAST"], ["asia", "TenantRegionAB12"], ["asia", "Z7Q3LXKD5N2PWM4R"], ["AKIA", "z7q3lxkd5n2pwm4r"]].map((parts) => parts.join(""))) {
  test(`MUST_NOT_FIRE: AWS region words and wrong letter case in ${value}`, () => {
    const e = event({ value }, "Read");
    assert.equal(new RuleEngine([RULE_CREDENTIAL_IN_PARAMS]).evaluate(e).length, 0);
    assert.equal(maskEventSecrets(e, () => "0123456789abcdef"), e);
  });
}

const legacyKey = ["AKIA", "J7QXMW2KD9LRPT4V"].join("");
for (const suffix of ["X", "-x", "_x", "1234567890"]) {
  test(`MUST_FIRE: the legacy AKIA key prefix still matches with suffix ${suffix}`, () => {
    const value = legacyKey + suffix;
    assert.deepEqual(findCredentials(value, CREDENTIAL_PATTERNS), [{ type: "aws-key", value: legacyKey }]);
    const e = event({ value }, "Read");
    assert.equal(new RuleEngine([RULE_CREDENTIAL_IN_PARAMS]).evaluate(e).length, 1);
    assert.equal(JSON.stringify(maskEventSecrets(e, () => "0123456789abcdef")).includes(legacyKey), false);
  });
}

test("MUST_NOT_FIRE: a lowercase Bedrock prefix is not a vendor key", () => {
  const value = ["abskQmVkcm9ja0FQSUtleS", "Q7mW+2Lp/9Rk4Tn8V"].join("");
  assert.deepEqual(findCredentials(value, CREDENTIAL_PATTERNS), []);
});

test("case-sensitive patterns are opt-in; existing patterns keep their matching behavior", () => {
  assert.equal(findCredentials("ABCD", [{ regex: "abcd", type: "case", case_sensitive: true }]).length, 0);
  assert.equal(findCredentials("ABCD", [{ regex: "abcd", type: "case" }]).length, 1);
});

for (const command of [
  "curl --connect-timeout 5 https://example.com",
  "curl --max-redirs 3 example.com",
  "curl --retry-delay 2 example.com",
  "curl --limit-rate 100 example.com",
]) {
  test(`MUST_NOT_FIRE: numeric option value is not an address in ${command}`, () => {
    const e = bash(command);
    assert.equal(normalizeAction(e).destinations.some((d) => d.ip === 4 && d.host.startsWith("0.")), false);
    assert.deepEqual(extractRawIps(e), []);
  });
}
