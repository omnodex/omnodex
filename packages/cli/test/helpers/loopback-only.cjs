// Preloaded into a CLI under test: any connection that would leave this machine
// is written to OMNODEX_TEST_OUTBOUND and dropped, so a test can assert there
// were none. OMNODEX_TEST_TTY makes a piped stdin look like a terminal.
const fs = require("node:fs");
const net = require("node:net");

const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  const first = Array.isArray(args[0]) ? args[0][0] : args[0];
  const host = first !== null && typeof first === "object"
    ? (first.path ? undefined : first.host)
    : (typeof args[1] === "string" ? args[1] : undefined);
  if (host && !["localhost", "127.0.0.1", "::1"].includes(host)) {
    fs.appendFileSync(process.env.OMNODEX_TEST_OUTBOUND, `${host}\n`);
    process.nextTick(() => this.destroy(new Error(`test: refused ${host}`)));
    return this;
  }
  return connect.apply(this, args);
};

if (process.env.OMNODEX_TEST_TTY) process.stdin.isTTY = true;
