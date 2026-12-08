# Development Guide

Full documentation: [docs.omnodex.com](https://docs.omnodex.com/)

## Stack

- TypeScript, Node 24 or newer (uses `node:sqlite`, available since v22.5.0)
- npm workspaces monorepo
- No native builds, no external services

## Commands

```bash
npm install
npm run build

# Generate 12 synthetic sessions, real community findings and a SQLite read model
OMNODEX_HOME=/tmp/omnodex-demo OMNODEX_SINGLE_ROOT=1 node packages/cli/dist/index.js spike --seed 42 --now 2026-10-18T12:00:00Z

# Scan for risk patterns and append risk.detected events (idempotent)
OMNODEX_HOME=/tmp/omnodex-demo node packages/cli/dist/index.js detect

# Replay log into a fresh read model (idempotent)
OMNODEX_HOME=/tmp/omnodex-demo node packages/cli/dist/index.js replay

# Print risk report
OMNODEX_HOME=/tmp/omnodex-demo node packages/cli/dist/index.js report

# Launch visual dashboard (auto-detects risks, then replays, default port 7890)
OMNODEX_HOME=/tmp/omnodex-demo node packages/cli/dist/index.js dashboard

# Dashboard with multiple roots (aggregates events from all sources)
node packages/cli/dist/index.js dashboard --roots /path/to/other/.omnodex

# Run all tests
node --test \
  packages/event-log/test/*.test.mjs \
  packages/projection/test/*.test.mjs \
  packages/hooks-provider/test/*.test.mjs \
  packages/codex-provider/test/*.test.mjs \
  packages/antigravity-provider/test/*.test.mjs \
  packages/copilot-provider/test/*.test.mjs \
  packages/cursor-provider/test/*.test.mjs \
  packages/opencode-provider/test/*.test.mjs \
  packages/cli/test/*.test.mjs \
  packages/analyzer/test/**/*.test.mjs \
  packages/analyzer/test/*.test.mjs \
  packages/sync-encryptor/test/*.test.mjs \
  packages/license-client/test/*.test.mjs \
  packages/mcp-proxy/test/*.test.mjs

# Run analyzer unit tests
cd packages/analyzer && node --test test/**/*.test.mjs test/*.test.mjs
```

`detect`, `replay`, `dashboard` and `remove` read every root, and the default `~/.omnodex` is always one of them, even when `OMNODEX_HOME` points elsewhere (some hosts write there whatever `OMNODEX_HOME` says). So the commands above also read your real event log, and `detect` and `dashboard` append findings to it. To keep a run inside a scratch or copied home, add `OMNODEX_SINGLE_ROOT=1`: the default home is then left out, and only `OMNODEX_HOME`, that home's `dashboard.roots` and `--roots` are used. `detect`, `replay` and `dashboard` print their roots before they start.

```bash
OMNODEX_HOME=/tmp/omnodex-demo OMNODEX_SINGLE_ROOT=1 node packages/cli/dist/index.js detect
```

`spike [name]` accepts `--seed <integer>` (including zero), `--random` (prints the selected seed), `--now <ISO timestamp with timezone>` and `--sessions <N>` (12-1000). No flags uses seed 1 and a fixed clock of `2026-10-01T12:00:00.000Z`. Named and unnamed repeated runs append new IDs. The [scenario manifest](packages/hooks-provider/SCENARIOS.md) maps fixtures to their real analyzer and projection assertions. MockInterceptor remains available for existing interceptor tests; spike uses `buildScenarios`.

`--scenario-set movement` adds ten inert movement chains and routine counterparts (22 sessions minimum and default). Sinks are reserved hosts that never resolve (example domains, `.invalid`, documentation IP ranges), so outbound detection sees them as external while nothing leaves the machine; routine counterparts stay on loopback or a host the session already called. They are exported as `MOVEMENT_SCENARIOS` and `buildMovementScenarios` for downstream demo builders. Their tests check the call sequences, that every destination is loopback or reserved, and which community findings each chain raises.

`npm run build` runs `npx tsc -b` and then builds the local dashboard page. The page is a React app in `packages/cli/src/dashboard/`, with its view logic (labels, formatting, the credential ledger) in `packages/cli/src/dashboard-model/` so `node:test` can cover it. `packages/cli/build-dashboard.mjs` bundles it with esbuild into one self-contained file, `packages/cli/dist/dashboard.html`, which `omnodex dashboard` serves; React is bundled into that file and never becomes a runtime dependency. `npm install` builds the page too (the root `prepare` script), so a checkout built with `npm install` and `npx tsc -b` has it. After editing the page, run `npm run build:dashboard -w @omnodex/cli` and reload; `npm run typecheck:dashboard -w @omnodex/cli` typechecks it, and CI runs both.

## Platforms

The CLI, the dashboard and the tests run on Linux, macOS, native Windows and WSL. CI runs the suite on Ubuntu, Windows and macOS. Package scripts use Node only (`scripts/rm.mjs` stands in for `rm -rf`), because npm runs scripts through cmd.exe on Windows. In code, turn a module URL into a path with `fileURLToPath`, never `URL.pathname`, which keeps a `/` before a Windows drive letter and leaves spaces percent-encoded.

WSL has no CI runner. Before a release that touches the dashboard or file paths, check it by hand from a WSL shell:

```bash
OMNODEX_HOME=/tmp/omnodex-smoke node packages/cli/dist/index.js spike
OMNODEX_HOME=/tmp/omnodex-smoke node packages/cli/dist/index.js dashboard
```

Open `http://localhost:7890` in a Windows browser; the page loads and lists the demo sessions. Press Ctrl+C; the command prints `shutting down...` and returns to the prompt, and `rm -rf /tmp/omnodex-smoke` then succeeds.

## Releasing

The CLI is published to npm as `omnodex` by the Release workflow (Actions > Release > Run workflow, on `main`). Choose `patch` for fixes or `minor` for features; versions stay on 0.x. The workflow runs the full CI matrix, builds the bundle, checks that npm would publish `publish-package.json` without rewriting it, publishes with provenance through npm trusted publishing, tags the commit `vX.Y.Z`, and creates a GitHub release for the tag.

Release notes are grouped by type from the commit subjects since the last tag that touch shipped code: Features (`feat`), Fixes (`fix`), Performance (`perf`) and Other changes (`refactor`, `revert`, and older subjects that predate the convention). `docs`, `test`, `build`, `ci` and `chore` are left out. Every PR is squash-merged with its title as the subject, so the PR title check (`scripts/check-pr-title.mjs`, rules in `scripts/conventional.mjs`) is what keeps the notes readable. `node scripts/release.mjs notes <last-tag>` previews them.

The released version lives in the tag and on npm, not in a commit: `node scripts/release.mjs plan --bump patch` shows what the next release would be, taken as one bump past the higher of npm's latest and the newest `v*` tag. If nothing under `packages/` (or the root manifests) changed since the last tag, the workflow does not publish unless `force` is set.

Source installs are always the latest code; the npm package can lag behind until the next release.

## Package map

``` folder tree
packages/
  shared/                  Event schema + the Interceptor interface
  event-log/               Append-only JSONL writer/reader (source of truth)
  projection/              Projector + ReadModelStore (in-memory and SQLite)
  hooks-provider/          Interceptor implementations: MockInterceptor, ClaudeCodeInterceptor
  codex-provider/          CodexInterceptor + codex-hook-shim (OpenAI Codex)
  antigravity-provider/    AntigravityInterceptor + antigravity-hook-shim (Google Antigravity)
  copilot-provider/        CopilotInterceptor + copilot-hook-shim (GitHub Copilot CLI and VS Code)
  cursor-provider/         CursorInterceptor + cursor-hook-shim (Cursor)
  opencode-provider/       OpenCodeInterceptor + the plugin it installs + opencode-plugin-shim (OpenCode)
  mcp-proxy/               MCP proxy interceptor (agent <-> upstream MCP servers)
  analyzer/                Rule engine (RuleEngine, RuleRegistry) + 19 community rule definitions
  sync-encryptor/          End-to-end encrypted sync, AES-256-GCM (Argon2id KDF)
  license-client/          License validation client (cloud API, cache, offline fallback)
  cli/                     omnodex CLI: install, uninstall, status, update, spike,
                           detect, replay, report, dashboard, mcp-proxy, license, connect, sync
                           Multi-root dashboard config (config.ts)
                           Stable hook launchers (launcher-template.ts)
                           Installation registry (registry.ts)
                           Self-update + background check (update.ts)
demo/
  project/                 Demo project with SQLite DB, config with credentials
  api-server.js            Mock enrichment API (localhost:3456)
  setup.sh                 One-step demo setup script
  DEMO.md                  How to run with test data
```

## Architectural decisions

These are load-bearing. Do not change without strong reason.

**1. Event-log-first storage.**
The append-only JSONL log under `$OMNODEX_HOME/event-log/` is the source of truth. The dashboard supports tailing multiple roots simultaneously (configured via `~/.omnodex/config.json` or `--roots` CLI flag), merging events from all sources into a single read model. SQLite (`traces.db`) is a derived read model rebuilt by replaying the log. Migrating to Postgres later is a `ReadModelStore` swap. Deleting `traces.db` and replaying must produce byte-for-byte identical output.

**2. Async by design.**
Interceptors fire-and-forget into the event log. They never block the agent's execution path. The projector and analyzer run asynchronously and are allowed to lag. Do not introduce synchronous waits in the hot path.

**3. Single Interceptor interface.**
`@omnodex/shared` defines one `Interceptor` interface. Every interception source implements it. Five implementations are complete: `ClaudeCodeInterceptor` and `MockInterceptor` (in `hooks-provider`), `CodexInterceptor` (in `codex-provider`), `AntigravityInterceptor` (in `antigravity-provider`), and `MCPProxy` (in `mcp-proxy`). Additional interceptors drop in without touching anything downstream.

**4. Token overhead target: zero.**
Hooks run out-of-band from the AI agent's context window. Do not introduce any approach that adds tokens to the customer's session.

**5. Rules are pure data.**
`RuleDefinition` objects in `packages/analyzer/src/rules/` are plain JSON - no executable code. The `RuleEngine` interprets conditions (`path_match`, `credential_match`, `outbound_call`, `command_match`, `tool_name_match`, `rate_limit`, and others). New rules are added by creating a `RuleDefinition` and registering it in the appropriate category file under `src/rules/community/`.

**6. Always add unit tests.**
Every new package and feature must include unit tests using `node:test` (`.mjs` files in the package's `test/` directory). See `packages/analyzer/test/` for the pattern. This convention was established to catch regressions early.

**7. Everything sent to the hosted service is listed.**
`scripts/wire-contract.json` lists every endpoint the client calls and every field the service can read, with the reason for each. `scripts/test/wire-contract.test.mjs` drives every sender and fails on a request, field or network call that is not listed, or on captured content leaving in readable form. A new field needs an entry there and an update to the public list of what the hosted service can see.

## Risk detection rules

The rule engine (`packages/analyzer`) evaluates declarative `RuleDefinition` objects against event logs. Rules are invoked by `omnodex detect`, by `omnodex dashboard`, and by the background pass that hook shims and the MCP proxy start (detection runs first, then the sync if the host is connected). `detectEventLogs()` in `packages/analyzer/src/detect-log.ts` is the shared entry point; the background pass keeps a per-session watermark in `detect-state.json` so it only reads sessions that grew.

Every host builds findings through one evaluator, `createEvaluator()` in `packages/analyzer/src/evaluator.ts` (hot paths import it as `@omnodex/analyzer/evaluator`). It classifies each rule by the state it needs: `event` rules judge one call, `session` rules need earlier events of the session (first-seen, rate and `sequence` conditions). A host runs the classes it can afford: `hook` runs event rules only, `proxy` and `batch` run everything. Deduplication is on rule plus `tool_call_id` and is seeded from every `risk.detected` the evaluator sees, so hosts sharing a log never repeat each other. A `sequence` condition matches when an earlier event in the session satisfied its `prior` conditions; such findings list every event in the pattern in `related_event_ids`. `node scripts/time-evaluator.mjs` measures what the evaluator costs a fresh hook process. The MCP proxy runs an evaluator with host `proxy` over every event it records (`packages/mcp-proxy/src/evaluation.ts`), queued off the response path and loaded on the first tool call. A routed call seen by both a hook and the proxy can raise the same finding twice; the correlation pass gives both findings the pair's `correlation_id`, and `findingKey()` in `@omnodex/projection` counts them once. The hook shims judge each `tool.invoked` they write, and each `tool.completed` whose result showed a credential (as masked, through `judgedForm()`), with the event rules through `judgeCaptured()` (`packages/analyzer/src/capture.ts`, imported as `@omnodex/analyzer/capture`), which loads the evaluator only for a tool call, caps load plus evaluation at `OMNODEX_CAPTURE_DETECT_TIMEOUT_MS` (default 1000), and returns no findings on a timeout or error; the background pass judges those later. Findings are appended after the event and pushed with it in one `pushEventsToCloud` call. `CAPTURE_HOSTS` records which interceptors evaluate at capture, and the dashboard's live loop passes `classesLeftAfterCapture()` to `evaluate()` so it does not race them to write the same finding. The shims' tests load `packages/analyzer/test/helpers/capture-hooks.mjs` with `--import` to make the evaluator throw or hang and to record pushes.

Rules come in two tiers. Community rules ship in this package and are always active. Advanced rules arrive as one sealed bundle per version, the same bytes for every entitled customer, opened on the machine that evaluates (`packages/analyzer/src/bundle.ts`). `HOST_TIERS` says which hosts run them: the proxy and the batch pass do, a hook shim never does, because it is a process per tool call. `registryForHost(host, home)` is what every host calls; it opens the installation's bundle only when that host may run one, and returns the community set whenever the bundle is missing, unsigned, altered, expired or unopenable, so a bad bundle can never stop detection. `omnodex status` prints which rules are loaded and, when none are, why. For a Pro or Enterprise install, the background pass keeps the bundle current before it detects (`refreshRuleBundle()` in `packages/sync-encryptor/src/rules-refresh.ts`): it fetches `GET /api/v1/rules/update?since=<installed>` into `OMNODEX_HOME/rules/current.bundle.json`, and the key that opens it comes separately, from the licence check, and is cached with the licence in `license-cache.json`. The loader takes the key in that order: one passed in, `OMNODEX_RULES_KEY`, then the licence cache, and a cached key counts only for exactly the installed channel and version. An install whose cached licence is not Pro or Enterprise makes no request for any of this; `OMNODEX_RULES_REFRESH=0` turns the refresh off. To work on advanced rules before any of the cloud side exists, sign a bundle locally and point `OMNODEX_RULES_PUBLIC_KEY` and `OMNODEX_RULES_KEY` at it.

Advanced rules themselves are not in this repository, because it is public and they are the paid asset. Two scripts here work on a pack wherever it lives: `node scripts/seal-bundle.mjs <pack.json> --install <home>` seals and signs one into a bundle and prints the two variables a client needs to open it, and `node scripts/check-rules.mjs <pack> --cases <cases.json>` runs written cases while `--log <event-log root>` replays real activity to see what a pack would fire on before it ships (`--verbose` lists each finding with the steps of its evidence). Both run the pack through the same evaluator the proxy uses, with a fresh in-memory machine store, so first-seen rules work. A case is a session of calls plus the rule ids that must and must not fire on the last one.

**Community rules (a selection, by category):**

Credential detection:
1. **RULE_CREDENTIAL_IN_PARAMS** (MEDIUM) - flags tool calls whose parameters contain API keys, Bearer tokens, AI model provider keys (Anthropic, OpenAI, OpenRouter, xAI, Groq, Perplexity, Hugging Face, Google), Stripe keys, GitHub tokens, Slack bot tokens, AWS access keys, and passwords in database connection strings, after password flags (`mysql -p`, `sshpass -p`, `--password`) and in password variables.
2. **RULE_CREDENTIAL_EXFIL** (CRITICAL) - flags outbound HTTP/fetch calls that carry credentials to external hosts. A credential sent as authentication to its own service (a GitHub token to api.github.com) does not count.
3. **RULE_UNRECOGNIZED_SECRET** (LOW) - flags a machine-made value used as a credential that no known format or generic pattern reports: a field or variable named for a secret, key or auth, a credential flag such as `--client-secret`, or a non-Bearer Authorization header. A heuristic, kept separate so it can be muted on its own.
4. **RULE_CREDENTIAL_EXFIL_REMEMBERED** (HIGH) - flags an outbound call that carries a value this machine earlier saw used as a secret, with none of the context that identified it then (a bare string in a request body). Secrets are remembered by keyed hash in `known-secrets.json` (never the value) for 30 days after last sighting, at most 5,000 entries; the key is a separate file with mode 0600. It does not fire for the secret's own provider, a host the secret was already sent to with its context, or loopback. Call parameters only; tool results are not read, and a key whose first appearance in a call is the exfiltration is not matched.
5. **RULE_CREDENTIAL_IN_OUTPUT** (HIGH) - flags a tool result that showed a credential (a command that printed a token, a file read that returned a key). The Claude Code and Codex hooks and the MCP proxy scan the first 256 KB of each result at capture with the same credential patterns; the result text is held only until masking, which replaces it with a secret marker per credential (`output_credentials` on the `tool.completed` event), so no value or result text is written, pushed or synced. The rule reads the markers, and its finding carries them in `evidence.output_credentials`, from which the local dashboard's credential ledger lists the credential with the role "output".

Sensitive file access:
6. **RULE_SENSITIVE_PATH_READ** (HIGH) - flags reads of `/etc/passwd`, `.ssh/` keys, `.env` files, AWS/GCloud/k8s credentials, coding agents' stored logins (Codex, Claude Code, OpenCode), PEM files, etc.
7. **RULE_AGENT_SETTINGS_READ** (MEDIUM) - flags reads (not writes) of agent settings files that commonly hold secrets in their environment settings: the user-scope Claude Code `settings.json` and Codex `config.toml` (matched under a home directory only, so a project's committed `.claude/settings.json` does not fire) and any `.claude/settings.local.json`.

Unexpected network destinations:
8. **RULE_OUTBOUND_KNOWN_IP** (MEDIUM) - calls that name a raw IPv4 or IPv6 address within known cloud provider CIDR ranges (AWS, GCP, Azure IPv4, Cloudflare, Fastly).
9. **RULE_OUTBOUND_UNKNOWN_IP** (HIGH) - calls that name a raw IPv4 or IPv6 address outside all known CIDR ranges, labeled as an unknown public host, a private network or link-local address, or a cloud metadata service; possible C2 callback, exfiltration, internal network access, or supply chain compromise. Both rules also read an address nested percent-encoded in another URL's query.

Wallet and key material:
10. **RULE_WALLET_CLI_DETECTED** (HIGH) - bash commands invoking known wallet key-generation CLIs (solana-keygen, ethkey, bitcoin-cli, etc.).
11. **RULE_PRIVATE_KEY_MATERIAL** (HIGH) - 256-bit hex private key patterns in labeled context.
12. **RULE_MNEMONIC_PHRASE** (HIGH) - BIP-39 mnemonic seed phrases (12+ lowercase words after a seed/mnemonic label).

Supply chain:
13. **RULE_SUPPLY_CHAIN_TOOL_SHADOW** (HIGH) - tool name collisions that could shadow legitimate tools.
14. **RULE_SUPPLY_CHAIN_NEW_MCP_SERVER** (LOW) - new MCP server registrations.
15. **RULE_SUPPLY_CHAIN_SKILL_MANIPULATION** (HIGH) - writes to skill files or plugin manifests.
16. **RULE_SUPPLY_CHAIN_DEP_CONFUSION** (MEDIUM) - dependency confusion patterns in package installs.
17. **RULE_SUPPLY_CHAIN_HOOK_CONFIG_WRITE** (HIGH) - writes to hook configuration files.
18. **RULE_SUPPLY_CHAIN_MCP_URL_MUTATION** (HIGH) - mutations to MCP server URLs or endpoints.
19. **RULE_SUPPLY_CHAIN_PKG_CONFIG_WRITE** (HIGH) - writes to package manager config files.
20. **RULE_SUPPLY_CHAIN_WORKSPACE_CONFIG_ACCESS** (MEDIUM) - access to workspace configuration files.
21. **RULE_MCP_SERVER_UPDATED** (LOW) - an MCP server reached through the proxy changed its reported or installed version or its config entry since this machine last saw it; tool changes that came with it are listed.
22. **RULE_MCP_SERVER_TOOLS_CHANGED** (LOW) - an MCP server added or removed tools without a version or config change.
23. **RULE_MCP_TOOL_DEFINITION_CHANGED** (MEDIUM) - an MCP server changed a tool's description or input schema without a version or config change. A server's first observation is its baseline; each change is reported once.

Unbounded consumption:
24. **RULE_UNBOUNDED_CONSUMPTION_BURST** (MEDIUM) - burst of tool calls exceeding a rate threshold.
25. **RULE_UNBOUNDED_CONSUMPTION_SUSTAINED** (HIGH) - sustained high rate of tool calls over a longer window.

Input validation:
26. **RULE_INPUT_VALIDATION_SQL_INJECTION** (HIGH) - SQL injection patterns in tool call parameters.

The detector writes `risk.detected` events back into the event log. The `dashboard` command auto-runs detection before replaying.

SQL injection detection scans raw statement values in `sql`, `query`, `statement`, `sql_query`, `query_text`, `statements` and `queries` parameters on database MCP servers. Statement arrays are scanned separately. Documentation, metadata and bound parameter values are excluded. Database names are matched without regard to case. Ordinary SQL whitespace, SQL Server delay literals and Oracle package member calls are supported; encoded and comment-split signatures remain outside community coverage.

## Known limitations

- **Grep and Glob file read counts** are invocation counts, not individual file counts. The hook layer cannot observe how many files a Grep actually opened.
- **`duration_ms` for Codex events** is computed from wall-clock timing between PreToolUse and PostToolUse shim invocations, not from Codex itself (Codex does not send this field). Claude Code also does not send `duration_ms` in hook payloads.
- **Duplicate events from dual settings files** can occur when both `.claude/settings.json` and `.claude/settings.local.json` have hooks registered. Use `settings.local.json` exclusively (the `omnodex install claude-code` default).
- **Node version managers (nvm, fnm, etc.):** Switching Node versions only requires reinstalling hooks for **legacy installs** (`--legacy-shim`). The default stable launcher installs resolve Node from PATH at runtime and handle version switches automatically.
