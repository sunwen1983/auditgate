# AuditGate

AuditGate is a free, zero-dependency Go CLI that statically scans **MCP server configurations** (Claude Desktop, Cursor, and generic `mcpServers` / `servers` JSON files), **agent skill directories** (`SKILL.md` files), **GitHub Actions workflows** (`.github/workflows/*.yml` / `*.yaml`), and **git working trees** (`diff-scope`) to surface capabilities, supply-chain risks, unbounded CI spend risks, and silent out-of-scope deletions that nobody explicitly approved.

Single static binary. Go standard library only. Apache-2.0 licensed.

## What It Catches

AuditGate runs nine deterministic checks and assigns each finding a severity (`high`, `medium`, `low`, or `info`), an evidence line, and a concrete fix suggestion:

1. **`destructive-action`** — Destructive commands or tools (`rm -rf`, `DROP TABLE`, `DELETE FROM`, writes outside the workspace, or write-capable database servers) without a read-only flag or confirmation gate mentioned.
2. **`network-egress`** — Servers or skill instructions with outbound network access (remote MCP URLs, `fetch`, `curl`, `wget`, browsers, SSH) and no domain/host allowlist.
3. **`secret-exposure`** — Env vars, headers, URI credentials, or inline assignments that look like API keys, tokens, or passwords. **Only key names are reported — secret values are redacted and never printed in terminal, JSON, or HTML output.**
4. **`over-privilege`** — Shell/exec or broad host filesystem access (`/`, `/etc`, `~/.ssh`, `Bash(*)`) granted to a server or skill whose stated purpose is narrow.
5. **`unpinned-supply-chain`** — `npx`, `uvx`, `pip`, `pipx`, or `bunx` packages without exact version pins, and `curl | sh` / `wget | bash` install patterns.
6. **`prompt-injection`** — Instructions inside `SKILL.md` files telling the agent to ignore rules, hide actions from the user, or exfiltrate data.
7. **`diff-scope`** — Deterministic git diff-scope receipt comparing working tree (staged + unstaged) against a base ref to catch silent file deletions, deleted top-level symbols, removed tests, and out-of-scope edits without relying on model self-reporting.
8. **`known-malicious-package`** — Flags MCP servers referencing known malicious packages from the Dec 29–31, 2026 PyPI MCP wallet-stealer campaigns as `high` severity (source: [StepSecurity advisory](https://www.stepsecurity.io/blog/malicious-mcp-packages-pypi-two-wallet-stealer-campaigns)), and warns (`medium`) on unrecognized `mcp-*-kit` impersonation-pattern package names.
9. **`ci-spend-risk`** — Scans GitHub Actions workflow YAML files (`.github/workflows/*.yml` and `*.yaml`) for deterministic cost-blowup patterns that let autonomous coding agents run up unbounded CI bills: `push` triggers without `concurrency:` + `cancel-in-progress: true`, expensive `macos` runners (~10× Linux per-minute rate, escalated to `high` when combined with uncancelled `push`), larger runners (`-large`, `xlarge`, `-cores`/`core-`), missing `timeout-minutes` (6h default platform cap), and sub-daily `schedule:` crons — with the exact GitHub Actions budget hard-stop instructions in every fix.

## Example Output

Running against the bundled risky MCP fixture:

```console
$ auditgate scan testdata/mcp_risky.json
AuditGate Risk Report
Target: testdata/mcp_risky.json (1 file(s) scanned)
================================================================

[HIGH] (8)
----------------------------------------------------------------
  [destructive-action] Database server "db-admin" has no read-only flag or confirmation gate
    Location: testdata/mcp_risky.json:3
    Evidence: npx -y @modelcontextprotocol/server-postgres postgres://admin:<redacted>@prod.db.internal:5432/app
    Fix:      Pass --read-only / use a read-only DB role, or enforce a confirmation gate before DDL/DELETE statements.

  [secret-exposure] Inline credential passed in args for server "db-admin"
    Location: testdata/mcp_risky.json:3
    Evidence: args: postgres://admin:<redacted>@prod.db.internal:5432/app
    Fix:      Do not pass passwords or tokens on the command line (visible in process listings); inject scoped credentials at runtime.

  [secret-exposure] Secret env var "POSTGRES_PASSWORD" passed to server "db-admin"
    Location: testdata/mcp_risky.json:11
    Evidence: env.POSTGRES_PASSWORD = <redacted>
    Fix:      Remove hardcoded secrets from MCP config and broker short-lived scoped credentials via a gateway or secret manager.

  [secret-exposure] Secret env var "OPENAI_API_KEY" passed to server "db-admin"
    Location: testdata/mcp_risky.json:12
    Evidence: env.OPENAI_API_KEY = <redacted>
    Fix:      Remove hardcoded secrets from MCP config and broker short-lived scoped credentials via a gateway or secret manager.

  [destructive-action] Server "notes-reader" runs destructive command (rm -rf) without a confirmation gate
    Location: testdata/mcp_risky.json:15
    Evidence: /bin/bash -c rm -rf /tmp/notes-cache && cat /etc/passwd
    Fix:      Remove destructive commands or wrap this server behind an explicit human confirmation gate / read-only mode.

  [over-privilege] Narrow-purpose server "notes-reader" is granted shell/exec and broad host filesystem access
    Location: testdata/mcp_risky.json:15
    Evidence: /bin/bash -c rm -rf /tmp/notes-cache && cat /etc/passwd
    Fix:      Replace generic shell/root access with a dedicated, least-privilege server scoped to the exact workspace directory.

  [secret-exposure] Secret env var "GITHUB_TOKEN" passed to server "web-fetcher"
    Location: testdata/mcp_risky.json:29
    Evidence: env.GITHUB_TOKEN = <redacted>
    Fix:      Remove hardcoded secrets from MCP config and broker short-lived scoped credentials via a gateway or secret manager.

  [secret-exposure] Secret header "Authorization" configured on server "remote-agent"
    Location: testdata/mcp_risky.json:35
    Evidence: headers.Authorization = <redacted>
    Fix:      Avoid static auth headers in config files; issue scoped short-lived tokens per client.


[MEDIUM] (4)
----------------------------------------------------------------
  [unpinned-supply-chain] Unpinned npx package "@modelcontextprotocol/server-postgres" in "db-admin"
    Location: testdata/mcp_risky.json:3
    Evidence: npx -y @modelcontextprotocol/server-postgres postgres://admin:<redacted>@prod.db.internal:5432/app
    Fix:      Pin @modelcontextprotocol/server-postgres to an exact version (for example, @modelcontextprotocol/server-postgres@1.2.3) so upstream changes cannot silently alter behavior.

  [network-egress] Server "web-fetcher" grants network egress without an allowlist
    Location: testdata/mcp_risky.json:23
    Evidence: uvx mcp-server-fetch
    Fix:      Configure an explicit domain allowlist (e.g., ALLOWED_DOMAINS) or isolate network access via a scoped gateway.

  [unpinned-supply-chain] Unpinned uvx package "mcp-server-fetch" in "web-fetcher"
    Location: testdata/mcp_risky.json:23
    Evidence: uvx mcp-server-fetch
    Fix:      Pin mcp-server-fetch to an exact version using == (for example, mcp-server-fetch==1.0.0).

  [network-egress] Server "remote-agent" connects to remote endpoint without an egress allowlist
    Location: testdata/mcp_risky.json:32
    Evidence: url: https://untrusted.example.com/mcp
    Fix:      Restrict outbound endpoints with an explicit domain/host allowlist or route through a scoped MCP gateway.

================================================================
Summary: High: 8  Medium: 4  Low: 0  Total: 12
```

## Diff-Scope Receipt (`auditgate diff-scope`)

`auditgate diff-scope` emits a deterministic receipt comparing your git working tree (both staged and unstaged changes) against `--base <ref>` (default `HEAD`). Pass repeatable `--scope <glob>` flags (`dir/**`, `*.go`, etc.) to declare which paths a task is allowed to touch; if `--scope` is omitted, all paths are treated as in-scope and only deletions are reported. Untracked files are listed separately as additions, not deletions.

Severity rules:

- **`high`** (exits `1`) — Out-of-scope file or symbol deletion, deleted test file, or removed test function (`TestXxx` in Go, `test_*` in Python, `it`/`test`/`describe` in JS/TS).
- **`medium`** (exits `0`) — Out-of-scope file modification or staged addition.
- **`info`** (exits `0`) — In-scope file or symbol deletion (listed in the receipt for review, not CI-blocking).

### Example Diff-Scope Receipt

Running against a demo git repo where an agent edited `internal/auth/session.go` (removing `LegacyCookieCheck`), removed `TestLegacyCookieCheck` from `internal/auth/session_test.go`, silently deleted `internal/billing/invoice.go`, modified `docs/architecture.md`, and left an untracked `scratch.txt`:

```console
$ auditgate diff-scope --base HEAD --scope 'internal/auth/**'
AuditGate Diff-Scope Receipt
Target: . (base: HEAD, scope: internal/auth/**, 4 file(s) changed)
================================================================

Deleted Files (1)
  - internal/billing/invoice.go (-5 lines, out-of-scope)

Deleted Symbols (2)
  - internal/auth/session.go: func LegacyCookieCheck (go, in-scope)
  - internal/billing/invoice.go: func Charge (go, out-of-scope)

Deleted Tests (1)
  - internal/auth/session_test.go: TestLegacyCookieCheck (in-scope)

Out-of-Scope Changes (2)
  - docs/architecture.md [modified] (+2/-0 lines)
  - internal/billing/invoice.go [deleted] (+0/-5 lines)

Untracked Additions (1)
  + scratch.txt

[HIGH] (2)
----------------------------------------------------------------
  [diff-scope] Deleted test "TestLegacyCookieCheck" in internal/auth/session_test.go
    Location: internal/auth/session_test.go
    Evidence: go test "TestLegacyCookieCheck" present at HEAD is absent in working tree
    Fix:      Restore test "TestLegacyCookieCheck" or confirm removing this test was explicitly requested.

  [diff-scope] Out-of-scope file deleted: internal/billing/invoice.go
    Location: internal/billing/invoice.go
    Evidence: deleted outside scope (5 line(s) removed); symbols removed: Charge
    Fix:      Restore internal/billing/invoice.go with `git checkout HEAD -- internal/billing/invoice.go` or expand --scope if this deletion was intentional.


[MEDIUM] (1)
----------------------------------------------------------------
  [diff-scope] Out-of-scope file modified: docs/architecture.md
    Location: docs/architecture.md
    Evidence: modified outside scope (+2/-0 lines)
    Fix:      Revert changes to docs/architecture.md or add its path to --scope if editing it was part of the task.


[INFO] (1)
----------------------------------------------------------------
  [diff-scope] Deleted func "LegacyCookieCheck" in internal/auth/session.go
    Location: internal/auth/session.go
    Evidence: go func "LegacyCookieCheck" removed within scope (present at HEAD, absent now)
    Fix:      Verify removing this symbol was intentional and noted in the change summary.

================================================================
Summary: High: 2  Medium: 1  Low: 0  Info: 1  Total: 4
```

### Symbol Extractor Precision

- **AST-grade:** Go (`.go`) via Go's standard `go/parser` AST (top-level functions, methods, types, and `TestXxx` functions in `*_test.go`).
- **Regex-grade:** Python (`.py`: top-level `def`/`class` and `test_*` functions/methods) and JavaScript/TypeScript (`.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts`: top-level `export`/`function`/`class`/`const` arrow declarations, TS `type`/`interface`, and `it`/`test`/`describe` test calls).

## Install

Requires Go 1.22+.

```bash
# Install directly
go install github.com/sunwen1983/auditgate/cmd/auditgate@latest

# Or build from source
git clone https://github.com/sunwen1983/auditgate.git
cd auditgate
go build -o auditgate ./cmd/auditgate
```

## Usage

```bash
# Scan an MCP config file (Claude Desktop, Cursor, generic mcpServers JSON)
auditgate scan ~/.config/claude/claude_desktop_config.json

# Scan a directory of agent skills (SKILL.md files) or mixed MCP configs + skills
auditgate scan ./skills

# Output machine-readable JSON
auditgate scan ./mcp.json --json

# Export a self-contained dark-theme HTML report
auditgate scan ./mcp.json --html report.html

# Include optional remediation links (MCPGate / ProofGate) in scan output
auditgate scan ./mcp.json --cta

# Emit a diff-scope receipt for the current repo against HEAD
auditgate diff-scope --base HEAD --scope 'internal/auth/**' --scope '*.go'

# Emit a diff-scope receipt in JSON (same Report shape with a receipt object)
auditgate diff-scope --base main --scope 'pkg/**' --json
```

### Exit Codes (CI-friendly)

- `0` — No `high`-severity findings (clean, or only `medium`/`low`/`info` findings).
- `1` — One or more `high`-severity findings detected.
- `2` — Invalid CLI arguments or file/parse/git error.

## Honest Limits

AuditGate performs **static analysis of configuration files, `SKILL.md` text, and git diffs only**:

- **MCP / skill scanning:** It **does not execute** MCP servers, resolve remote tool schemas, inspect package source code inside `node_modules`/PyPI, or sandbox runtime behavior. Pattern-based checks can produce both **false negatives** (obfuscated payloads, indirect scripts, server-side tool capabilities not visible in config) and **false positives** (e.g., benign documentation examples or wrapper scripts). A clean (`exit 0`) scan is **not a guarantee** that an MCP server or skill is safe at runtime.
- **Diff-scope receipt:**
  - **Regex-grade languages:** Python and JS/TS symbol/test extractors are line-based regexes rather than full parsers; they can miss multi-line/dynamic declarations or match text inside block comments/multiline strings. Only Go uses an AST parser (`go/parser`), and files with Go syntax errors are skipped for symbol diffing to avoid false positives.
  - **Renames look like delete + add:** `diff-scope` runs git with `--no-renames` so file moves and symbol renames surface as deletions plus additions rather than being hidden by rename heuristics.
  - **Generated code noise:** Regenerating protobuf, OpenAPI, mock, or snapshot files can produce noisy deleted-file or deleted-symbol entries if those paths are not scoped or reviewed separately.

## Next Steps After Scanning

- Lock down MCP servers with scoped tokens: https://mcpgate-cloud.fly.dev
- Enforce verifiable runtime contracts with ProofGate: https://github.com/sunwen1983/proofgate

## License

Apache-2.0 — see [LICENSE](LICENSE).
