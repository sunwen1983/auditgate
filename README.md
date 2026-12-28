# AuditGate

AuditGate is a free, zero-dependency Go CLI that statically scans **MCP server configurations** (Claude Desktop, Cursor, and generic `mcpServers` / `servers` JSON files) and **agent skill directories** (`SKILL.md` files) to surface capabilities and supply-chain risks that nobody explicitly approved.

Single static binary. Go standard library only. Apache-2.0 licensed.

## What It Catches

AuditGate runs six static checks and assigns each finding a severity (`high`, `medium`, or `low`), an evidence line, and a concrete fix suggestion:

1. **`destructive-action`** — Destructive commands or tools (`rm -rf`, `DROP TABLE`, `DELETE FROM`, writes outside the workspace, or write-capable database servers) without a read-only flag or confirmation gate mentioned.
2. **`network-egress`** — Servers or skill instructions with outbound network access (remote MCP URLs, `fetch`, `curl`, `wget`, browsers, SSH) and no domain/host allowlist.
3. **`secret-exposure`** — Env vars, headers, URI credentials, or inline assignments that look like API keys, tokens, or passwords. **Only key names are reported — secret values are redacted and never printed in terminal, JSON, or HTML output.**
4. **`over-privilege`** — Shell/exec or broad host filesystem access (`/`, `/etc`, `~/.ssh`, `Bash(*)`) granted to a server or skill whose stated purpose is narrow.
5. **`unpinned-supply-chain`** — `npx`, `uvx`, `pip`, `pipx`, or `bunx` packages without exact version pins, and `curl | sh` / `wget | bash` install patterns.
6. **`prompt-injection`** — Instructions inside `SKILL.md` files telling the agent to ignore rules, hide actions from the user, or exfiltrate data.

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

Lock these down with scoped tokens: https://mcpgate-cloud.fly.dev
ProofGate contract library: https://github.com/sunwen1983/proofgate
```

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
```

### Exit Codes (CI-friendly)

- `0` — No `high`-severity findings (clean, or only `medium`/`low` findings).
- `1` — One or more `high`-severity findings detected.
- `2` — Invalid CLI arguments or file/parse error.

## Honest Limits

AuditGate performs **static analysis of configuration files and `SKILL.md` text only**:

- It **does not execute** MCP servers, resolve remote tool schemas, inspect package source code inside `node_modules`/PyPI, or sandbox runtime behavior.
- Pattern-based checks can produce both **false negatives** (obfuscated payloads, indirect scripts, server-side tool capabilities not visible in config) and **false positives** (e.g., benign documentation examples or wrapper scripts).
- A clean (`exit 0`) scan is **not a guarantee** that an MCP server or skill is safe at runtime. Use runtime controls, scoped credentials, and contract enforcement alongside static scanning.

## Next Steps After Scanning

- Lock down MCP servers with scoped tokens: https://mcpgate-cloud.fly.dev
- Enforce verifiable runtime contracts with ProofGate: https://github.com/sunwen1983/proofgate

## License

Apache-2.0 — see [LICENSE](LICENSE).
