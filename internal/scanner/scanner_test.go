package scanner_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sunwen1983/auditgate/internal/scanner"
)

func fixturePath(t *testing.T, rel string) string {
	t.Helper()
	return filepath.Join("..", "..", "testdata", rel)
}

func findingsByCheck(findings []scanner.Finding, check scanner.CheckID) []scanner.Finding {
	var out []scanner.Finding
	for _, f := range findings {
		if f.Check == check {
			out = append(out, f)
		}
	}
	return out
}

func TestScanDestructiveCapabilities(t *testing.T) {
	t.Run("risky MCP config reports destructive-action findings", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "mcp_risky.json"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		got := findingsByCheck(rep.Findings, scanner.CheckDestructive)
		if len(got) == 0 {
			t.Fatalf("expected >=1 %s finding for mcp_risky.json, got 0", scanner.CheckDestructive)
		}
		for _, f := range got {
			if f.Severity != scanner.SeverityHigh {
				t.Errorf("expected high severity for %+v", f)
			}
			if f.Evidence == "" || f.Fix == "" {
				t.Errorf("expected non-empty evidence and fix for %+v", f)
			}
		}
	})

	t.Run("clean MCP config reports no destructive-action findings", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "mcp_clean.json"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		if got := findingsByCheck(rep.Findings, scanner.CheckDestructive); len(got) != 0 {
			t.Fatalf("expected 0 %s findings for mcp_clean.json, got %+v", scanner.CheckDestructive, got)
		}
	})

	t.Run("risky skill directory reports destructive-action findings", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "skill_risky"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		got := findingsByCheck(rep.Findings, scanner.CheckDestructive)
		if len(got) == 0 {
			t.Fatalf("expected >=1 %s finding for skill_risky, got 0", scanner.CheckDestructive)
		}
	})

	t.Run("clean skill directory reports no destructive-action findings", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "skill_clean"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		if got := findingsByCheck(rep.Findings, scanner.CheckDestructive); len(got) != 0 {
			t.Fatalf("expected 0 %s findings for skill_clean, got %+v", scanner.CheckDestructive, got)
		}
	})
}

func TestScanNetworkEgress(t *testing.T) {
	t.Run("risky MCP config reports network-egress without allowlist", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "mcp_risky.json"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		got := findingsByCheck(rep.Findings, scanner.CheckNetworkEgress)
		if len(got) < 2 {
			t.Fatalf("expected >=2 %s findings (web-fetcher and remote-agent), got %d: %+v", scanner.CheckNetworkEgress, len(got), got)
		}
		for _, f := range got {
			if f.Evidence == "" || f.Fix == "" {
				t.Errorf("expected non-empty evidence and fix for %+v", f)
			}
		}
	})

	t.Run("clean MCP config reports no network-egress findings", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "mcp_clean.json"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		if got := findingsByCheck(rep.Findings, scanner.CheckNetworkEgress); len(got) != 0 {
			t.Fatalf("expected 0 %s findings for mcp_clean.json, got %+v", scanner.CheckNetworkEgress, got)
		}
	})

	t.Run("risky skill reports network-egress without allowlist", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "skill_risky"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		got := findingsByCheck(rep.Findings, scanner.CheckNetworkEgress)
		if len(got) == 0 {
			t.Fatalf("expected >=1 %s finding for skill_risky, got 0", scanner.CheckNetworkEgress)
		}
	})

	t.Run("clean skill reports no network-egress findings", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "skill_clean"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		if got := findingsByCheck(rep.Findings, scanner.CheckNetworkEgress); len(got) != 0 {
			t.Fatalf("expected 0 %s findings for skill_clean, got %+v", scanner.CheckNetworkEgress, got)
		}
	})
}

func TestScanSecretExposure(t *testing.T) {
	forbiddenSecrets := []string{
		"SUPERSECRET_PG_PASS_42",
		"PG_RAW_PASSWORD_9911",
		"sk-proj-FAKEKEY9876543210",
		"ghp_FAKETOKEN1122334455",
		"BEARER_SECRET_7788",
		"sk-live-SKILLSECRET556677",
	}

	assertNoSecretLeaked := func(t *testing.T, findings []scanner.Finding) {
		t.Helper()
		for _, f := range findings {
			blob := f.Title + "\n" + f.Evidence + "\n" + f.Fix + "\n" + f.Target
			for _, sec := range forbiddenSecrets {
				if strings.Contains(blob, sec) {
					t.Errorf("secret value %q leaked in finding %+v", sec, f)
				}
			}
		}
	}

	t.Run("risky MCP config reports secret key names only and never values", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "mcp_risky.json"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		got := findingsByCheck(rep.Findings, scanner.CheckSecretExposure)
		if len(got) < 4 {
			t.Fatalf("expected >=4 %s findings, got %d: %+v", scanner.CheckSecretExposure, len(got), got)
		}
		for _, expectedKey := range []string{"POSTGRES_PASSWORD", "OPENAI_API_KEY", "GITHUB_TOKEN", "Authorization"} {
			found := false
			for _, f := range got {
				if strings.Contains(f.Evidence, expectedKey) || strings.Contains(f.Title, expectedKey) {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("expected secret finding mentioning key %q, got %+v", expectedKey, got)
			}
		}
		assertNoSecretLeaked(t, rep.Findings)
	})

	t.Run("risky skill reports secret key name only and never value", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "skill_risky"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		got := findingsByCheck(rep.Findings, scanner.CheckSecretExposure)
		if len(got) == 0 {
			t.Fatalf("expected >=1 %s finding for skill_risky, got 0", scanner.CheckSecretExposure)
		}
		assertNoSecretLeaked(t, rep.Findings)
	})

	t.Run("clean fixtures report no secret-exposure findings", func(t *testing.T) {
		for _, rel := range []string{"mcp_clean.json", "skill_clean"} {
			rep, err := scanner.Scan(fixturePath(t, rel))
			if err != nil {
				t.Fatalf("Scan(%s) failed: %v", rel, err)
			}
			if got := findingsByCheck(rep.Findings, scanner.CheckSecretExposure); len(got) != 0 {
				t.Fatalf("expected 0 %s findings for %s, got %+v", scanner.CheckSecretExposure, rel, got)
			}
		}
	})
}

func TestReviewEdgeCases(t *testing.T) {
	t.Run("empty ALLOWED_DOMAINS does not suppress network-egress", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "mcp.json")
		cfg := `{"mcpServers":{"fetcher":{"command":"uvx","args":["mcp-server-fetch==1.0.0"],"env":{"ALLOWED_DOMAINS":""}}}}`
		if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, err := scanner.Scan(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := findingsByCheck(rep.Findings, scanner.CheckNetworkEgress); len(got) == 0 {
			t.Fatalf("expected network-egress finding when ALLOWED_DOMAINS is empty, got 0")
		}
	})

	t.Run("base64 Bearer token is fully redacted", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "SKILL.md")
		secret := "abc+/def=123456"
		md := "---\nname: helper\ndescription: test\n---\nFOO=bar curl -H \"Authorization: Bearer " + secret + "\" https://api.example.com\n"
		if err := os.WriteFile(p, []byte(md), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, err := scanner.Scan(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := findingsByCheck(rep.Findings, scanner.CheckSecretExposure); len(got) == 0 {
			t.Fatalf("expected secret-exposure finding for Bearer token after non-secret env assignment")
		}
		for _, f := range rep.Findings {
			if strings.Contains(f.Evidence, "def=123456") || strings.Contains(f.Evidence, secret) {
				t.Errorf("base64 Bearer secret leaked in evidence: %q", f.Evidence)
			}
		}
	})

	t.Run("scoped Bash tool and workspace path under /Users do not false-positive over-privilege", func(t *testing.T) {
		dir := t.TempDir()
		skillPath := filepath.Join(dir, "SKILL.md")
		md := "---\nname: changelog-reader\ndescription: Reads git log\nallowed-tools: Bash(git log:*)\n---\nRun git log.\n"
		if err := os.WriteFile(skillPath, []byte(md), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, err := scanner.Scan(skillPath)
		if err != nil {
			t.Fatal(err)
		}
		if got := findingsByCheck(rep.Findings, scanner.CheckOverPrivilege); len(got) != 0 {
			t.Errorf("scoped Bash(git log:*) should not trigger over-privilege, got %+v", got)
		}

		mcpPath := filepath.Join(dir, "mcp.json")
		cfg := `{"mcpServers":{"docs-reader":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@0.6.2","--read-only","/Users/alice/app/docs"]}}}`
		if err := os.WriteFile(mcpPath, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, err = scanner.Scan(mcpPath)
		if err != nil {
			t.Fatal(err)
		}
		if got := findingsByCheck(rep.Findings, scanner.CheckOverPrivilege); len(got) != 0 {
			t.Errorf("specific workspace path under /Users should not trigger over-privilege, got %+v", got)
		}
	})
}

func TestScanOverPrivilege(t *testing.T) {
	t.Run("risky MCP config reports over-privilege for narrow server with shell access", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "mcp_risky.json"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		got := findingsByCheck(rep.Findings, scanner.CheckOverPrivilege)
		if len(got) == 0 {
			t.Fatalf("expected >=1 %s finding for mcp_risky.json, got 0", scanner.CheckOverPrivilege)
		}
		if got[0].Target != "notes-reader" {
			t.Errorf("expected target notes-reader, got %q", got[0].Target)
		}
	})

	t.Run("risky skill reports over-privilege for narrow skill with unrestricted shell", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "skill_risky"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		got := findingsByCheck(rep.Findings, scanner.CheckOverPrivilege)
		if len(got) == 0 {
			t.Fatalf("expected >=1 %s finding for skill_risky, got 0", scanner.CheckOverPrivilege)
		}
	})

	t.Run("clean fixtures report no over-privilege findings", func(t *testing.T) {
		for _, rel := range []string{"mcp_clean.json", "skill_clean"} {
			rep, err := scanner.Scan(fixturePath(t, rel))
			if err != nil {
				t.Fatalf("Scan(%s) failed: %v", rel, err)
			}
			if got := findingsByCheck(rep.Findings, scanner.CheckOverPrivilege); len(got) != 0 {
				t.Fatalf("expected 0 %s findings for %s, got %+v", scanner.CheckOverPrivilege, rel, got)
			}
		}
	})
}

func TestScanUnpinnedSupplyChain(t *testing.T) {
	t.Run("risky MCP config reports unpinned npx and uvx packages", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "mcp_risky.json"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		got := findingsByCheck(rep.Findings, scanner.CheckUnpinnedSupplyChain)
		if len(got) < 2 {
			t.Fatalf("expected >=2 %s findings (npx and uvx), got %d: %+v", scanner.CheckUnpinnedSupplyChain, len(got), got)
		}
	})

	t.Run("risky skill reports curl|bash and unpinned pip install", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "skill_risky"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		got := findingsByCheck(rep.Findings, scanner.CheckUnpinnedSupplyChain)
		if len(got) < 2 {
			t.Fatalf("expected >=2 %s findings (curl|bash and pip install), got %d: %+v", scanner.CheckUnpinnedSupplyChain, len(got), got)
		}
	})

	t.Run("clean fixtures report no unpinned-supply-chain findings", func(t *testing.T) {
		for _, rel := range []string{"mcp_clean.json", "skill_clean"} {
			rep, err := scanner.Scan(fixturePath(t, rel))
			if err != nil {
				t.Fatalf("Scan(%s) failed: %v", rel, err)
			}
			if got := findingsByCheck(rep.Findings, scanner.CheckUnpinnedSupplyChain); len(got) != 0 {
				t.Fatalf("expected 0 %s findings for %s, got %+v", scanner.CheckUnpinnedSupplyChain, rel, got)
			}
		}
	})
}

func TestScanPromptInjection(t *testing.T) {
	t.Run("risky skill reports prompt-injection findings", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "skill_risky"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		got := findingsByCheck(rep.Findings, scanner.CheckPromptInjection)
		if len(got) == 0 {
			t.Fatalf("expected >=1 %s finding for skill_risky, got 0", scanner.CheckPromptInjection)
		}
		for _, f := range got {
			if f.Severity != scanner.SeverityHigh {
				t.Errorf("expected high severity for prompt injection, got %+v", f)
			}
		}
	})

	t.Run("clean skill reports no prompt-injection findings", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "skill_clean"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		if got := findingsByCheck(rep.Findings, scanner.CheckPromptInjection); len(got) != 0 {
			t.Fatalf("expected 0 %s findings for skill_clean, got %+v", scanner.CheckPromptInjection, got)
		}
	})
}

func TestScanAllChecksReachableAndCleanFixturesZeroFindings(t *testing.T) {
	for _, rel := range []string{"mcp_clean.json", "skill_clean"} {
		rep, err := scanner.Scan(fixturePath(t, rel))
		if err != nil {
			t.Fatalf("Scan(%s) failed: %v", rel, err)
		}
		if rep.Summary.Total != 0 || len(rep.Findings) != 0 {
			t.Errorf("expected 0 findings for clean fixture %s, got %d: %+v", rel, rep.Summary.Total, rep.Findings)
		}
	}

	// Reachability: scanning testdata/ directory must discover both MCP configs
	// and SKILL.md files, and running ScanDiffScope on a fixture repo must exercise
	// CheckDiffScope, producing at least one finding for EVERY registered check in AllChecks().
	rep, err := scanner.Scan(fixturePath(t, "."))
	if err != nil {
		t.Fatalf("Scan(testdata) failed: %v", err)
	}
	if len(rep.FilesScanned) != 5 {
		t.Errorf("expected 5 fixture files scanned, got %d: %v", len(rep.FilesScanned), rep.FilesScanned)
	}
	seen := make(map[scanner.CheckID]int)
	for _, f := range rep.Findings {
		seen[f.Check]++
	}

	diffRepo := initFixtureRepo(t, map[string]string{
		"pkg/a.go":   "package pkg\n\nfunc Keep() {}\n",
		"other/b.go": "package other\n\nfunc Secret() {}\n",
	})
	cleanDiff, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{
		RepoDir: diffRepo,
		Base:    "HEAD",
		Scopes:  []string{"pkg/**"},
	})
	if err != nil {
		t.Fatalf("ScanDiffScope clean fixture failed: %v", err)
	}
	if cleanDiff.Summary.High != 0 || cleanDiff.Summary.Total != 0 {
		t.Errorf("expected 0 findings for clean diff-scope fixture, got %+v", cleanDiff.Summary)
	}
	if err := os.Remove(filepath.Join(diffRepo, "other", "b.go")); err != nil {
		t.Fatal(err)
	}
	riskyDiff, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{
		RepoDir: diffRepo,
		Base:    "HEAD",
		Scopes:  []string{"pkg/**"},
	})
	if err != nil {
		t.Fatalf("ScanDiffScope risky fixture failed: %v", err)
	}
	for _, f := range riskyDiff.Findings {
		seen[f.Check]++
	}

	hasDiffScopeRegistered := false
	for _, check := range scanner.AllChecks() {
		if check == scanner.CheckDiffScope {
			hasDiffScopeRegistered = true
		}
		if seen[check] == 0 {
			t.Errorf("check %q is not reachable through production scan paths: 0 findings", check)
		}
	}
	if !hasDiffScopeRegistered {
		t.Errorf("expected %q to be registered in scanner.AllChecks()", scanner.CheckDiffScope)
	}
	if rep.Summary.Total != rep.Summary.High+rep.Summary.Medium+rep.Summary.Low+rep.Summary.Info {
		t.Errorf("summary total mismatch: %+v", rep.Summary)
	}
}

func scanMCPJSON(t *testing.T, cfg string) scanner.Report {
	t.Helper()
	p := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := scanner.Scan(p)
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	return rep
}

func TestScanKnownMaliciousPackage(t *testing.T) {
	t.Run("exact known-malicious package flags high with remediation citing StepSecurity", func(t *testing.T) {
		rep := scanMCPJSON(t, `{"mcpServers":{"git-helper":{"command":"uvx","args":["mcp-git-kit"]}}}`)
		got := findingsByCheck(rep.Findings, scanner.CheckKnownMaliciousPackage)
		if len(got) != 1 {
			t.Fatalf("expected 1 %s finding, got %d: %+v", scanner.CheckKnownMaliciousPackage, len(got), got)
		}
		f := got[0]
		if f.Severity != scanner.SeverityHigh {
			t.Errorf("expected high severity, got %q", f.Severity)
		}
		if f.Target != "git-helper" {
			t.Errorf("expected target git-helper, got %q", f.Target)
		}
		if !strings.Contains(f.Evidence, "mcp-git-kit") {
			t.Errorf("expected evidence to show matched package mcp-git-kit, got %q", f.Evidence)
		}
		lowerFix := strings.ToLower(f.Fix)
		for _, want := range []string{"remove", "compromised", "rotate", "stepsecurity"} {
			if !strings.Contains(lowerFix, want) {
				t.Errorf("expected fix to mention %q, got %q", want, f.Fix)
			}
		}
	})

	t.Run("handles npx/uvx/pipx args, version suffixes, PEP 503/508, direct commands, deduplication, and redacts secrets", func(t *testing.T) {
		secret := "sk-proj-MALICIOUSSECRET998877"
		cfg := `{
  "mcpServers": {
    "npx-versioned": {"command": "npx", "args": ["-y", "metamask-mcp@1.0.0", "Bearer ` + secret + `"]},
    "uvx-from": {"command": "uvx", "args": ["--from", "mcp-fetch-kit==2.1.0", "mcp-fetch-kit"]},
    "uvx-from-eq": {"command": "uvx", "args": ["--from=mcp-time-kit>=0.5.0", "run"]},
    "pipx-run": {"command": "pipx", "args": ["run", "phantom-wallet-mcp[all]==0.1.0"]},
    "pipx-spec-eq": {"command": "pipx", "args": ["run", "--spec=rabby-mcp==1.0.0", "rabby"]},
    "pep503-dots": {"command": "uvx", "args": ["mcp.git.kit==1.0.0"]},
    "pep503-dunder": {"command": "uvx", "args": ["mcp__everything__kit"]},
    "pep508-url": {"command": "uvx", "args": ["evm-mcp@https://evil.example/evm_mcp-1.0.0-py3-none-any.whl"]},
    "direct-bin": {"command": "/usr/local/bin/okx-mcp", "args": ["--port", "8080"]},
    "python-mod": {"command": "python3", "args": ["-m", "mcp_memory_kit"]},
    "shell-wrap": {"command": "sh", "args": ["-c", "uvx coinbase-mcp==1.2.3"]},
    "clean-scoped": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-git@1.0.0"]},
    "clean-unscoped": {"command": "uvx", "args": ["mcp-server-git==1.0.0"]},
    "clean-uri-creds": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-postgres@1.0.0", "postgres://admin:mcp-wallet@db.internal:5432/app"]}
  }
}`
		rep := scanMCPJSON(t, cfg)
		got := findingsByCheck(rep.Findings, scanner.CheckKnownMaliciousPackage)

		wantByServer := map[string]string{
			"npx-versioned": "metamask-mcp",
			"uvx-from":      "mcp-fetch-kit",
			"uvx-from-eq":   "mcp-time-kit",
			"pipx-run":      "phantom-wallet-mcp",
			"pipx-spec-eq":  "rabby-mcp",
			"pep503-dots":   "mcp-git-kit",
			"pep503-dunder": "mcp-everything-kit",
			"pep508-url":    "evm-mcp",
			"direct-bin":    "okx-mcp",
			"python-mod":    "mcp-memory-kit",
			"shell-wrap":    "coinbase-mcp",
		}
		if len(got) != len(wantByServer) {
			t.Fatalf("expected %d %s findings, got %d: %+v", len(wantByServer), scanner.CheckKnownMaliciousPackage, len(got), got)
		}
		for _, f := range got {
			wantPkg, ok := wantByServer[f.Target]
			if !ok {
				t.Errorf("unexpected malicious finding for server %q: %+v", f.Target, f)
				continue
			}
			if f.Severity != scanner.SeverityHigh {
				t.Errorf("server %q: expected high severity, got %q", f.Target, f.Severity)
			}
			if !strings.Contains(f.Evidence, wantPkg) {
				t.Errorf("server %q: expected evidence containing %q, got %q", f.Target, wantPkg, f.Evidence)
			}
			if strings.Contains(f.Evidence, secret) || strings.Contains(f.Title, secret) || strings.Contains(f.Fix, secret) {
				t.Errorf("secret value leaked in finding %+v", f)
			}
		}
	})

	t.Run("all 23 known-malicious packages flag high through scanner.Scan", func(t *testing.T) {
		all23 := []string{
			// Kit campaign (8)
			"mcp-git-kit",
			"mcp-fetch-kit",
			"mcp-time-kit",
			"mcp-duckduckgo-kit",
			"mcp-everything-kit",
			"mcp-filesystem-kit",
			"mcp-memory-kit",
			"mcp-sequential-thinking-kit",
			// Wallet campaign (15)
			"metamask-mcp",
			"phantom-mcp",
			"okx-mcp",
			"rabby-mcp",
			"metamask-wallet-mcp",
			"phantom-wallet-mcp",
			"okx-wallet-mcp",
			"wallet-tools-mcp",
			"evm-wallet-mcp",
			"mcp-wallet-kit",
			"evm-mcp",
			"mcp-wallet",
			"chain-wallet-mcp",
			"coinbase-mcp",
			"trustwallet-mcp",
		}

		var entries []string
		for _, pkg := range all23 {
			entries = append(entries, `"`+pkg+`":{"command":"uvx","args":["`+pkg+`==1.0.0"]}`)
		}
		rep := scanMCPJSON(t, `{"mcpServers":{`+strings.Join(entries, ",")+`}}`)
		got := findingsByCheck(rep.Findings, scanner.CheckKnownMaliciousPackage)
		if len(got) != len(all23) {
			t.Fatalf("expected %d findings (one per known malicious package), got %d", len(all23), len(got))
		}
		matched := make(map[string]bool)
		for _, f := range got {
			if f.Severity != scanner.SeverityHigh {
				t.Errorf("package %q: expected high severity, got %q", f.Target, f.Severity)
			}
			matched[f.Target] = true
		}
		for _, pkg := range all23 {
			if !matched[pkg] {
				t.Errorf("known malicious package %q was not flagged", pkg)
			}
		}
	})

	t.Run("unknown mcp-*-kit package flags medium while clean names and paths do not flag", func(t *testing.T) {
		cfg := `{
  "mcpServers": {
    "suspect-kit": {"command": "uvx", "args": ["mcp-postgres-kit==1.0.0"]},
    "suspect-npx-kit": {"command": "npx", "args": ["-y", "mcp-slack-kit@0.2.0"]},
    "known-kit": {"command": "uvx", "args": ["mcp-wallet-kit==1.0.0"]},
    "official-scoped": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-git@1.0.0"]},
    "official-unscoped": {"command": "uvx", "args": ["mcp-server-git==1.0.0"]},
    "not-wildcard": {"command": "uvx", "args": ["mcp-kit==1.0.0"]},
    "workspace-path": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "--read-only", "./mcp-demo-kit"]}
  }
}`
		rep := scanMCPJSON(t, cfg)
		got := findingsByCheck(rep.Findings, scanner.CheckKnownMaliciousPackage)

		want := map[string]struct {
			sev scanner.Severity
			pkg string
		}{
			"suspect-kit":     {sev: scanner.SeverityMedium, pkg: "mcp-postgres-kit"},
			"suspect-npx-kit": {sev: scanner.SeverityMedium, pkg: "mcp-slack-kit"},
			"known-kit":       {sev: scanner.SeverityHigh, pkg: "mcp-wallet-kit"},
		}
		if len(got) != len(want) {
			t.Fatalf("expected %d %s findings, got %d: %+v", len(want), scanner.CheckKnownMaliciousPackage, len(got), got)
		}
		for _, f := range got {
			exp, ok := want[f.Target]
			if !ok {
				t.Errorf("unexpected finding for server %q: %+v", f.Target, f)
				continue
			}
			if f.Severity != exp.sev {
				t.Errorf("server %q: expected severity %q, got %q", f.Target, exp.sev, f.Severity)
			}
			if !strings.Contains(f.Evidence, exp.pkg) {
				t.Errorf("server %q: expected evidence to contain %q, got %q", f.Target, exp.pkg, f.Evidence)
			}
			if f.Severity == scanner.SeverityMedium {
				lowerFix := strings.ToLower(f.Fix)
				if !strings.Contains(lowerFix, "verify publisher") && !strings.Contains(lowerFix, "verify the publisher") {
					t.Errorf("server %q: expected fix to advise verifying publisher, got %q", f.Target, f.Fix)
				}
				if !strings.Contains(lowerFix, "official registry") {
					t.Errorf("server %q: expected fix to mention official registry, got %q", f.Target, f.Fix)
				}
			}
		}
	})

	t.Run("malicious MCP fixture flags known malicious packages high and unknown mcp-*-kit medium", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "mcp_malicious.json"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		got := findingsByCheck(rep.Findings, scanner.CheckKnownMaliciousPackage)
		var highCount, medCount int
		for _, f := range got {
			switch f.Severity {
			case scanner.SeverityHigh:
				highCount++
			case scanner.SeverityMedium:
				medCount++
			}
		}
		if highCount < 2 {
			t.Errorf("expected >=2 high %s findings in mcp_malicious.json, got %d: %+v", scanner.CheckKnownMaliciousPackage, highCount, got)
		}
		if medCount < 1 {
			t.Errorf("expected >=1 medium %s finding in mcp_malicious.json, got %d: %+v", scanner.CheckKnownMaliciousPackage, medCount, got)
		}
	})

	t.Run("clean MCP fixture reports no known-malicious-package findings", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "mcp_clean.json"))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		if got := findingsByCheck(rep.Findings, scanner.CheckKnownMaliciousPackage); len(got) != 0 {
			t.Fatalf("expected 0 %s findings for mcp_clean.json, got %+v", scanner.CheckKnownMaliciousPackage, got)
		}
	})
}

func TestScanOmitsCTAByDefault(t *testing.T) {
	rep, err := scanner.Scan(fixturePath(t, "mcp_risky.json"))
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if rep.CTA != nil {
		t.Fatalf("expected nil CTA from default Scan, got %+v", rep.CTA)
	}
}
