package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sunwen1983/auditgate/internal/cli"
)

var fixtureSecrets = []string{
	"SUPERSECRET_PG_PASS_42",
	"PG_RAW_PASSWORD_9911",
	"sk-proj-FAKEKEY9876543210",
	"ghp_FAKETOKEN1122334455",
	"BEARER_SECRET_7788",
	"sk-live-SKILLSECRET556677",
}

func fixturePath(t *testing.T, rel string) string {
	t.Helper()
	return filepath.Join("..", "..", "testdata", rel)
}

func assertNoSecret(t *testing.T, label, content string) {
	t.Helper()
	for _, sec := range fixtureSecrets {
		if strings.Contains(content, sec) {
			t.Errorf("%s leaked secret value %q", label, sec)
		}
	}
}

func assertNoCTA(t *testing.T, label, content string) {
	t.Helper()
	lower := strings.ToLower(content)
	for _, forbidden := range []string{
		"mcpgate",
		"proofgate",
		"lock these down",
	} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("%s unexpectedly contains CTA text %q:\n%s", label, forbidden, content)
		}
	}
}

func TestCLIScanExitCodesAndSecretRedaction(t *testing.T) {
	t.Run("risky MCP config exits 1 and never leaks secrets across terminal, JSON, and HTML", func(t *testing.T) {
		htmlPath := filepath.Join(t.TempDir(), "report.html")
		var stdout, stderr bytes.Buffer

		code := cli.Run([]string{"scan", fixturePath(t, "mcp_risky.json"), "--cta", "--html", htmlPath}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit code 1, got %d (stderr: %s)", code, stderr.String())
		}
		termOut := stdout.String()
		if !strings.Contains(termOut, "Lock these down with scoped tokens: https://mcpgate-cloud.fly.dev") {
			t.Errorf("terminal output missing CTA:\n%s", termOut)
		}
		assertNoSecret(t, "terminal output", termOut)

		htmlBytes, err := os.ReadFile(htmlPath)
		if err != nil {
			t.Fatalf("expected HTML report at %s: %v", htmlPath, err)
		}
		htmlOut := string(htmlBytes)
		if !strings.Contains(htmlOut, "<!DOCTYPE html>") || !strings.Contains(htmlOut, "https://mcpgate-cloud.fly.dev") {
			t.Errorf("HTML output missing expected structure or CTA")
		}
		assertNoSecret(t, "HTML output", htmlOut)

		// Also verify --json with flags after path
		stdout.Reset()
		stderr.Reset()
		code = cli.Run([]string{"scan", fixturePath(t, "mcp_risky.json"), "--json", "--cta"}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit code 1 for --json, got %d (stderr: %s)", code, stderr.String())
		}
		jsonOut := stdout.String()
		assertNoSecret(t, "JSON output", jsonOut)

		var parsed struct {
			Target       string   `json:"target"`
			FilesScanned []string `json:"files_scanned"`
			Summary      struct {
				High   int `json:"high"`
				Medium int `json:"medium"`
				Low    int `json:"low"`
				Total  int `json:"total"`
			} `json:"summary"`
			Findings []struct {
				Check    string `json:"check"`
				Severity string `json:"severity"`
				Evidence string `json:"evidence"`
				Fix      string `json:"fix"`
			} `json:"findings"`
			CTA *struct {
				Message      string `json:"message"`
				MCPGateURL   string `json:"mcpgate_url"`
				ProofGateURL string `json:"proofgate_url"`
			} `json:"cta"`
		}
		if err := json.Unmarshal([]byte(jsonOut), &parsed); err != nil {
			t.Fatalf("JSON unmarshal failed: %v\n%s", err, jsonOut)
		}
		if parsed.Summary.High < 1 || parsed.Summary.Total != len(parsed.Findings) {
			t.Errorf("unexpected JSON summary: %+v (findings=%d)", parsed.Summary, len(parsed.Findings))
		}
		if parsed.CTA == nil || parsed.CTA.MCPGateURL != "https://mcpgate-cloud.fly.dev" {
			t.Errorf("unexpected CTA mcpgate_url: %+v", parsed.CTA)
		}
	})

	t.Run("risky skill directory exits 1 and never leaks secrets", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := cli.Run([]string{"scan", "--json", fixturePath(t, "skill_risky")}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit code 1, got %d (stderr: %s)", code, stderr.String())
		}
		assertNoSecret(t, "skill JSON output", stdout.String())
	})

	t.Run("clean fixtures exit 0", func(t *testing.T) {
		for _, rel := range []string{"mcp_clean.json", "skill_clean"} {
			var stdout, stderr bytes.Buffer
			code := cli.Run([]string{"scan", fixturePath(t, rel)}, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("expected exit code 0 for %s, got %d (stdout: %s, stderr: %s)", rel, code, stdout.String(), stderr.String())
			}
			if !strings.Contains(stdout.String(), "Total: 0") {
				t.Errorf("expected Total: 0 for %s, got:\n%s", rel, stdout.String())
			}
		}
	})

	t.Run("medium-only findings exit 0", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "mcp.json")
		// Unpinned uvx + network egress (both medium, no high findings)
		cfg := `{"mcpServers":{"fetcher":{"command":"uvx","args":["mcp-server-fetch"]}}}`
		if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := cli.Run([]string{"scan", cfgPath}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit code 0 when only medium findings exist, got %d:\n%s", code, stdout.String())
		}
		if !strings.Contains(stdout.String(), "Medium:") {
			t.Errorf("expected medium findings in output:\n%s", stdout.String())
		}
	})

	t.Run("invalid usage returns exit code 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := cli.Run([]string{}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("expected exit code 2 for missing command, got %d", code)
		}
		if stderr.Len() == 0 {
			t.Errorf("expected usage message on stderr")
		}
	})
}

func TestCLIScanCTAOptIn(t *testing.T) {
	t.Run("default output omits CTA across terminal, JSON, and HTML", func(t *testing.T) {
		htmlPath := filepath.Join(t.TempDir(), "default.html")
		var stdout, stderr bytes.Buffer

		code := cli.Run([]string{"scan", fixturePath(t, "mcp_risky.json"), "--html", htmlPath}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit code 1, got %d (stderr: %s)", code, stderr.String())
		}
		assertNoCTA(t, "default terminal output", stdout.String())

		htmlBytes, err := os.ReadFile(htmlPath)
		if err != nil {
			t.Fatalf("expected HTML report at %s: %v", htmlPath, err)
		}
		htmlOut := string(htmlBytes)
		if !strings.Contains(htmlOut, "<!DOCTYPE html>") {
			t.Errorf("default HTML output missing DOCTYPE")
		}
		assertNoCTA(t, "default HTML output", htmlOut)

		stdout.Reset()
		stderr.Reset()
		code = cli.Run([]string{"scan", "--json", fixturePath(t, "mcp_risky.json")}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit code 1 for default --json, got %d (stderr: %s)", code, stderr.String())
		}
		jsonOut := stdout.String()
		assertNoCTA(t, "default JSON output", jsonOut)

		var decoded map[string]any
		if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
			t.Fatalf("JSON unmarshal failed: %v\n%s", err, jsonOut)
		}
		if _, exists := decoded["cta"]; exists {
			t.Errorf("default JSON output unexpectedly included cta key: %#v", decoded["cta"])
		}
	})

	t.Run("--cta flag restores CTA across terminal, JSON, and HTML", func(t *testing.T) {
		htmlPath := filepath.Join(t.TempDir(), "cta.html")
		var stdout, stderr bytes.Buffer

		code := cli.Run([]string{"scan", "--cta", fixturePath(t, "mcp_risky.json"), "--html", htmlPath}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit code 1, got %d (stderr: %s)", code, stderr.String())
		}
		termOut := stdout.String()
		for _, want := range []string{
			"Lock these down with scoped tokens: https://mcpgate-cloud.fly.dev",
			"ProofGate contract library: https://github.com/sunwen1983/proofgate",
		} {
			if !strings.Contains(termOut, want) {
				t.Errorf("--cta terminal output missing %q:\n%s", want, termOut)
			}
		}

		htmlBytes, err := os.ReadFile(htmlPath)
		if err != nil {
			t.Fatalf("expected HTML report at %s: %v", htmlPath, err)
		}
		htmlOut := string(htmlBytes)
		for _, want := range []string{
			`<aside class="cta">`,
			"Lock these down with scoped tokens",
			"https://mcpgate-cloud.fly.dev",
			"https://github.com/sunwen1983/proofgate",
		} {
			if !strings.Contains(htmlOut, want) {
				t.Errorf("--cta HTML output missing %q", want)
			}
		}

		stdout.Reset()
		stderr.Reset()
		code = cli.Run([]string{"scan", "--cta", "--json", fixturePath(t, "mcp_risky.json")}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit code 1 for --cta --json, got %d (stderr: %s)", code, stderr.String())
		}
		var decoded map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
			t.Fatalf("JSON unmarshal failed: %v\n%s", err, stdout.String())
		}
		cta, ok := decoded["cta"].(map[string]any)
		if !ok ||
			cta["message"] != "Lock these down with scoped tokens: https://mcpgate-cloud.fly.dev" ||
			cta["mcpgate_url"] != "https://mcpgate-cloud.fly.dev" ||
			cta["proofgate_url"] != "https://github.com/sunwen1983/proofgate" {
			t.Errorf("unexpected --cta JSON cta object: %#v", decoded["cta"])
		}
	})

	t.Run("help text documents --cta", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := cli.Run([]string{"--help"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit code 0 for --help, got %d", code)
		}
		if !strings.Contains(stdout.String(), "--cta") {
			t.Errorf("help text missing --cta:\n%s", stdout.String())
		}
	})
}
