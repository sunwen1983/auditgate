package report_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sunwen1983/auditgate/internal/report"
	"github.com/sunwen1983/auditgate/internal/scanner"
)

func sampleReport() scanner.Report {
	return scanner.Report{
		Target:       "testdata",
		FilesScanned: []string{"testdata/mcp_risky.json"},
		Summary:      scanner.Summary{High: 1, Medium: 1, Low: 1, Total: 3},
		Findings: []scanner.Finding{
			{
				Check:    scanner.CheckSecretExposure,
				Severity: scanner.SeverityHigh,
				File:     "testdata/mcp_risky.json",
				Line:     10,
				Target:   "db-admin",
				Title:    "Secret env var OPENAI_API_KEY passed to server",
				Evidence: "env.OPENAI_API_KEY = <redacted>",
				Fix:      "Use scoped tokens.",
			},
			{
				Check:    scanner.CheckNetworkEgress,
				Severity: scanner.SeverityMedium,
				File:     "testdata/mcp_risky.json",
				Line:     20,
				Target:   "web-fetcher",
				Title:    "Server grants network egress without allowlist",
				Evidence: "uvx mcp-server-fetch",
				Fix:      "Add ALLOWED_DOMAINS.",
			},
			{
				Check:    scanner.CheckUnpinnedSupplyChain,
				Severity: scanner.SeverityLow,
				File:     "testdata/mcp_risky.json",
				Line:     30,
				Target:   "helper",
				Title:    "Floating version range <script>alert(1)</script>",
				Evidence: "npx foo@^1.0.0",
				Fix:      "Pin exact version.",
			},
		},
		CTA: scanner.CTA{
			Message:      scanner.CTAMessage,
			MCPGateURL:   scanner.MCPGateURL,
			ProofGateURL: scanner.ProofGateURL,
		},
	}
}

func TestWriteTerminal(t *testing.T) {
	var buf bytes.Buffer
	if err := report.WriteTerminal(&buf, sampleReport()); err != nil {
		t.Fatalf("WriteTerminal failed: %v", err)
	}
	out := buf.String()

	idxHigh := strings.Index(out, "HIGH")
	idxMed := strings.Index(out, "MEDIUM")
	idxLow := strings.Index(out, "LOW")
	if idxHigh < 0 || idxMed < 0 || idxLow < 0 || !(idxHigh < idxMed && idxMed < idxLow) {
		t.Fatalf("expected severity sections HIGH < MEDIUM < LOW in terminal output:\n%s", out)
	}
	for _, want := range []string{
		"env.OPENAI_API_KEY = <redacted>",
		"Use scoped tokens.",
		"High: 1",
		"Medium: 1",
		"Low: 1",
		"Total: 3",
		"Lock these down with scoped tokens: https://mcpgate-cloud.fly.dev",
		"https://github.com/sunwen1983/proofgate",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("terminal output missing %q:\n%s", want, out)
		}
	}
}

func TestWriteJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := report.WriteJSON(&buf, sampleReport()); err != nil {
		t.Fatalf("WriteJSON failed: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, buf.String())
	}
	for _, key := range []string{"target", "files_scanned", "summary", "findings", "cta"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("JSON output missing top-level key %q", key)
		}
	}
	findings, ok := decoded["findings"].([]any)
	if !ok || len(findings) != 3 {
		t.Fatalf("expected 3 findings in JSON, got %#v", decoded["findings"])
	}
	cta, ok := decoded["cta"].(map[string]any)
	if !ok || cta["mcpgate_url"] != "https://mcpgate-cloud.fly.dev" || cta["proofgate_url"] != "https://github.com/sunwen1983/proofgate" {
		t.Errorf("unexpected CTA object in JSON: %#v", decoded["cta"])
	}
}

func TestWriteHTML(t *testing.T) {
	var buf bytes.Buffer
	if err := report.WriteHTML(&buf, sampleReport()); err != nil {
		t.Fatalf("WriteHTML failed: %v", err)
	}
	out := buf.String()

	for _, want := range []string{
		"<!DOCTYPE html>",
		"<style>",
		"env.OPENAI_API_KEY = &lt;redacted&gt;",
		"Lock these down with scoped tokens",
		"https://mcpgate-cloud.fly.dev",
		"https://github.com/sunwen1983/proofgate",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("HTML output missing %q", want)
		}
	}
	if strings.Contains(out, "<script>alert(1)</script>") {
		t.Errorf("HTML output did not escape script tag in finding title")
	}
	if strings.Contains(out, "<link rel=\"stylesheet\" href=\"http") || strings.Contains(out, "<script src=\"http") {
		t.Errorf("HTML output must be self-contained without external scripts/stylesheets")
	}
}
