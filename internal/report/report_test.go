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
	}
}

func sampleReportWithCTA() scanner.Report {
	rep := sampleReport()
	rep.CTA = scanner.DefaultCTA()
	return rep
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

func TestWriteTerminal(t *testing.T) {
	t.Run("omits CTA by default", func(t *testing.T) {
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
		} {
			if !strings.Contains(out, want) {
				t.Errorf("terminal output missing %q:\n%s", want, out)
			}
		}
		assertNoCTA(t, "default terminal output", out)
	})

	t.Run("includes CTA when populated", func(t *testing.T) {
		var buf bytes.Buffer
		if err := report.WriteTerminal(&buf, sampleReportWithCTA()); err != nil {
			t.Fatalf("WriteTerminal failed: %v", err)
		}
		out := buf.String()
		for _, want := range []string{
			"Lock these down with scoped tokens: https://mcpgate-cloud.fly.dev",
			"ProofGate contract library: https://github.com/sunwen1983/proofgate",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("CTA terminal output missing %q:\n%s", want, out)
			}
		}
	})
}

func TestWriteJSON(t *testing.T) {
	t.Run("omits CTA by default", func(t *testing.T) {
		var buf bytes.Buffer
		if err := report.WriteJSON(&buf, sampleReport()); err != nil {
			t.Fatalf("WriteJSON failed: %v", err)
		}
		assertNoCTA(t, "default JSON output", buf.String())

		var decoded map[string]any
		if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
			t.Fatalf("invalid JSON output: %v\n%s", err, buf.String())
		}
		for _, key := range []string{"target", "files_scanned", "summary", "findings"} {
			if _, ok := decoded[key]; !ok {
				t.Errorf("JSON output missing top-level key %q", key)
			}
		}
		if _, ok := decoded["cta"]; ok {
			t.Errorf("default JSON output unexpectedly included cta key: %#v", decoded["cta"])
		}
		findings, ok := decoded["findings"].([]any)
		if !ok || len(findings) != 3 {
			t.Fatalf("expected 3 findings in JSON, got %#v", decoded["findings"])
		}
	})

	t.Run("includes CTA when populated", func(t *testing.T) {
		var buf bytes.Buffer
		if err := report.WriteJSON(&buf, sampleReportWithCTA()); err != nil {
			t.Fatalf("WriteJSON failed: %v", err)
		}

		var decoded map[string]any
		if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
			t.Fatalf("invalid JSON output: %v\n%s", err, buf.String())
		}
		cta, ok := decoded["cta"].(map[string]any)
		if !ok ||
			cta["message"] != "Lock these down with scoped tokens: https://mcpgate-cloud.fly.dev" ||
			cta["mcpgate_url"] != "https://mcpgate-cloud.fly.dev" ||
			cta["proofgate_url"] != "https://github.com/sunwen1983/proofgate" {
			t.Errorf("unexpected CTA object in JSON: %#v", decoded["cta"])
		}
	})
}

func TestWriteHTML(t *testing.T) {
	t.Run("omits CTA by default", func(t *testing.T) {
		var buf bytes.Buffer
		if err := report.WriteHTML(&buf, sampleReport()); err != nil {
			t.Fatalf("WriteHTML failed: %v", err)
		}
		out := buf.String()

		for _, want := range []string{
			"<!DOCTYPE html>",
			"<style>",
			"env.OPENAI_API_KEY = &lt;redacted&gt;",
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
		if strings.Contains(out, `<aside class="cta">`) {
			t.Errorf("default HTML output unexpectedly included CTA aside block")
		}
		assertNoCTA(t, "default HTML output", out)
	})

	t.Run("includes CTA when populated", func(t *testing.T) {
		var buf bytes.Buffer
		if err := report.WriteHTML(&buf, sampleReportWithCTA()); err != nil {
			t.Fatalf("WriteHTML failed: %v", err)
		}
		out := buf.String()

		for _, want := range []string{
			`<aside class="cta">`,
			"Lock these down with scoped tokens",
			"https://mcpgate-cloud.fly.dev",
			"https://github.com/sunwen1983/proofgate",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("CTA HTML output missing %q", want)
			}
		}
	})
}

func TestWriteDiffScopeReceipt(t *testing.T) {
	rep := scanner.Report{
		Target:       ".",
		FilesScanned: []string{"pkg/calc.go", "other/old.go"},
		Summary:      scanner.Summary{High: 1, Info: 1, Total: 2},
		Findings: []scanner.Finding{
			{
				Check:    scanner.CheckDiffScope,
				Severity: scanner.SeverityHigh,
				File:     "other/old.go",
				Title:    "Out-of-scope file deleted: other/old.go",
				Evidence: "deleted outside scope (10 line(s) removed)",
				Fix:      "Restore other/old.go.",
			},
			{
				Check:    scanner.CheckDiffScope,
				Severity: scanner.SeverityInfo,
				File:     "pkg/calc.go",
				Target:   "OldHelper",
				Title:    `Deleted func "OldHelper" in pkg/calc.go`,
				Evidence: `go func "OldHelper" removed within scope`,
				Fix:      "Verify removal was intentional.",
			},
		},
		Receipt: &scanner.DiffScopeReceipt{
			Base:   "HEAD",
			Scopes: []string{"pkg/**"},
			DeletedFiles: []scanner.DeletedFile{
				{Path: "other/old.go", LinesRemoved: 10, InScope: false},
			},
			DeletedSymbols: []scanner.DeletedSymbol{
				{File: "pkg/calc.go", Name: "OldHelper", Kind: "func", Language: "go", InScope: true},
			},
			DeletedTests:      []scanner.DeletedTest{},
			OutOfScopeChanges: []scanner.OutOfScopeChange{{Path: "other/old.go", Status: "deleted", LinesRemoved: 10}},
			UntrackedFiles:    []string{"notes.txt"},
		},
	}

	var termBuf bytes.Buffer
	if err := report.WriteTerminal(&termBuf, rep); err != nil {
		t.Fatalf("WriteTerminal failed: %v", err)
	}
	termOut := termBuf.String()
	for _, want := range []string{
		"AuditGate Diff-Scope Receipt",
		"Deleted Files",
		"other/old.go",
		"Deleted Symbols",
		"OldHelper",
		"Deleted Tests",
		"Out-of-Scope Changes",
		"Untracked Additions",
		"notes.txt",
		"[HIGH]",
		"[INFO]",
		"Info: 1",
	} {
		if !strings.Contains(termOut, want) {
			t.Errorf("receipt terminal output missing %q:\n%s", want, termOut)
		}
	}
	assertNoCTA(t, "receipt terminal", termOut)

	var htmlBuf bytes.Buffer
	if err := report.WriteHTML(&htmlBuf, rep); err != nil {
		t.Fatalf("WriteHTML failed: %v", err)
	}
	htmlOut := htmlBuf.String()
	if !strings.Contains(htmlOut, "INFO (1)") || !strings.Contains(htmlOut, "OldHelper") {
		t.Errorf("HTML output missing INFO finding for OldHelper")
	}
	assertNoCTA(t, "receipt HTML", htmlOut)
}
