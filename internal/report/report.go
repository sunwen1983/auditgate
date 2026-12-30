package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"strings"

	"github.com/sunwen1983/auditgate/internal/scanner"
)

type severityGroup struct {
	Severity scanner.Severity
	Label    string
	Findings []scanner.Finding
}

func groupBySeverity(findings []scanner.Finding) []severityGroup {
	order := []struct {
		sev   scanner.Severity
		label string
	}{
		{scanner.SeverityHigh, "HIGH"},
		{scanner.SeverityMedium, "MEDIUM"},
		{scanner.SeverityLow, "LOW"},
	}

	var groups []severityGroup
	for _, o := range order {
		var items []scanner.Finding
		for _, f := range findings {
			if f.Severity == o.sev {
				items = append(items, f)
			}
		}
		if len(items) > 0 {
			groups = append(groups, severityGroup{
				Severity: o.sev,
				Label:    o.label,
				Findings: items,
			})
		}
	}
	return groups
}

// WriteTerminal renders a human-readable report grouped by severity with summary
// counts and an optional remediation CTA block when present.
func WriteTerminal(w io.Writer, rep scanner.Report) error {
	var b strings.Builder
	fmt.Fprintf(&b, "AuditGate Risk Report\n")
	fmt.Fprintf(&b, "Target: %s (%d file(s) scanned)\n", rep.Target, len(rep.FilesScanned))
	fmt.Fprintf(&b, "%s\n", strings.Repeat("=", 64))

	if len(rep.Findings) == 0 {
		fmt.Fprintf(&b, "\nNo risk findings detected in scanned configs/skills.\n")
	} else {
		for _, g := range groupBySeverity(rep.Findings) {
			fmt.Fprintf(&b, "\n[%s] (%d)\n", g.Label, len(g.Findings))
			fmt.Fprintf(&b, "%s\n", strings.Repeat("-", 64))
			for _, f := range g.Findings {
				loc := f.File
				if f.Line > 0 {
					loc = fmt.Sprintf("%s:%d", f.File, f.Line)
				}
				fmt.Fprintf(&b, "  [%s] %s\n", f.Check, f.Title)
				fmt.Fprintf(&b, "    Location: %s\n", loc)
				fmt.Fprintf(&b, "    Evidence: %s\n", f.Evidence)
				fmt.Fprintf(&b, "    Fix:      %s\n\n", f.Fix)
			}
		}
	}

	fmt.Fprintf(&b, "%s\n", strings.Repeat("=", 64))
	fmt.Fprintf(&b, "Summary: High: %d  Medium: %d  Low: %d  Total: %d\n",
		rep.Summary.High, rep.Summary.Medium, rep.Summary.Low, rep.Summary.Total)
	if rep.CTA != nil {
		fmt.Fprintf(&b, "\n%s\n", rep.CTA.Message)
		fmt.Fprintf(&b, "ProofGate contract library: %s\n", rep.CTA.ProofGateURL)
	}

	_, err := io.WriteString(w, b.String())
	return err
}

// WriteJSON renders the machine-readable JSON report.
func WriteJSON(w io.Writer, rep scanner.Report) error {
	if rep.Findings == nil {
		rep.Findings = []scanner.Finding{}
	}
	if rep.FilesScanned == nil {
		rep.FilesScanned = []string{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

type htmlView struct {
	Report scanner.Report
	Groups []severityGroup
}

var htmlTmpl = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AuditGate Risk Report — {{.Report.Target}}</title>
<style>
  :root {
    --bg: #0d1117;
    --surface: #161b22;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --high: #f85149;
    --high-bg: rgba(248, 81, 73, 0.14);
    --medium: #d29922;
    --medium-bg: rgba(210, 153, 34, 0.14);
    --low: #58a6ff;
    --low-bg: rgba(88, 166, 255, 0.14);
    --ok: #3fb950;
    --accent: #79c0ff;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 2rem 1.25rem;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    line-height: 1.5;
  }
  .container { max-width: 960px; margin: 0 auto; }
  header {
    border-bottom: 1px solid var(--border);
    padding-bottom: 1rem;
    margin-bottom: 1.5rem;
  }
  h1 { margin: 0 0 0.35rem; font-size: 1.65rem; }
  .meta { color: var(--muted); font-size: 0.92rem; }
  .summary {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    gap: 0.75rem;
    margin-bottom: 1.75rem;
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.9rem 1rem;
  }
  .card .label { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
  .card .value { font-size: 1.6rem; font-weight: 700; margin-top: 0.2rem; }
  .sev-high { color: var(--high); }
  .sev-medium { color: var(--medium); }
  .sev-low { color: var(--low); }
  .sev-ok { color: var(--ok); }
  section.group { margin-bottom: 1.75rem; }
  section.group h2 { font-size: 1.05rem; letter-spacing: 0.04em; margin: 0 0 0.75rem; }
  .finding {
    background: var(--surface);
    border: 1px solid var(--border);
    border-left: 4px solid var(--border);
    border-radius: 8px;
    padding: 1rem 1.1rem;
    margin-bottom: 0.75rem;
  }
  .finding.high { border-left-color: var(--high); }
  .finding.medium { border-left-color: var(--medium); }
  .finding.low { border-left-color: var(--low); }
  .finding-header { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; margin-bottom: 0.45rem; }
  .badge {
    font-size: 0.75rem;
    font-weight: 600;
    padding: 0.15rem 0.5rem;
    border-radius: 999px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  .badge.high { background: var(--high-bg); color: var(--high); }
  .badge.medium { background: var(--medium-bg); color: var(--medium); }
  .badge.low { background: var(--low-bg); color: var(--low); }
  .title { font-weight: 600; }
  .loc { color: var(--muted); font-size: 0.85rem; margin-bottom: 0.5rem; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .evidence {
    background: #090c10;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.55rem 0.75rem;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.85rem;
    overflow-x: auto;
    margin-bottom: 0.5rem;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .fix { font-size: 0.9rem; color: #c9d1d9; }
  .fix strong { color: var(--text); }
  .empty {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 1.25rem;
    color: var(--ok);
    margin-bottom: 1.5rem;
  }
{{- if .Report.CTA}}
  .cta {
    margin-top: 2rem;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 1.2rem 1.3rem;
  }
  .cta p { margin: 0.3rem 0; }
{{- end}}
  a { color: var(--accent); text-decoration: none; }
  a:hover { text-decoration: underline; }
  footer { margin-top: 1.5rem; color: var(--muted); font-size: 0.82rem; }
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>AuditGate Risk Report</h1>
    <div class="meta">Target: <code>{{.Report.Target}}</code> &middot; {{len .Report.FilesScanned}} file(s) scanned</div>
  </header>

  <div class="summary">
    <div class="card"><div class="label">High</div><div class="value sev-high">{{.Report.Summary.High}}</div></div>
    <div class="card"><div class="label">Medium</div><div class="value sev-medium">{{.Report.Summary.Medium}}</div></div>
    <div class="card"><div class="label">Low</div><div class="value sev-low">{{.Report.Summary.Low}}</div></div>
    <div class="card"><div class="label">Total</div><div class="value">{{.Report.Summary.Total}}</div></div>
  </div>

  {{if not .Groups}}
  <div class="empty">No risk findings detected in scanned configs/skills.</div>
  {{else}}
  {{range .Groups}}
  <section class="group">
    <h2 class="sev-{{.Severity}}">{{.Label}} ({{len .Findings}})</h2>
    {{range .Findings}}
    <article class="finding {{.Severity}}">
      <div class="finding-header">
        <span class="badge {{.Severity}}">{{.Check}}</span>
        <span class="title">{{.Title}}</span>
      </div>
      <div class="loc">{{.File}}{{if gt .Line 0}}:{{.Line}}{{end}}</div>
      <div class="evidence">{{.Evidence}}</div>
      <div class="fix"><strong>Fix:</strong> {{.Fix}}</div>
    </article>
    {{end}}
  </section>
  {{end}}
  {{end}}
{{- if .Report.CTA}}

  <aside class="cta">
    <p><strong>Lock these down with scoped tokens:</strong> <a href="{{.Report.CTA.MCPGateURL}}">{{.Report.CTA.MCPGateURL}}</a></p>
    <p><strong>ProofGate contract library:</strong> <a href="{{.Report.CTA.ProofGateURL}}">{{.Report.CTA.ProofGateURL}}</a></p>
  </aside>
{{- end}}

  <footer>Static analysis of MCP configs and SKILL.md files by AuditGate. Does not execute servers; not a guarantee of runtime safety.</footer>
</div>
</body>
</html>
`))

// WriteHTML renders a self-contained dark-theme HTML report.
func WriteHTML(w io.Writer, rep scanner.Report) error {
	return htmlTmpl.Execute(w, htmlView{
		Report: rep,
		Groups: groupBySeverity(rep.Findings),
	})
}
