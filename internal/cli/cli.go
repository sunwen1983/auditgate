package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/sunwen1983/auditgate/internal/report"
	"github.com/sunwen1983/auditgate/internal/scanner"
)

const usageText = `AuditGate — static risk scanner for MCP configs, agent skills (SKILL.md), and git diff scope

Usage:
  auditgate scan <path> [--json] [--html <file>] [--cta]
  auditgate diff-scope [<path>] [--base <ref>] [--scope <glob>]... [--json] [--html <file>] [--cta]

Commands:
  scan <path>         Scan an MCP config JSON, a SKILL.md file, or a directory containing either
  diff-scope [<path>] Emit a deterministic git diff-scope receipt (deletions, removed symbols/tests, out-of-scope edits)

Flags:
  --base <ref>   Base git ref for diff-scope (default: HEAD)
  --scope <glob> Allowed path glob for diff-scope (repeatable; if omitted, all paths are in scope)
  --json         Output machine-readable JSON to stdout
  --html <file>  Write a self-contained dark-theme HTML report to <file>
  --cta          Include optional remediation links in output
  -h, --help     Show this help text

Exit codes:
  0  No high-severity findings
  1  One or more high-severity findings detected
  2  Invalid usage or scan error
`

// Run executes the AuditGate CLI and returns a process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}

	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usageText)
		return 0
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "diff-scope":
		return runDiffScope(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "auditgate: unknown command %q\n\n%s", args[0], usageText)
		return 2
	}
}

func runScan(args []string, stdout, stderr io.Writer) int {
	var (
		jsonOut    bool
		includeCTA bool
		htmlPath   string
		targets    []string
	)

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			fmt.Fprint(stdout, usageText)
			return 0
		case arg == "--json":
			jsonOut = true
		case arg == "--cta":
			includeCTA = true
		case arg == "--html":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "auditgate: --html requires a file path")
				return 2
			}
			i++
			htmlPath = args[i]
		case strings.HasPrefix(arg, "--html="):
			htmlPath = strings.TrimPrefix(arg, "--html=")
			if htmlPath == "" {
				fmt.Fprintln(stderr, "auditgate: --html requires a non-empty file path")
				return 2
			}
		case strings.HasPrefix(arg, "-"):
			fmt.Fprintf(stderr, "auditgate: unknown flag %q\n\n%s", arg, usageText)
			return 2
		default:
			targets = append(targets, arg)
		}
	}

	if len(targets) != 1 {
		fmt.Fprintf(stderr, "auditgate: scan expects exactly one <path> argument\n\n%s", usageText)
		return 2
	}

	rep, err := scanner.Scan(targets[0])
	if err != nil {
		fmt.Fprintf(stderr, "auditgate: %v\n", err)
		return 2
	}
	return emitReport(rep, jsonOut, includeCTA, htmlPath, stdout, stderr)
}

func runDiffScope(args []string, stdout, stderr io.Writer) int {
	var (
		jsonOut    bool
		includeCTA bool
		htmlPath   string
		baseRef    = "HEAD"
		scopes     []string
		targets    []string
	)

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			fmt.Fprint(stdout, usageText)
			return 0
		case arg == "--json":
			jsonOut = true
		case arg == "--cta":
			includeCTA = true
		case arg == "--html":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "auditgate: --html requires a file path")
				return 2
			}
			i++
			htmlPath = args[i]
		case strings.HasPrefix(arg, "--html="):
			htmlPath = strings.TrimPrefix(arg, "--html=")
			if htmlPath == "" {
				fmt.Fprintln(stderr, "auditgate: --html requires a non-empty file path")
				return 2
			}
		case arg == "--base":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "auditgate: --base requires a git ref")
				return 2
			}
			i++
			baseRef = args[i]
		case strings.HasPrefix(arg, "--base="):
			baseRef = strings.TrimPrefix(arg, "--base=")
			if baseRef == "" {
				fmt.Fprintln(stderr, "auditgate: --base requires a non-empty git ref")
				return 2
			}
		case arg == "--scope":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "auditgate: --scope requires a glob pattern")
				return 2
			}
			i++
			scopes = append(scopes, args[i])
		case strings.HasPrefix(arg, "--scope="):
			val := strings.TrimPrefix(arg, "--scope=")
			if val == "" {
				fmt.Fprintln(stderr, "auditgate: --scope requires a non-empty glob pattern")
				return 2
			}
			scopes = append(scopes, val)
		case strings.HasPrefix(arg, "-"):
			fmt.Fprintf(stderr, "auditgate: unknown flag %q\n\n%s", arg, usageText)
			return 2
		default:
			targets = append(targets, arg)
		}
	}

	if len(targets) > 1 {
		fmt.Fprintf(stderr, "auditgate: diff-scope accepts at most one <path> argument\n\n%s", usageText)
		return 2
	}
	repoDir := "."
	if len(targets) == 1 {
		repoDir = targets[0]
	}

	rep, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{
		RepoDir: repoDir,
		Base:    baseRef,
		Scopes:  scopes,
	})
	if err != nil {
		fmt.Fprintf(stderr, "auditgate: %v\n", err)
		return 2
	}
	return emitReport(rep, jsonOut, includeCTA, htmlPath, stdout, stderr)
}

func emitReport(rep scanner.Report, jsonOut, includeCTA bool, htmlPath string, stdout, stderr io.Writer) int {
	if includeCTA {
		rep.CTA = scanner.DefaultCTA()
	}

	if htmlPath != "" {
		if err := writeHTMLFile(htmlPath, rep); err != nil {
			fmt.Fprintf(stderr, "auditgate: write HTML report: %v\n", err)
			return 2
		}
	}

	if jsonOut {
		if err := report.WriteJSON(stdout, rep); err != nil {
			fmt.Fprintf(stderr, "auditgate: write JSON report: %v\n", err)
			return 2
		}
	} else {
		if err := report.WriteTerminal(stdout, rep); err != nil {
			fmt.Fprintf(stderr, "auditgate: write terminal report: %v\n", err)
			return 2
		}
	}

	if rep.Summary.High > 0 {
		return 1
	}
	return 0
}

func writeHTMLFile(path string, rep scanner.Report) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	writeErr := report.WriteHTML(f, rep)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}
