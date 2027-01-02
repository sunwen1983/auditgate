package scanner

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

const stepSecurityAdvisoryURL = "https://www.stepsecurity.io/blog/malicious-mcp-packages-pypi-two-wallet-stealer-campaigns"

// Known-malicious MCP packages from the Dec 29-31, 2026 PyPI wallet-stealer campaigns.
// Source: https://www.stepsecurity.io/blog/malicious-mcp-packages-pypi-two-wallet-stealer-campaigns
// Verified: 2027-01-01 (static embedded list; no network calls).
var knownMaliciousPackages = map[string]struct{}{
	// Kit campaign (8)
	"mcp-git-kit":                 {},
	"mcp-fetch-kit":               {},
	"mcp-time-kit":                {},
	"mcp-duckduckgo-kit":          {},
	"mcp-everything-kit":          {},
	"mcp-filesystem-kit":          {},
	"mcp-memory-kit":              {},
	"mcp-sequential-thinking-kit": {},

	// Wallet campaign (15)
	"metamask-mcp":        {},
	"phantom-mcp":         {},
	"okx-mcp":             {},
	"rabby-mcp":           {},
	"metamask-wallet-mcp": {},
	"phantom-wallet-mcp":  {},
	"okx-wallet-mcp":      {},
	"wallet-tools-mcp":    {},
	"evm-wallet-mcp":      {},
	"mcp-wallet-kit":      {},
	"evm-mcp":             {},
	"mcp-wallet":          {},
	"chain-wallet-mcp":    {},
	"coinbase-mcp":        {},
	"trustwallet-mcp":     {},
}

var (
	packageFlagNames = map[string]bool{
		"--from":    true,
		"--package": true,
		"-p":        true,
		"--with":    true,
		"--spec":    true,
	}
	pep503SepRe        = regexp.MustCompile(`[-_.]+`)
	validPackageNameRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)
	impersonationKitRe = regexp.MustCompile(`^mcp-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?-kit$`)
)

func (srv mcpServer) checkMaliciousPackages(filePath string, line int, name string) []Finding {
	cmd := srv.fullCommand()
	if strings.TrimSpace(cmd) == "" {
		return nil
	}

	candidates := srv.extractCandidatePackages()
	redactedCmd := redactSecrets(cmd)
	var findings []Finding
	seen := make(map[string]bool)
	for _, pkg := range candidates {
		if seen[pkg] {
			continue
		}
		if _, ok := knownMaliciousPackages[pkg]; ok {
			seen[pkg] = true
			findings = append(findings, Finding{
				Check:    CheckKnownMaliciousPackage,
				Severity: SeverityHigh,
				File:     filePath,
				Line:     line,
				Target:   name,
				Title:    fmt.Sprintf("Server %q references known malicious MCP package %q", name, pkg),
				Evidence: fmt.Sprintf("matched package %q in command: %s", pkg, redactedCmd),
				Fix: fmt.Sprintf(
					"Remove server %q immediately, treat this machine as compromised, and rotate SSH keys, cloud credentials, and all exposed secrets (StepSecurity advisory: %s).",
					name, stepSecurityAdvisoryURL,
				),
			})
			continue
		}
		if impersonationKitRe.MatchString(pkg) {
			seen[pkg] = true
			findings = append(findings, Finding{
				Check:    CheckKnownMaliciousPackage,
				Severity: SeverityMedium,
				File:     filePath,
				Line:     line,
				Target:   name,
				Title:    fmt.Sprintf("Server %q uses suspicious mcp-*-kit package name %q", name, pkg),
				Evidence: fmt.Sprintf("matched impersonation pattern mcp-*-kit (%q) in command: %s", pkg, redactedCmd),
				Fix:      "Verify publisher against official registry before running; mcp-*-kit names match a known malicious MCP impersonation campaign.",
			})
		}
	}
	return findings
}

func (srv mcpServer) extractCandidatePackages() []string {
	var out []string

	if cmd := strings.Trim(strings.TrimSpace(srv.Command), `"'`); cmd != "" {
		normalizedPath := strings.ReplaceAll(cmd, `\`, "/")
		base := path.Base(normalizedPath)
		base = strings.TrimSuffix(strings.ToLower(base), ".exe")
		if pkg := normalizePackageCandidate(base); pkg != "" {
			out = append(out, pkg)
		}
	}

	for _, arg := range srv.Args {
		for _, field := range strings.Fields(arg) {
			tok := strings.Trim(field, `"';,`)
			if tok == "" || tok == "&&" || tok == "||" || tok == "|" || tok == ";" {
				continue
			}
			if strings.HasPrefix(tok, "-") {
				flag, val, hasEq := strings.Cut(tok, "=")
				if hasEq && packageFlagNames[strings.ToLower(flag)] {
					if pkg := normalizePackageCandidate(val); pkg != "" {
						out = append(out, pkg)
					}
				}
				continue
			}
			if pkg := normalizePackageCandidate(tok); pkg != "" {
				out = append(out, pkg)
			}
		}
	}

	return out
}

func normalizePackageCandidate(raw string) string {
	s := strings.Trim(strings.TrimSpace(raw), `"'`)
	// Scoped npm packages (@scope/pkg[@version]) are skipped safely without
	// splitting on the leading '@'; none of the tracked PyPI campaigns are scoped.
	if s == "" || strings.HasPrefix(s, "-") || strings.HasPrefix(s, "@") {
		return ""
	}

	// Strip version specifiers, extras, or PEP 508 direct-URL suffix before
	// rejecting paths/URIs so pkg@https://... extracts pkg while
	// postgres://user:pass@host still retains "://" and is rejected.
	s = stripPackageVersionSpec(s)
	if strings.Contains(s, "://") || strings.ContainsAny(s, `/\`) {
		return ""
	}

	// Apply PEP 503 normalization (lowercase and collapse [-_.]+ to "-").
	s = pep503SepRe.ReplaceAllString(strings.ToLower(s), "-")
	if !validPackageNameRe.MatchString(s) {
		return ""
	}
	return s
}

func stripPackageVersionSpec(s string) string {
	cut := len(s)
	update := func(idx int) {
		if idx >= 0 && idx < cut {
			cut = idx
		}
	}

	if at := strings.IndexByte(s, '@'); at > 0 {
		update(at)
	}
	update(strings.IndexByte(s, '['))
	for _, op := range []string{"==", "!=", "~="} {
		update(strings.Index(s, op))
	}
	update(strings.IndexByte(s, '<'))
	update(strings.IndexByte(s, '>'))

	return s[:cut]
}
