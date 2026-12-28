package scanner

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	pipeToShellRe = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:(?:/[a-z0-9._-]+)*/)?(?:ba|z|da)?sh\b`)
	semverExactRe = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?$`)
	semverRangeRe = regexp.MustCompile(`^[~^><=]`)
)

func checkCommandSupplyChain(path string, line int, target, cmd string) []Finding {
	var findings []Finding

	if pipeToShellRe.MatchString(cmd) {
		findings = append(findings, Finding{
			Check:    CheckUnpinnedSupplyChain,
			Severity: SeverityHigh,
			File:     path,
			Line:     line,
			Target:   target,
			Title:    fmt.Sprintf("Unverified remote script piped directly to shell in %q", target),
			Evidence: redactSecrets(cmd),
			Fix:      "Download scripts from a pinned commit/release, verify their SHA-256 checksum, and inspect before executing.",
		})
	}

	tokens := strings.Fields(cmd)
	if len(tokens) == 0 {
		return findings
	}

	findings = append(findings, checkPackageTokens(path, line, target, cmd, tokens)...)
	return findings
}

func checkPackageTokens(path string, line int, target, rawCmd string, tokens []string) []Finding {
	var findings []Finding
	for i := 0; i < len(tokens); i++ {
		bin := strings.ToLower(filepath.Base(tokens[i]))
		switch bin {
		case "npx", "bunx":
			pkg := extractRunnerPackage(tokens[i+1:], map[string]bool{"-p": true, "--package": true})
			if pkg == "" {
				continue
			}
			if f, ok := checkNPMPin(path, line, target, rawCmd, bin, pkg); ok {
				findings = append(findings, f)
			}
		case "uvx", "pipx":
			rest := tokens[i+1:]
			if bin == "pipx" && len(rest) > 0 && (rest[0] == "run" || rest[0] == "install") {
				rest = rest[1:]
			}
			pkg := extractRunnerPackage(rest, map[string]bool{"--from": true})
			if pkg == "" {
				continue
			}
			if f, ok := checkPythonPin(path, line, target, rawCmd, bin, pkg); ok {
				findings = append(findings, f)
			}
		case "pip", "pip3":
			if i+1 < len(tokens) && strings.ToLower(tokens[i+1]) == "install" {
				pkgs := extractPipPackages(tokens[i+2:])
				for _, pkg := range pkgs {
					if f, ok := checkPythonPin(path, line, target, rawCmd, "pip", pkg); ok {
						findings = append(findings, f)
					}
				}
			}
		}
	}
	return findings
}

func extractRunnerPackage(args []string, pkgFlags map[string]bool) string {
	for i := 0; i < len(args); i++ {
		tok := strings.Trim(args[i], `"'`)
		if tok == "" || tok == "--" {
			continue
		}
		if pkgFlags[tok] && i+1 < len(args) {
			return strings.Trim(args[i+1], `"'`)
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		return tok
	}
	return ""
}

func extractPipPackages(args []string) []string {
	var pkgs []string
	skipNext := false
	for _, raw := range args {
		tok := strings.Trim(raw, `"'`)
		if tok == "" {
			continue
		}
		if skipNext {
			skipNext = false
			continue
		}
		if tok == "&&" || tok == ";" || tok == "|" {
			break
		}
		if tok == "-r" || tok == "--requirement" || tok == "-c" || tok == "--constraint" || tok == "-i" || tok == "--index-url" || tok == "-t" || tok == "--target" {
			skipNext = true
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		if strings.HasPrefix(tok, ".") || strings.HasPrefix(tok, "/") {
			continue
		}
		pkgs = append(pkgs, tok)
	}
	return pkgs
}

func checkNPMPin(path string, line int, target, rawCmd, runner, pkg string) (Finding, bool) {
	// For scoped packages like @scope/pkg@1.2.3, look for '@' after index 0.
	idx := strings.LastIndex(pkg, "@")
	if idx <= 0 {
		return Finding{
			Check:    CheckUnpinnedSupplyChain,
			Severity: SeverityMedium,
			File:     path,
			Line:     line,
			Target:   target,
			Title:    fmt.Sprintf("Unpinned %s package %q in %q", runner, pkg, target),
			Evidence: redactSecrets(rawCmd),
			Fix:      fmt.Sprintf("Pin %s to an exact version (for example, %s@1.2.3) so upstream changes cannot silently alter behavior.", pkg, pkg),
		}, true
	}
	ver := pkg[idx+1:]
	if semverExactRe.MatchString(ver) {
		return Finding{}, false
	}
	sev := SeverityMedium
	if semverRangeRe.MatchString(ver) {
		sev = SeverityLow
	}
	return Finding{
		Check:    CheckUnpinnedSupplyChain,
		Severity: sev,
		File:     path,
		Line:     line,
		Target:   target,
		Title:    fmt.Sprintf("Floating %s version spec %q in %q", runner, pkg, target),
		Evidence: redactSecrets(rawCmd),
		Fix:      "Pin the package to an exact immutable version instead of a floating tag or range.",
	}, true
}

func checkPythonPin(path string, line int, target, rawCmd, runner, pkg string) (Finding, bool) {
	if name, ver, ok := strings.Cut(pkg, "=="); ok && name != "" && semverExactRe.MatchString(ver) {
		return Finding{}, false
	}
	sev := SeverityMedium
	if strings.ContainsAny(pkg, ">=<~") {
		sev = SeverityLow
	}
	return Finding{
		Check:    CheckUnpinnedSupplyChain,
		Severity: sev,
		File:     path,
		Line:     line,
		Target:   target,
		Title:    fmt.Sprintf("Unpinned %s package %q in %q", runner, pkg, target),
		Evidence: redactSecrets(rawCmd),
		Fix:      fmt.Sprintf("Pin %s to an exact version using == (for example, %s==1.0.0).", pkg, strings.Split(pkg, "=")[0]),
	}, true
}
