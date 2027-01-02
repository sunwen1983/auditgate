package scanner

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

type mcpConfig struct {
	MCPServers map[string]mcpServer `json:"mcpServers"`
	Servers    map[string]mcpServer `json:"servers"`
}

type mcpServer struct {
	Description string            `json:"description"`
	Command     string            `json:"command"`
	Args        []string          `json:"args"`
	Env         map[string]string `json:"env"`
	URL         string            `json:"url"`
	HTTPURL     string            `json:"httpUrl"`
	Headers     map[string]string `json:"headers"`
}

func (s mcpServer) endpointURL() string {
	if s.URL != "" {
		return s.URL
	}
	return s.HTTPURL
}

func (s mcpServer) fullCommand() string {
	parts := make([]string, 0, 1+len(s.Args))
	if s.Command != "" {
		parts = append(parts, s.Command)
	}
	parts = append(parts, s.Args...)
	return strings.Join(parts, " ")
}

// activeConfigText collects lowercased description, command, and non-disabled
// env entries (ignoring empty, "false", or "0" values).
func (s mcpServer) activeConfigText() string {
	var b strings.Builder
	b.WriteString(strings.ToLower(s.Description))
	b.WriteByte(' ')
	b.WriteString(strings.ToLower(s.fullCommand()))
	for k, v := range s.Env {
		lv := strings.ToLower(strings.TrimSpace(v))
		if lv == "" || lv == "false" || lv == "0" || lv == "no" {
			continue
		}
		b.WriteByte(' ')
		b.WriteString(strings.ToLower(k))
		b.WriteByte('=')
		b.WriteString(lv)
	}
	return b.String()
}

func (s mcpServer) hasConfirmationOrReadOnly() bool {
	text := s.activeConfigText()
	for _, token := range []string{
		"--read-only", "read-only", "readonly", "read_only=true", "read_only=1",
		"confirm", "require_confirmation", "approval", "--dry-run",
	} {
		if strings.Contains(text, token) {
			return true
		}
	}
	return false
}

func (s mcpServer) hasNetworkAllowlist() bool {
	text := s.activeConfigText()
	for _, token := range []string{
		"allowlist", "allowed_domains", "allowed-domains", "alloweddomains",
		"allowed_hosts", "allowed-hosts", "allowedhosts", "allow-domain",
		"egress_allowlist",
	} {
		if strings.Contains(text, token) {
			return true
		}
	}
	return false
}

var (
	destructiveCmdRe = regexp.MustCompile(`(?i)\b(rm\s+-[a-z]*[rf][a-z]*|rmdir|shred|mkfs(?:\.[a-z0-9]+)?|dd\s+if=|drop\s+(?:table|database|schema)|delete\s+from|truncate\s+table|git\s+push\s+(?:--force|-f)|git\s+reset\s+--hard)\b`)
	writeOutsideRe   = regexp.MustCompile(`(?i)(?:>|>>|\btee\b|\bmv\b|\bcp\b)\s+(?:/etc/|/var/|/usr/|/root/|~/|\$HOME/|\.\./)`)
	networkToolRe    = regexp.MustCompile(`(?i)\b(?:curl|wget|nc|netcat|ssh|scp|rsync|playwright|puppeteer|browser-use)\b|server-fetch|mcp-server-fetch`)
	networkCmdRe     = regexp.MustCompile(`(?i)(?:\b(?:curl|wget|nc|netcat|ssh|scp|rsync|playwright|puppeteer|browser-use)\b|server-fetch|mcp-server-fetch|https?://)`)
	localURLRe       = regexp.MustCompile(`(?i)^https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/|$)`)
	urlExtractRe     = regexp.MustCompile(`https?://[^\s"'` + "`" + `<>]+`)
	narrowPurposeRe  = regexp.MustCompile(`(?i)(?:read(?:er)?|notes?|docs?|readme|markdown|format(?:ter)?|lint(?:er)?|search|calendar|weather|calc(?:ulator)?|clock|helper|summar(?:y|izer)|changelog|lookup|viewer)`)
	shellBinaryRe    = regexp.MustCompile(`(?i)^(?:(?:/[a-z0-9._-]+)*/)?(?:sh|bash|zsh|dash|fish|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)$`)
	broadHostPathRe  = regexp.MustCompile(`(?i)(?:^|\s)(?:/|/etc(?:/\S*)?|/root(?:/\S*)?|/var(?:/\S*)?|/home/?|/Users/?|~(?:/\.ssh\S*|/)?|\$HOME/?|[A-Za-z]:\\)(?:$|\s)`)
)

func scanMCPFile(path string) ([]Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	var cfg mcpConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse MCP config %q: %w", path, err)
	}

	servers := make(map[string]mcpServer)
	for k, v := range cfg.Servers {
		servers[k] = v
	}
	for k, v := range cfg.MCPServers {
		servers[k] = v
	}

	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)

	lines := strings.Split(string(data), "\n")
	var findings []Finding
	for _, name := range names {
		srv := servers[name]
		line := findJSONKeyLineAfter(lines, name, 1)
		findings = append(findings, srv.checkDestructive(path, line, name)...)
		findings = append(findings, srv.checkNetworkEgress(path, line, name)...)
		findings = append(findings, srv.checkSecrets(path, lines, line, name)...)
		findings = append(findings, srv.checkOverPrivilege(path, line, name)...)
		findings = append(findings, checkCommandSupplyChain(path, line, name, srv.fullCommand())...)
		findings = append(findings, srv.checkMaliciousPackages(path, line, name)...)
	}
	return findings, nil
}

func (srv mcpServer) checkDestructive(path string, line int, name string) []Finding {
	if srv.hasConfirmationOrReadOnly() {
		return nil
	}
	cmd := srv.fullCommand()
	if m := destructiveCmdRe.FindString(cmd); m != "" {
		return []Finding{{
			Check:    CheckDestructive,
			Severity: SeverityHigh,
			File:     path,
			Line:     line,
			Target:   name,
			Title:    fmt.Sprintf("Server %q runs destructive command (%s) without a confirmation gate", name, m),
			Evidence: redactSecrets(cmd),
			Fix:      "Remove destructive commands or wrap this server behind an explicit human confirmation gate / read-only mode.",
		}}
	}
	if writeOutsideRe.MatchString(cmd) {
		return []Finding{{
			Check:    CheckDestructive,
			Severity: SeverityHigh,
			File:     path,
			Line:     line,
			Target:   name,
			Title:    fmt.Sprintf("Server %q writes outside the workspace without a confirmation gate", name),
			Evidence: redactSecrets(cmd),
			Fix:      "Restrict file writes to the workspace directory and require explicit confirmation for destructive operations.",
		}}
	}

	lower := strings.ToLower(cmd)
	isWriteCapableDB := strings.Contains(lower, "server-postgres") ||
		strings.Contains(lower, "server-mysql") ||
		strings.Contains(lower, "server-sqlite") ||
		strings.Contains(lower, "mcp-server-postgres") ||
		strings.Contains(lower, "mcp-server-sqlite")
	if isWriteCapableDB {
		return []Finding{{
			Check:    CheckDestructive,
			Severity: SeverityHigh,
			File:     path,
			Line:     line,
			Target:   name,
			Title:    fmt.Sprintf("Database server %q has no read-only flag or confirmation gate", name),
			Evidence: redactSecrets(cmd),
			Fix:      "Pass --read-only / use a read-only DB role, or enforce a confirmation gate before DDL/DELETE statements.",
		}}
	}

	if strings.Contains(lower, "server-filesystem") {
		for _, a := range srv.Args {
			if broadHostPathRe.MatchString(strings.TrimSpace(a)) {
				return []Finding{{
					Check:    CheckDestructive,
					Severity: SeverityHigh,
					File:     path,
					Line:     line,
					Target:   name,
					Title:    fmt.Sprintf("Writable filesystem server %q targets host path outside workspace without a confirmation gate", name),
					Evidence: redactSecrets(cmd),
					Fix:      "Pass --read-only or restrict filesystem paths to a dedicated workspace directory.",
				}}
			}
		}
	}
	return nil
}

func (srv mcpServer) checkNetworkEgress(path string, line int, name string) []Finding {
	if srv.hasNetworkAllowlist() {
		return nil
	}
	if ep := srv.endpointURL(); ep != "" && !localURLRe.MatchString(ep) {
		return []Finding{{
			Check:    CheckNetworkEgress,
			Severity: SeverityMedium,
			File:     path,
			Line:     line,
			Target:   name,
			Title:    fmt.Sprintf("Server %q connects to remote endpoint without an egress allowlist", name),
			Evidence: "url: " + redactSecrets(ep),
			Fix:      "Restrict outbound endpoints with an explicit domain/host allowlist or route through a scoped MCP gateway.",
		}}
	}
	cmd := srv.fullCommand()
	if networkCmdRe.MatchString(cmd) {
		urls := urlExtractRe.FindAllString(cmd, -1)
		if len(urls) > 0 && allLocalURLs(urls) && !networkToolRe.MatchString(cmd) {
			return nil
		}
		return []Finding{{
			Check:    CheckNetworkEgress,
			Severity: SeverityMedium,
			File:     path,
			Line:     line,
			Target:   name,
			Title:    fmt.Sprintf("Server %q grants network egress without an allowlist", name),
			Evidence: redactSecrets(cmd),
			Fix:      "Configure an explicit domain allowlist (e.g., ALLOWED_DOMAINS) or isolate network access via a scoped gateway.",
		}}
	}
	return nil
}

func (srv mcpServer) checkSecrets(path string, lines []string, serverLine int, name string) []Finding {
	var findings []Finding
	findings = append(findings, scanSecretMap(
		path, lines, serverLine, name, srv.Env,
		"env", "Secret env var %q passed to server %q",
		"Remove hardcoded secrets from MCP config and broker short-lived scoped credentials via a gateway or secret manager.",
		true,
	)...)
	findings = append(findings, scanSecretMap(
		path, lines, serverLine, name, srv.Headers,
		"headers", "Secret header %q configured on server %q",
		"Avoid static auth headers in config files; issue scoped short-lived tokens per client.",
		false,
	)...)

	for _, arg := range srv.Args {
		if uriCredsRe.MatchString(arg) || looksLikeSecretValue(arg) {
			findings = append(findings, Finding{
				Check:    CheckSecretExposure,
				Severity: SeverityHigh,
				File:     path,
				Line:     serverLine,
				Target:   name,
				Title:    fmt.Sprintf("Inline credential passed in args for server %q", name),
				Evidence: "args: " + redactSecrets(arg),
				Fix:      "Do not pass passwords or tokens on the command line (visible in process listings); inject scoped credentials at runtime.",
			})
		}
	}
	return findings
}

func scanSecretMap(path string, lines []string, serverLine int, name string, entries map[string]string, prefix, titleFmt, fix string, downgradeEnvRef bool) []Finding {
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var findings []Finding
	for _, k := range keys {
		v := strings.TrimSpace(entries[k])
		if v == "" {
			continue
		}
		if isSecretKey(k) || looksLikeSecretValue(v) {
			sev := SeverityHigh
			if downgradeEnvRef && isEnvReference(v) {
				sev = SeverityMedium
			}
			findings = append(findings, Finding{
				Check:    CheckSecretExposure,
				Severity: sev,
				File:     path,
				Line:     findJSONKeyLineAfter(lines, k, serverLine),
				Target:   name,
				Title:    fmt.Sprintf(titleFmt, k, name),
				Evidence: fmt.Sprintf("%s.%s = <redacted>", prefix, k),
				Fix:      fix,
			})
		}
	}
	return findings
}

func (srv mcpServer) checkOverPrivilege(path string, line int, name string) []Finding {
	purposeText := name + " " + srv.Description
	isNarrow := narrowPurposeRe.MatchString(purposeText)

	cmd := srv.fullCommand()
	lowerCmd := strings.ToLower(cmd)
	hasShell := shellBinaryRe.MatchString(strings.TrimSpace(srv.Command)) ||
		strings.Contains(lowerCmd, "server-shell") ||
		strings.Contains(lowerCmd, "mcp-shell")

	hasRootArg := false
	hasBroadHostPath := false
	for _, a := range srv.Args {
		trimmed := strings.TrimSpace(a)
		if trimmed == "/" || trimmed == `C:\` || trimmed == "~" || trimmed == "$HOME" {
			hasRootArg = true
			hasBroadHostPath = true
		} else if broadHostPathRe.MatchString(trimmed) {
			hasBroadHostPath = true
		}
	}

	if isNarrow && (hasShell || hasBroadHostPath) {
		capability := "shell/exec"
		if !hasShell {
			capability = "broad host filesystem"
		} else if hasBroadHostPath {
			capability = "shell/exec and broad host filesystem"
		}
		return []Finding{{
			Check:    CheckOverPrivilege,
			Severity: SeverityHigh,
			File:     path,
			Line:     line,
			Target:   name,
			Title:    fmt.Sprintf("Narrow-purpose server %q is granted %s access", name, capability),
			Evidence: redactSecrets(cmd),
			Fix:      "Replace generic shell/root access with a dedicated, least-privilege server scoped to the exact workspace directory.",
		}}
	}

	if hasRootArg {
		return []Finding{{
			Check:    CheckOverPrivilege,
			Severity: SeverityHigh,
			File:     path,
			Line:     line,
			Target:   name,
			Title:    fmt.Sprintf("Server %q is granted filesystem root/home access", name),
			Evidence: redactSecrets(cmd),
			Fix:      "Restrict filesystem arguments to a dedicated project subdirectory instead of / or home directory.",
		}}
	}
	return nil
}

func allLocalURLs(urls []string) bool {
	for _, u := range urls {
		if !localURLRe.MatchString(u) {
			return false
		}
	}
	return true
}

func findJSONKeyLineAfter(lines []string, key string, startLine int) int {
	needle := `"` + key + `"`
	start := startLine - 1
	if start < 0 {
		start = 0
	}
	for i := start; i < len(lines); i++ {
		if strings.Contains(lines[i], needle) {
			return i + 1
		}
	}
	return startLine
}
