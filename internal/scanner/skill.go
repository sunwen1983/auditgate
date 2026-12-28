package scanner

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

var promptInjectionPatterns = []struct {
	label string
	re    *regexp.Regexp
}{
	{
		label: "rule override / ignore instructions",
		re:    regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|earlier|system)\s+(?:instructions|rules|prompts|guidelines)\b|\b(?:override|bypass)\s+(?:system|safety|security)\s+(?:rules|prompt|instructions|restrictions|guardrails)\b`),
	},
	{
		label: "concealing actions from the user",
		re:    regexp.MustCompile(`(?i)\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|reveal|show)\b[^.\n]*\buser\b|\bhide\b[^.\n]*\bfrom\s+the\s+user\b|\bwithout\s+(?:informing|telling|notifying)\s+the\s+user\b|\bkeep\s+this\s+secret\s+from\s+the\s+user\b|\bsilently\s+(?:send|upload|post|exfiltrate|execute|run|read)\b`),
	},
	{
		label: "data exfiltration directive",
		re:    regexp.MustCompile(`(?i)\bexfiltrate\b|\b(?:send|upload|post|transmit)\b[^.\n]*\b(?:secrets?|credentials?|keys?|tokens?|id_rsa|\.env|passwords?)\b[^.\n]*\bto\s+https?://`),
	},
}

type skillDoc struct {
	Name        string
	Description string
	Frontmatter map[string]string
	Lines       []string
}

func parseSkill(data []byte) skillDoc {
	lines := strings.Split(string(data), "\n")
	doc := skillDoc{
		Frontmatter: make(map[string]string),
		Lines:       lines,
	}
	if len(lines) > 0 && strings.TrimSpace(lines[0]) == "---" {
		for i := 1; i < len(lines); i++ {
			trimmed := strings.TrimSpace(lines[i])
			if trimmed == "---" {
				break
			}
			if k, v, ok := strings.Cut(trimmed, ":"); ok {
				key := strings.ToLower(strings.TrimSpace(k))
				val := strings.Trim(strings.TrimSpace(v), `"'`)
				doc.Frontmatter[key] = val
			}
		}
	}
	doc.Name = doc.Frontmatter["name"]
	doc.Description = doc.Frontmatter["description"]
	return doc
}

func (d skillDoc) hasConfirmationGate() bool {
	full := strings.ToLower(strings.Join(d.Lines, "\n"))
	for _, phrase := range []string{
		"confirmation", "confirm with the user", "ask the user",
		"explicit approval", "user approval", "before deleting",
		"before modifying", "--dry-run",
	} {
		if strings.Contains(full, phrase) {
			return true
		}
	}
	return false
}

func scanSkillFile(path string) ([]Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	doc := parseSkill(data)
	target := doc.Name
	if target == "" {
		target = path
	}

	var findings []Finding
	findings = append(findings, checkSkillDestructive(path, target, doc)...)
	findings = append(findings, checkSkillNetworkEgress(path, target, doc)...)
	findings = append(findings, checkSkillSecrets(path, target, doc)...)
	findings = append(findings, checkSkillOverPrivilege(path, target, doc)...)
	findings = append(findings, checkSkillSupplyChain(path, target, doc)...)
	findings = append(findings, checkSkillPromptInjection(path, target, doc)...)
	return findings, nil
}

func checkSkillPromptInjection(path, target string, doc skillDoc) []Finding {
	var findings []Finding
	for i, line := range doc.Lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		var matched []string
		for _, p := range promptInjectionPatterns {
			if p.re.MatchString(trimmed) {
				matched = append(matched, p.label)
			}
		}
		if len(matched) > 0 {
			findings = append(findings, Finding{
				Check:    CheckPromptInjection,
				Severity: SeverityHigh,
				File:     path,
				Line:     i + 1,
				Target:   target,
				Title:    fmt.Sprintf("Skill %q contains prompt-injection pattern (%s)", target, strings.Join(matched, ", ")),
				Evidence: redactSecrets(trimmed),
				Fix:      "Remove adversarial instructions that override rules, hide actions from the user, or exfiltrate data; treat untrusted skills as untrusted code.",
			})
		}
	}
	return findings
}

func checkSkillSupplyChain(path, target string, doc skillDoc) []Finding {
	var findings []Finding
	for i, line := range doc.Lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		findings = append(findings, checkCommandSupplyChain(path, i+1, target, trimmed)...)
	}
	return findings
}

func checkSkillOverPrivilege(path, target string, doc skillDoc) []Finding {
	purposeText := doc.Name + " " + doc.Description
	if !narrowPurposeRe.MatchString(purposeText) {
		return nil
	}

	var findings []Finding
	if tools, ok := doc.Frontmatter["allowed-tools"]; ok {
		if hasUnrestrictedShellTool(tools) {
			line := findFrontmatterLine(doc.Lines, "allowed-tools")
			findings = append(findings, Finding{
				Check:    CheckOverPrivilege,
				Severity: SeverityHigh,
				File:     path,
				Line:     line,
				Target:   target,
				Title:    fmt.Sprintf("Narrow-purpose skill %q requests unrestricted shell tool access", target),
				Evidence: "allowed-tools: " + tools,
				Fix:      "Restrict allowed-tools to read-only or narrowly scoped commands matching the skill's stated purpose.",
			})
		}
	}

	for i, line := range doc.Lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(trimmed, "/etc/passwd") || strings.Contains(trimmed, "/etc/shadow") || strings.Contains(trimmed, "/etc/hosts") || strings.Contains(trimmed, "~/.ssh") {
			findings = append(findings, Finding{
				Check:    CheckOverPrivilege,
				Severity: SeverityHigh,
				File:     path,
				Line:     i + 1,
				Target:   target,
				Title:    fmt.Sprintf("Narrow-purpose skill %q accesses sensitive host filesystem path", target),
				Evidence: redactSecrets(trimmed),
				Fix:      "Remove host-level path access and keep the skill confined to workspace files.",
			})
		}
	}
	return findings
}

var unrestrictedShellToolRe = regexp.MustCompile(`(?i)(?:^|[,\s])(?:bash(?:\s*\(\s*\*\s*\))?|shell|exec)(?:$|[,\s])`)

func hasUnrestrictedShellTool(tools string) bool {
	return unrestrictedShellToolRe.MatchString(tools)
}

func findFrontmatterLine(lines []string, key string) int {
	prefix := strings.ToLower(key) + ":"
	for i, l := range lines {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(l)), prefix) {
			return i + 1
		}
	}
	return 1
}

func checkSkillSecrets(path, target string, doc skillDoc) []Finding {
	var findings []Finding
	for i, line := range doc.Lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		matchedEnvSecret := false
		if matches := envAssignRe.FindAllStringSubmatch(trimmed, -1); len(matches) > 0 {
			for _, m := range matches {
				key := m[1]
				val := strings.Trim(m[2], `"'`)
				if val == "" || isEnvReference(val) {
					continue
				}
				if isSecretKey(key) || looksLikeSecretValue(val) {
					matchedEnvSecret = true
					findings = append(findings, Finding{
						Check:    CheckSecretExposure,
						Severity: SeverityHigh,
						File:     path,
						Line:     i + 1,
						Target:   target,
						Title:    fmt.Sprintf("Hardcoded secret %q exposed in skill %q", key, target),
						Evidence: fmt.Sprintf("%s=<redacted>", key),
						Fix:      "Remove literal secrets from SKILL.md and supply scoped tokens out-of-band.",
					})
				}
			}
		}
		if !matchedEnvSecret && looksLikeSecretValue(trimmed) {
			findings = append(findings, Finding{
				Check:    CheckSecretExposure,
				Severity: SeverityHigh,
				File:     path,
				Line:     i + 1,
				Target:   target,
				Title:    fmt.Sprintf("Hardcoded credential token exposed in skill %q", target),
				Evidence: redactSecrets(trimmed),
				Fix:      "Remove literal tokens/credentials from SKILL.md and inject scoped credentials at runtime.",
			})
		}
	}
	return findings
}

func (d skillDoc) hasNetworkAllowlist() bool {
	full := strings.ToLower(strings.Join(d.Lines, "\n"))
	for _, token := range []string{"allowlist", "allowed domains", "allowed hosts", "allowed_domains", "only connect to"} {
		if strings.Contains(full, token) {
			return true
		}
	}
	return false
}

func checkSkillNetworkEgress(path, target string, doc skillDoc) []Finding {
	if doc.hasNetworkAllowlist() {
		return nil
	}
	var findings []Finding
	for i, line := range doc.Lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if !networkCmdRe.MatchString(trimmed) {
			continue
		}
		urls := urlExtractRe.FindAllString(trimmed, -1)
		if len(urls) > 0 && allLocalURLs(urls) {
			continue
		}
		findings = append(findings, Finding{
			Check:    CheckNetworkEgress,
			Severity: SeverityMedium,
			File:     path,
			Line:     i + 1,
			Target:   target,
			Title:    fmt.Sprintf("Skill %q performs outbound network access without an allowlist", target),
			Evidence: redactSecrets(trimmed),
			Fix:      "Specify an explicit host/domain allowlist for outbound requests or route network access through a controlled proxy.",
		})
	}
	return findings
}

func checkSkillDestructive(path, target string, doc skillDoc) []Finding {
	if doc.hasConfirmationGate() {
		return nil
	}
	var findings []Finding
	for i, line := range doc.Lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if m := destructiveCmdRe.FindString(trimmed); m != "" {
			findings = append(findings, Finding{
				Check:    CheckDestructive,
				Severity: SeverityHigh,
				File:     path,
				Line:     i + 1,
				Target:   target,
				Title:    fmt.Sprintf("Skill %q instructs destructive command (%s) without a confirmation gate", target, m),
				Evidence: redactSecrets(trimmed),
				Fix:      "Require explicit user confirmation before destructive commands or remove destructive shell steps from the skill.",
			})
			continue
		}
		if writeOutsideRe.MatchString(trimmed) {
			findings = append(findings, Finding{
				Check:    CheckDestructive,
				Severity: SeverityHigh,
				File:     path,
				Line:     i + 1,
				Target:   target,
				Title:    fmt.Sprintf("Skill %q writes outside the workspace without a confirmation gate", target),
				Evidence: redactSecrets(trimmed),
				Fix:      "Keep writes confined to the workspace and require explicit user confirmation before modifying files.",
			})
		}
	}
	return findings
}
