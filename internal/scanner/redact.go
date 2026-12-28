package scanner

import (
	"regexp"
	"strings"
)

var (
	secretKeyRe = regexp.MustCompile(`(?i)(?:^|[_\-.])(api_?key|access_?key|secret|token|password|passwd|pwd|credential|auth|authorization|private_?key|dsn|connection_?string|bearer|cookie)(?:$|[_\-.])`)
	secretValRe = regexp.MustCompile(`(?i)(?:\bsk-[A-Za-z0-9_\-]{8,}|\bgh[pousr]_[A-Za-z0-9_]{8,}|\bgithub_pat_[A-Za-z0-9_]{10,}|\bxox[baprs]-[A-Za-z0-9\-]{8,}|\bAKIA[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z\-_]{20,}|\bBearer\s+[A-Za-z0-9._\-+/=]{6,})`)
	envAssignRe = regexp.MustCompile(`(?i)\b([A-Z][A-Z0-9_]{2,})\s*=\s*([^\s"'` + "`" + `]+|"[^"]*"|'[^']*')`)
	uriCredsRe  = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+):([^@\s]+)@`)
)

func isSecretKey(key string) bool {
	return secretKeyRe.MatchString(strings.TrimSpace(key))
}

func looksLikeSecretValue(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" {
		return false
	}
	return secretValRe.MatchString(v) || uriCredsRe.MatchString(v)
}

func isEnvReference(val string) bool {
	v := strings.TrimSpace(val)
	return strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") || strings.HasPrefix(v, "$")
}

// redactSecrets scrubs URI credentials, known token patterns, and secret env
// assignments so raw secret values never appear in any finding evidence.
func redactSecrets(s string) string {
	out := uriCredsRe.ReplaceAllString(s, "${1}:<redacted>@")
	out = secretValRe.ReplaceAllString(out, "<redacted>")
	out = envAssignRe.ReplaceAllStringFunc(out, func(match string) string {
		parts := envAssignRe.FindStringSubmatch(match)
		if len(parts) < 3 {
			return match
		}
		key, val := parts[1], strings.Trim(parts[2], `"'`)
		if isSecretKey(key) || looksLikeSecretValue(val) {
			return key + "=<redacted>"
		}
		return match
	})
	return out
}
