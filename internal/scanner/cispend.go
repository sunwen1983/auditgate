package scanner

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const budgetHardStopFix = "Also set a hard cap: GitHub Settings → Billing → Budgets and alerts → New budget (Product: Actions) with 'Stop usage when budget limit is reached' — without a budget, Actions spending is unlimited by default."

var (
	matrixRefRe    = regexp.MustCompile(`(?i)\$\{\{\s*matrix\.([a-z0-9_.-]+)\s*\}\}`)
	inlineCancelRe = regexp.MustCompile(`(?i)\bcancel-in-progress\s*:\s*["']?true["']?(?:\s*[,}]|\s*$)`)
	largerRunnerRe = regexp.MustCompile(`(?i)(?:-large|xlarge|-cores|core-)`)
	blockScalarRe  = regexp.MustCompile(`^[|>][+-]?[1-9]?$`)
)

type workflowLineMatch struct {
	line     int
	parsed   string // comment-stripped / unquoted value used for matching
	evidence string // original matched line, trimmed
}

type workflowJob struct {
	name        string
	runsOnLines []workflowLineMatch
	matrixVars  map[string][]workflowLineMatch
}

type workflowDoc struct {
	name                string
	pushMatch           workflowLineMatch
	hasCancelInProgress bool
	jobsMatch           workflowLineMatch
	hasTimeoutMinutes   bool
	scheduleCrons       []workflowLineMatch
	jobs                []workflowJob
}

func (d *workflowDoc) recordPush(line int, evidence string) {
	if d.pushMatch.line == 0 {
		d.pushMatch = workflowLineMatch{line: line, evidence: evidence}
	}
}

func scanWorkflowFile(path string) ([]Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}

	doc := parseWorkflow(data)
	target := doc.name
	if target == "" {
		target = filepath.Base(path)
	}

	var findings []Finding
	uncancelledPush := doc.pushMatch.line > 0 && !doc.hasCancelInProgress

	if uncancelledPush {
		findings = append(findings, Finding{
			Check:    CheckCISpendRisk,
			Severity: SeverityMedium,
			File:     path,
			Line:     doc.pushMatch.line,
			Target:   target,
			Title:    "Workflow triggers on push without concurrency cancel-in-progress",
			Evidence: doc.pushMatch.evidence,
			Fix:      "Add a top-level concurrency group with `cancel-in-progress: true` so rapid agent pushes cancel superseded CI runs instead of queueing full runs. " + budgetHardStopFix,
		})
	}

	for _, job := range doc.jobs {
		runnerLines := resolveJobRunnerLines(job)
		for _, m := range runnerLines {
			if strings.Contains(strings.ToLower(m.parsed), "macos") {
				sev := SeverityMedium
				title := fmt.Sprintf("Job %q uses macOS runner (~10x Linux per-minute rate)", job.name)
				if uncancelledPush {
					sev = SeverityHigh
					title = fmt.Sprintf("Job %q runs on macOS (~10x Linux rate) on push without cancel-in-progress", job.name)
				}
				findings = append(findings, Finding{
					Check:    CheckCISpendRisk,
					Severity: sev,
					File:     path,
					Line:     m.line,
					Target:   target,
					Title:    title,
					Evidence: m.evidence,
					Fix:      "Move CI jobs to Linux runners where possible or gate macOS jobs (e.g., to releases/PR labels) and enable concurrency cancel-in-progress. " + budgetHardStopFix,
				})
			}
			if largerRunnerRe.MatchString(m.parsed) {
				findings = append(findings, Finding{
					Check:    CheckCISpendRisk,
					Severity: SeverityMedium,
					File:     path,
					Line:     m.line,
					Target:   target,
					Title:    fmt.Sprintf("Job %q uses larger GitHub-hosted runner (higher per-minute billing multiplier)", job.name),
					Evidence: m.evidence,
					Fix:      "Use standard runners by default and restrict larger runners to jobs that genuinely require extra CPU/RAM. " + budgetHardStopFix,
				})
			}
		}
	}

	if doc.jobsMatch.line > 0 && !doc.hasTimeoutMinutes {
		findings = append(findings, Finding{
			Check:    CheckCISpendRisk,
			Severity: SeverityLow,
			File:     path,
			Line:     doc.jobsMatch.line,
			Target:   target,
			Title:    "Workflow jobs have no timeout-minutes (hung jobs bill up to the 6h platform cap)",
			Evidence: doc.jobsMatch.evidence,
			Fix:      "Set `timeout-minutes` on every job (for example, `timeout-minutes: 15`) so hung jobs fail fast instead of billing up to 6 hours. " + budgetHardStopFix,
		})
	}

	for _, c := range doc.scheduleCrons {
		if cronRunsMoreOftenThanDaily(c.parsed) {
			findings = append(findings, Finding{
				Check:    CheckCISpendRisk,
				Severity: SeverityMedium,
				File:     path,
				Line:     c.line,
				Target:   target,
				Title:    fmt.Sprintf("Workflow schedule cron %q runs more often than daily", c.parsed),
				Evidence: c.evidence,
				Fix:      "Reduce schedule frequency to daily or less (or switch to workflow_dispatch) so automated runs do not accumulate continuous Actions minutes. " + budgetHardStopFix,
			})
		}
	}

	return findings, nil
}

func parseWorkflow(data []byte) workflowDoc {
	lines := strings.Split(string(data), "\n")
	var doc workflowDoc

	topSection := ""
	onChildIndent := -1
	scheduleIndent := -1
	concurrencyIndent := -1
	jobIndent := -1
	runsOnIndent := -1
	matrixIndent := -1
	matrixKeyIndent := -1
	activeMatrixKey := ""
	blockScalarIndent := -1

	for i, rawLine := range lines {
		lineNum := i + 1
		rawTrimmed := strings.TrimSpace(rawLine)
		if rawTrimmed == "" {
			continue
		}
		indent := leadingSpaces(rawLine)

		// Skip content inside YAML block scalars (e.g. run: | scripts/heredocs).
		if blockScalarIndent >= 0 {
			if indent > blockScalarIndent {
				continue
			}
			blockScalarIndent = -1
		}

		if strings.HasPrefix(rawTrimmed, "#") {
			continue
		}

		noComment := stripYAMLComment(rawLine)
		trimmed := strings.TrimSpace(noComment)
		if trimmed == "" {
			continue
		}
		isSeqLine := isYAMLSeqLine(trimmed)

		// Close scoped blocks when indentation returns to or above their header.
		// YAML permits block sequence items ("- ...") at the same indent as their parent key.
		if scheduleIndent >= 0 && (indent < scheduleIndent || (indent == scheduleIndent && !isSeqLine)) {
			scheduleIndent = -1
		}
		if concurrencyIndent >= 0 && indent <= concurrencyIndent {
			concurrencyIndent = -1
		}
		if runsOnIndent >= 0 && (indent < runsOnIndent || (indent == runsOnIndent && !isSeqLine)) {
			runsOnIndent = -1
		}
		if matrixIndent >= 0 && indent <= matrixIndent {
			matrixIndent = -1
			matrixKeyIndent = -1
			activeMatrixKey = ""
		}

		key, val, hasKV := splitYAMLKeyValue(trimmed)

		// Detect block scalar headers (e.g. `run: |` or `- run: |-`).
		if hasKV && blockScalarRe.MatchString(val) {
			blockScalarIndent = indent
		} else if isSeqLine {
			entry := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			if _, seqVal, ok := splitYAMLKeyValue(entry); ok && blockScalarRe.MatchString(seqVal) {
				blockScalarIndent = indent
			}
		}

		if hasKV && key == "timeout-minutes" && val != "" {
			doc.hasTimeoutMinutes = true
		}

		if hasKV && key == "concurrency" {
			concurrencyIndent = indent
			if inlineCancelRe.MatchString(val) {
				doc.hasCancelInProgress = true
			}
		} else if concurrencyIndent >= 0 && indent > concurrencyIndent {
			if hasKV && key == "cancel-in-progress" && strings.EqualFold(unquoteYAML(val), "true") {
				doc.hasCancelInProgress = true
			}
		}

		if indent == 0 {
			if hasKV {
				topSection = key
				onChildIndent = -1
				scheduleIndent = -1
				jobIndent = -1
				switch key {
				case "name":
					doc.name = unquoteYAML(val)
				case "on":
					if inlineOnHasPush(val) {
						doc.recordPush(lineNum, rawTrimmed)
					}
				case "jobs":
					doc.jobsMatch = workflowLineMatch{line: lineNum, evidence: rawTrimmed}
				}
				continue
			}
			if !(topSection == "on" && isSeqLine) {
				continue
			}
		}

		switch topSection {
		case "on":
			if onChildIndent < 0 {
				onChildIndent = indent
			}
			if scheduleIndent >= 0 && (indent > scheduleIndent || (indent == scheduleIndent && isSeqLine)) {
				entry := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
				if k, v, ok := splitYAMLKeyValue(entry); ok && k == "cron" && v != "" {
					doc.scheduleCrons = append(doc.scheduleCrons, workflowLineMatch{
						line:     lineNum,
						parsed:   unquoteYAML(v),
						evidence: rawTrimmed,
					})
				}
			} else if indent == onChildIndent {
				if hasKV && key == "schedule" {
					scheduleIndent = indent
				} else if hasKV && key == "push" {
					doc.recordPush(lineNum, rawTrimmed)
				} else if item, ok := parseYAMLSeqItem(trimmed); ok && strings.EqualFold(item, "push") {
					doc.recordPush(lineNum, rawTrimmed)
				}
			}

		case "jobs":
			if jobIndent < 0 {
				jobIndent = indent
			}
			if indent == jobIndent && hasKV {
				doc.jobs = append(doc.jobs, workflowJob{
					name:       key,
					matrixVars: make(map[string][]workflowLineMatch),
				})
				runsOnIndent = -1
				matrixIndent = -1
				matrixKeyIndent = -1
				activeMatrixKey = ""
				continue
			}
			if len(doc.jobs) == 0 || indent <= jobIndent {
				continue
			}
			curJob := &doc.jobs[len(doc.jobs)-1]

			if hasKV && key == "runs-on" {
				if val != "" {
					curJob.runsOnLines = append(curJob.runsOnLines, workflowLineMatch{
						line:     lineNum,
						parsed:   val,
						evidence: rawTrimmed,
					})
				} else {
					runsOnIndent = indent
				}
				continue
			}
			if runsOnIndent >= 0 && (indent > runsOnIndent || (indent == runsOnIndent && isSeqLine)) {
				curJob.runsOnLines = append(curJob.runsOnLines, workflowLineMatch{
					line:     lineNum,
					parsed:   trimmed,
					evidence: rawTrimmed,
				})
				continue
			}

			if hasKV && key == "matrix" {
				matrixIndent = indent
				matrixKeyIndent = -1
				activeMatrixKey = ""
				continue
			}
			if matrixIndent >= 0 && indent > matrixIndent {
				if matrixKeyIndent < 0 {
					matrixKeyIndent = indent
				}
				if indent == matrixKeyIndent && hasKV {
					activeMatrixKey = key
					if val != "" && key != "include" && key != "exclude" {
						curJob.matrixVars[key] = append(curJob.matrixVars[key], workflowLineMatch{
							line:     lineNum,
							parsed:   val,
							evidence: rawTrimmed,
						})
					}
				} else if indent > matrixKeyIndent || (indent == matrixKeyIndent && isSeqLine) {
					if activeMatrixKey == "exclude" || activeMatrixKey == "" {
						continue
					}
					entry := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
					if k, v, ok := splitYAMLKeyValue(entry); ok && v != "" {
						curJob.matrixVars[k] = append(curJob.matrixVars[k], workflowLineMatch{
							line:     lineNum,
							parsed:   v,
							evidence: rawTrimmed,
						})
					} else if activeMatrixKey != "include" {
						item := trimmed
						if seqVal, ok := parseYAMLSeqItem(trimmed); ok {
							item = seqVal
						}
						curJob.matrixVars[activeMatrixKey] = append(curJob.matrixVars[activeMatrixKey], workflowLineMatch{
							line:     lineNum,
							parsed:   item,
							evidence: rawTrimmed,
						})
					}
				}
			}
		}
	}

	return doc
}

func resolveJobRunnerLines(job workflowJob) []workflowLineMatch {
	var out []workflowLineMatch
	for _, m := range job.runsOnLines {
		// Always keep the literal runs-on line so templated runners like
		// `macos-${{ matrix.ver }}` or `${{ matrix.os }}-xlarge` are checked.
		out = append(out, m)
		refs := matrixRefRe.FindAllStringSubmatch(m.parsed, -1)
		for _, ref := range refs {
			expr := strings.ToLower(ref[1])
			if idx := strings.LastIndex(expr, "."); idx >= 0 {
				expr = expr[idx+1:]
			}
			out = append(out, job.matrixVars[expr]...)
		}
	}
	return out
}

func inlineOnHasPush(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" {
		return false
	}
	if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
		inner := v[1 : len(v)-1]
		for _, part := range strings.Split(inner, ",") {
			if strings.EqualFold(unquoteYAML(part), "push") {
				return true
			}
		}
		return false
	}
	if strings.HasPrefix(v, "{") && strings.HasSuffix(v, "}") {
		inner := v[1 : len(v)-1]
		for _, part := range strings.Split(inner, ",") {
			if k, _, ok := splitYAMLKeyValue(strings.TrimSpace(part)); ok && k == "push" {
				return true
			}
		}
		return false
	}
	return strings.EqualFold(unquoteYAML(v), "push")
}

func stripYAMLComment(line string) string {
	var inSingle, inDouble bool
	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch ch {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle && (i == 0 || line[i-1] != '\\') {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
				return strings.TrimRight(line[:i], " \t\r")
			}
		}
	}
	return strings.TrimRight(line, " \t\r")
}

func leadingSpaces(line string) int {
	n := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ' ':
			n++
		case '\t':
			n += 2
		default:
			return n
		}
	}
	return n
}

func isYAMLSeqLine(trimmed string) bool {
	return strings.HasPrefix(trimmed, "- ") || trimmed == "-"
}

func splitYAMLKeyValue(trimmed string) (key, val string, ok bool) {
	if isYAMLSeqLine(trimmed) {
		return "", "", false
	}
	idx := strings.IndexByte(trimmed, ':')
	if idx <= 0 {
		return "", "", false
	}
	if idx+1 < len(trimmed) && trimmed[idx+1] != ' ' && trimmed[idx+1] != '\t' {
		return "", "", false
	}
	key = strings.ToLower(unquoteYAML(trimmed[:idx]))
	val = strings.TrimSpace(trimmed[idx+1:])
	if key == "" {
		return "", "", false
	}
	return key, val, true
}

func parseYAMLSeqItem(trimmed string) (string, bool) {
	if !isYAMLSeqLine(trimmed) {
		return "", false
	}
	return unquoteYAML(strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))), true
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"') {
			return strings.TrimSpace(s[1 : len(s)-1])
		}
	}
	return s
}

// cronRunsMoreOftenThanDaily returns true when a standard 5-field cron
// expression fires more than once per day (minute matches * hour matches > 1).
func cronRunsMoreOftenThanDaily(expr string) bool {
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return false
	}
	minCount, okMin := countCronFieldMatches(fields[0], 0, 59)
	hourCount, okHour := countCronFieldMatches(fields[1], 0, 23)
	if !okMin || !okHour {
		return false
	}
	return minCount*hourCount > 1
}

func countCronFieldMatches(field string, minVal, maxVal int) (int, bool) {
	matched := make(map[int]struct{})
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return 0, false
		}
		step := 1
		base := part
		hasStep := false
		if b, s, ok := strings.Cut(part, "/"); ok {
			hasStep = true
			base = b
			parsedStep, err := strconv.Atoi(s)
			if err != nil || parsedStep <= 0 {
				return 0, false
			}
			step = parsedStep
		}

		var start, end int
		switch {
		case base == "*":
			start, end = minVal, maxVal
		case strings.Contains(base, "-"):
			aStr, bStr, _ := strings.Cut(base, "-")
			a, errA := strconv.Atoi(aStr)
			b, errB := strconv.Atoi(bStr)
			if errA != nil || errB != nil || a < minVal || b > maxVal || a > b {
				return 0, false
			}
			start, end = a, b
		default:
			v, err := strconv.Atoi(base)
			if err != nil || v < minVal || v > maxVal {
				return 0, false
			}
			start = v
			if hasStep {
				end = maxVal
			} else {
				end = v
			}
		}

		for v := start; v <= end; v += step {
			matched[v] = struct{}{}
		}
	}
	return len(matched), len(matched) > 0
}
