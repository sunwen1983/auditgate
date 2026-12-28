package scanner

import "sort"

// Scan inspects an MCP config JSON file, a SKILL.md file, or a directory
// containing either/both, returning a deterministic risk report.
func Scan(path string) (Report, error) {
	targets, err := discoverTargets(path)
	if err != nil {
		return Report{}, err
	}

	rep := Report{
		Target:       path,
		FilesScanned: make([]string, 0, len(targets)),
		Findings:     make([]Finding, 0),
		CTA:          defaultCTA(),
	}

	for _, t := range targets {
		rep.FilesScanned = append(rep.FilesScanned, t.Path)
		var f []Finding
		switch t.Kind {
		case targetMCP:
			f, err = scanMCPFile(t.Path)
		case targetSkill:
			f, err = scanSkillFile(t.Path)
		}
		if err != nil {
			return Report{}, err
		}
		rep.Findings = append(rep.Findings, f...)
	}

	sort.SliceStable(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() < b.Severity.Rank()
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Check < b.Check
	})

	for _, f := range rep.Findings {
		switch f.Severity {
		case SeverityHigh:
			rep.Summary.High++
		case SeverityMedium:
			rep.Summary.Medium++
		case SeverityLow:
			rep.Summary.Low++
		}
	}
	rep.Summary.Total = len(rep.Findings)
	return rep, nil
}
