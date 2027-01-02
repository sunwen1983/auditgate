package scanner

import "sort"

// Scan inspects an MCP config JSON file, a SKILL.md file, a GitHub Actions
// workflow YAML file, or a directory containing any of them, returning a
// deterministic risk report.
func Scan(path string) (Report, error) {
	targets, err := discoverTargets(path)
	if err != nil {
		return Report{}, err
	}

	rep := Report{
		Target:       path,
		FilesScanned: make([]string, 0, len(targets)),
		Findings:     make([]Finding, 0),
	}

	for _, t := range targets {
		rep.FilesScanned = append(rep.FilesScanned, t.Path)
		var f []Finding
		switch t.Kind {
		case targetMCP:
			f, err = scanMCPFile(t.Path)
		case targetSkill:
			f, err = scanSkillFile(t.Path)
		case targetWorkflow:
			f, err = scanWorkflowFile(t.Path)
		}
		if err != nil {
			return Report{}, err
		}
		rep.Findings = append(rep.Findings, f...)
	}

	finalizeReport(&rep)
	return rep, nil
}

func finalizeReport(rep *Report) {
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
		if a.Check != b.Check {
			return a.Check < b.Check
		}
		return a.Title < b.Title
	})

	rep.Summary = Summary{}
	for _, f := range rep.Findings {
		switch f.Severity {
		case SeverityHigh:
			rep.Summary.High++
		case SeverityMedium:
			rep.Summary.Medium++
		case SeverityLow:
			rep.Summary.Low++
		case SeverityInfo:
			rep.Summary.Info++
		}
	}
	rep.Summary.Total = len(rep.Findings)
}
