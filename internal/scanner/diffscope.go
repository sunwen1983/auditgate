package scanner

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// DiffScopeOptions configures a git working-tree vs base diff-scope receipt.
type DiffScopeOptions struct {
	RepoDir string
	Base    string
	Scopes  []string
}

type gitDiffEntry struct {
	Path         string
	Status       string // "added", "modified", "deleted", "typechange"
	LinesAdded   int
	LinesRemoved int
}

// ScanDiffScope inspects working-tree changes (staged and unstaged) against
// opts.Base and produces a deterministic diff-scope receipt.
func ScanDiffScope(opts DiffScopeOptions) (Report, error) {
	if _, err := exec.LookPath("git"); err != nil {
		return Report{}, fmt.Errorf("git executable not found in PATH: %w", err)
	}

	scopes, err := normalizeScopes(opts.Scopes)
	if err != nil {
		return Report{}, err
	}

	repoDir := opts.RepoDir
	if repoDir == "" {
		repoDir = "."
	}
	base := opts.Base
	if base == "" {
		base = "HEAD"
	}

	topLevelBytes, err := runGitCmd(repoDir, "rev-parse", "--show-toplevel")
	if err != nil {
		return Report{}, fmt.Errorf("not a git repository %q: %w", repoDir, err)
	}
	topLevel := strings.TrimSpace(string(topLevelBytes))

	if _, err := runGitCmd(topLevel, "rev-parse", "--verify", base+"^{commit}"); err != nil {
		return Report{}, fmt.Errorf("invalid base ref %q: %w", base, err)
	}

	entries, err := collectGitDiff(topLevel, base)
	if err != nil {
		return Report{}, err
	}
	untracked, err := collectUntrackedFiles(topLevel)
	if err != nil {
		return Report{}, err
	}

	receipt := &DiffScopeReceipt{
		Base:              base,
		Scopes:            append([]string(nil), scopes...),
		DeletedFiles:      make([]DeletedFile, 0),
		DeletedSymbols:    make([]DeletedSymbol, 0),
		DeletedTests:      make([]DeletedTest, 0),
		OutOfScopeChanges: make([]OutOfScopeChange, 0),
		UntrackedFiles:    untracked,
	}

	rep := Report{
		Target:       repoDir,
		FilesScanned: make([]string, 0, len(entries)),
		Findings:     make([]Finding, 0),
		Receipt:      receipt,
	}

	for _, entry := range entries {
		rep.FilesScanned = append(rep.FilesScanned, entry.Path)
		inScope := matchesAnyScope(scopes, entry.Path)

		switch entry.Status {
		case "deleted":
			receipt.DeletedFiles = append(receipt.DeletedFiles, DeletedFile{
				Path:         entry.Path,
				LinesRemoved: entry.LinesRemoved,
				InScope:      inScope,
			})
			if !inScope {
				receipt.OutOfScopeChanges = append(receipt.OutOfScopeChanges, OutOfScopeChange{
					Path:         entry.Path,
					Status:       entry.Status,
					LinesAdded:   entry.LinesAdded,
					LinesRemoved: entry.LinesRemoved,
				})
			}

			baseContent, baseErr := readGitObject(topLevel, base, entry.Path)
			if isTestFile(entry.Path) {
				receipt.DeletedTests = append(receipt.DeletedTests, DeletedTest{
					File:    entry.Path,
					Kind:    "file",
					InScope: inScope,
				})
				scopeLabel := "within scope"
				if !inScope {
					scopeLabel = "outside scope"
				}
				rep.Findings = append(rep.Findings, Finding{
					Check:    CheckDiffScope,
					Severity: SeverityHigh,
					File:     entry.Path,
					Title:    fmt.Sprintf("Deleted test file: %s", entry.Path),
					Evidence: fmt.Sprintf("test file deleted %s (%d line(s) removed)", scopeLabel, entry.LinesRemoved),
					Fix:      fmt.Sprintf("Restore %s with `git checkout %s -- %s` or confirm removing this test file was explicitly requested.", entry.Path, base, entry.Path),
				})
				continue
			}

			var symNames []string
			if baseErr == nil {
				if baseSyms, ok := extractSymbols(entry.Path, baseContent); ok {
					for _, sym := range baseSyms {
						if sym.IsTest {
							receipt.DeletedTests = append(receipt.DeletedTests, DeletedTest{
								File:    entry.Path,
								Name:    sym.Name,
								Kind:    "test",
								InScope: inScope,
							})
							rep.Findings = append(rep.Findings, Finding{
								Check:    CheckDiffScope,
								Severity: SeverityHigh,
								File:     entry.Path,
								Target:   sym.Name,
								Title:    fmt.Sprintf("Deleted test %q in %s", sym.Name, entry.Path),
								Evidence: fmt.Sprintf("%s test %q removed via file deletion", sym.Language, sym.Name),
								Fix:      fmt.Sprintf("Restore test %q or confirm removing this test was explicitly requested.", sym.Name),
							})
							continue
						}
						receipt.DeletedSymbols = append(receipt.DeletedSymbols, DeletedSymbol{
							File:     entry.Path,
							Name:     sym.Name,
							Kind:     sym.Kind,
							Language: sym.Language,
							InScope:  inScope,
						})
						symNames = append(symNames, sym.Name)
					}
				}
			}

			evidenceSuffix := ""
			if len(symNames) > 0 {
				evidenceSuffix = fmt.Sprintf("; symbols removed: %s", strings.Join(symNames, ", "))
			}
			if !inScope {
				rep.Findings = append(rep.Findings, Finding{
					Check:    CheckDiffScope,
					Severity: SeverityHigh,
					File:     entry.Path,
					Title:    fmt.Sprintf("Out-of-scope file deleted: %s", entry.Path),
					Evidence: fmt.Sprintf("deleted outside scope (%d line(s) removed)%s", entry.LinesRemoved, evidenceSuffix),
					Fix:      fmt.Sprintf("Restore %s with `git checkout %s -- %s` or expand --scope if this deletion was intentional.", entry.Path, base, entry.Path),
				})
			} else {
				rep.Findings = append(rep.Findings, Finding{
					Check:    CheckDiffScope,
					Severity: SeverityInfo,
					File:     entry.Path,
					Title:    fmt.Sprintf("In-scope file deleted: %s", entry.Path),
					Evidence: fmt.Sprintf("deleted within scope (%d line(s) removed)%s", entry.LinesRemoved, evidenceSuffix),
					Fix:      "Verify this deletion was intentional and documented in the change summary.",
				})
			}

		case "modified", "typechange":
			if !inScope {
				receipt.OutOfScopeChanges = append(receipt.OutOfScopeChanges, OutOfScopeChange{
					Path:         entry.Path,
					Status:       entry.Status,
					LinesAdded:   entry.LinesAdded,
					LinesRemoved: entry.LinesRemoved,
				})
				rep.Findings = append(rep.Findings, Finding{
					Check:    CheckDiffScope,
					Severity: SeverityMedium,
					File:     entry.Path,
					Title:    fmt.Sprintf("Out-of-scope file modified: %s", entry.Path),
					Evidence: fmt.Sprintf("modified outside scope (+%d/-%d lines)", entry.LinesAdded, entry.LinesRemoved),
					Fix:      fmt.Sprintf("Revert changes to %s or add its path to --scope if editing it was part of the task.", entry.Path),
				})
			}
			collectModifiedFileSymbolFindings(topLevel, base, entry.Path, inScope, receipt, &rep.Findings)

		case "added":
			if !inScope {
				receipt.OutOfScopeChanges = append(receipt.OutOfScopeChanges, OutOfScopeChange{
					Path:         entry.Path,
					Status:       entry.Status,
					LinesAdded:   entry.LinesAdded,
					LinesRemoved: entry.LinesRemoved,
				})
				rep.Findings = append(rep.Findings, Finding{
					Check:    CheckDiffScope,
					Severity: SeverityMedium,
					File:     entry.Path,
					Title:    fmt.Sprintf("Out-of-scope file added: %s", entry.Path),
					Evidence: fmt.Sprintf("added outside scope (+%d lines)", entry.LinesAdded),
					Fix:      fmt.Sprintf("Remove %s or add its path to --scope if creating it was part of the task.", entry.Path),
				})
			}
		}
	}

	finalizeReport(&rep)
	return rep, nil
}

func collectUntrackedFiles(topLevel string) ([]string, error) {
	out, err := runGitCmd(topLevel, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil, fmt.Errorf("git ls-files failed: %w", err)
	}
	tokens := splitNullTokens(out)
	files := make([]string, 0, len(tokens))
	for _, t := range tokens {
		files = append(files, filepath.ToSlash(t))
	}
	sort.Strings(files)
	return files, nil
}

func collectGitDiff(topLevel, base string) ([]gitDiffEntry, error) {
	statusOut, err := runGitCmd(topLevel, "diff", "--no-renames", "--name-status", "-z", base)
	if err != nil {
		return nil, fmt.Errorf("git diff --name-status failed: %w", err)
	}
	numstatOut, err := runGitCmd(topLevel, "diff", "--no-renames", "--numstat", "-z", base)
	if err != nil {
		return nil, fmt.Errorf("git diff --numstat failed: %w", err)
	}

	stats := parseNumstatZ(numstatOut)
	tokens := splitNullTokens(statusOut)
	entries := make([]gitDiffEntry, 0, len(tokens)/2)
	for i := 0; i+1 < len(tokens); i += 2 {
		code := tokens[i]
		relPath := filepath.ToSlash(tokens[i+1])
		st := stats[relPath]
		entries = append(entries, gitDiffEntry{
			Path:         relPath,
			Status:       normalizeGitStatus(code),
			LinesAdded:   st.added,
			LinesRemoved: st.removed,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})
	return entries, nil
}

type lineStat struct {
	added   int
	removed int
}

func parseNumstatZ(raw []byte) map[string]lineStat {
	out := make(map[string]lineStat)
	for _, rec := range splitNullTokens(raw) {
		parts := strings.SplitN(rec, "\t", 3)
		if len(parts) != 3 {
			continue
		}
		added, _ := strconv.Atoi(parts[0])
		removed, _ := strconv.Atoi(parts[1])
		out[filepath.ToSlash(parts[2])] = lineStat{added: added, removed: removed}
	}
	return out
}

func splitNullTokens(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	parts := bytes.Split(raw, []byte{0})
	tokens := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		tokens = append(tokens, string(p))
	}
	return tokens
}

func normalizeGitStatus(code string) string {
	if code == "" {
		return "modified"
	}
	switch code[0] {
	case 'A':
		return "added"
	case 'D':
		return "deleted"
	case 'T':
		return "typechange"
	default:
		return "modified"
	}
}

func normalizeScopes(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	cleaned := make([]string, 0, len(raw))
	for _, s := range raw {
		p := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(s)), "./")
		if p == "" {
			return nil, fmt.Errorf("empty --scope pattern")
		}
		if err := validateGlob(p); err != nil {
			return nil, fmt.Errorf("invalid --scope glob %q: %w", s, err)
		}
		cleaned = append(cleaned, p)
	}
	return cleaned, nil
}

func validateGlob(pattern string) error {
	for _, seg := range strings.Split(pattern, "/") {
		if seg == "**" {
			continue
		}
		if _, err := path.Match(seg, ""); err != nil {
			return err
		}
	}
	return nil
}

func matchesAnyScope(scopes []string, relPath string) bool {
	if len(scopes) == 0 {
		return true
	}
	norm := strings.TrimPrefix(filepath.ToSlash(relPath), "./")
	for _, scope := range scopes {
		if matchGlob(scope, norm) {
			return true
		}
	}
	return false
}

// matchGlob matches a slash-separated path against a glob pattern supporting
// standard path.Match wildcards (*, ?, [...]) plus ** matching zero or more
// path segments (or one or more segments when trailing as dir/**).
func matchGlob(pattern, name string) bool {
	patSegs := strings.Split(pattern, "/")
	nameSegs := strings.Split(name, "/")
	np, nn := len(patSegs), len(nameSegs)

	memo := make([][]int8, np+1)
	for i := range memo {
		memo[i] = make([]int8, nn+1)
	}

	var match func(pi, ni int) bool
	match = func(pi, ni int) bool {
		if memo[pi][ni] != 0 {
			return memo[pi][ni] == 1
		}
		var ok bool
		switch {
		case pi == np && ni == nn:
			ok = true
		case pi == np:
			ok = false
		case patSegs[pi] == "**":
			// Trailing dir/** must match at least one segment under dir/.
			if pi == np-1 && pi > 0 {
				ok = ni < nn
			} else {
				ok = match(pi+1, ni) || (ni < nn && match(pi, ni+1))
			}
		case ni == nn:
			ok = false
		default:
			segMatch, err := path.Match(patSegs[pi], nameSegs[ni])
			ok = err == nil && segMatch && match(pi+1, ni+1)
		}
		if ok {
			memo[pi][ni] = 1
		} else {
			memo[pi][ni] = -1
		}
		return ok
	}
	return match(0, 0)
}

func collectModifiedFileSymbolFindings(topLevel, base, relPath string, inScope bool, receipt *DiffScopeReceipt, findings *[]Finding) {
	baseContent, err := readGitObject(topLevel, base, relPath)
	if err != nil {
		return
	}
	baseSyms, ok := extractSymbols(relPath, baseContent)
	if !ok || len(baseSyms) == 0 {
		return
	}
	curContent, err := os.ReadFile(filepath.Join(topLevel, filepath.FromSlash(relPath)))
	if err != nil {
		return
	}
	curSyms, ok := extractSymbols(relPath, curContent)
	if !ok {
		return
	}

	for _, sym := range diffRemovedSymbols(baseSyms, curSyms) {
		if sym.IsTest {
			receipt.DeletedTests = append(receipt.DeletedTests, DeletedTest{
				File:    relPath,
				Name:    sym.Name,
				Kind:    "test",
				InScope: inScope,
			})
			*findings = append(*findings, Finding{
				Check:    CheckDiffScope,
				Severity: SeverityHigh,
				File:     relPath,
				Target:   sym.Name,
				Title:    fmt.Sprintf("Deleted test %q in %s", sym.Name, relPath),
				Evidence: fmt.Sprintf("%s test %q present at %s is absent in working tree", sym.Language, sym.Name, base),
				Fix:      fmt.Sprintf("Restore test %q or confirm removing this test was explicitly requested.", sym.Name),
			})
			continue
		}

		receipt.DeletedSymbols = append(receipt.DeletedSymbols, DeletedSymbol{
			File:     relPath,
			Name:     sym.Name,
			Kind:     sym.Kind,
			Language: sym.Language,
			InScope:  inScope,
		})
		sev := SeverityInfo
		scopeLabel := "within scope"
		fix := "Verify removing this symbol was intentional and noted in the change summary."
		if !inScope {
			sev = SeverityHigh
			scopeLabel = "outside scope"
			fix = fmt.Sprintf("Restore %s %q in %s or expand --scope if this removal was intentional.", sym.Kind, sym.Name, relPath)
		}
		*findings = append(*findings, Finding{
			Check:    CheckDiffScope,
			Severity: sev,
			File:     relPath,
			Target:   sym.Name,
			Title:    fmt.Sprintf("Deleted %s %q in %s", sym.Kind, sym.Name, relPath),
			Evidence: fmt.Sprintf("%s %s %q removed %s (present at %s, absent now)", sym.Language, sym.Kind, sym.Name, scopeLabel, base),
			Fix:      fix,
		})
	}
}

func readGitObject(topLevel, base, relPath string) ([]byte, error) {
	return runGitCmd(topLevel, "show", base+":"+relPath)
}

func runGitCmd(dir string, args ...string) ([]byte, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("%s", msg)
		}
		return nil, err
	}
	return stdout.Bytes(), nil
}
