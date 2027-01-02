package scanner

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type targetKind int

const (
	targetMCP targetKind = iota
	targetSkill
	targetWorkflow
)

type scanTarget struct {
	Path string
	Kind targetKind
}

func discoverTargets(root string) ([]scanTarget, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", root, err)
	}

	if !info.IsDir() {
		kind, ok, err := classifyFile(root, true)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("unsupported file %q: expected MCP config JSON, SKILL.md, or GitHub Actions workflow YAML", root)
		}
		return []scanTarget{{Path: root, Kind: kind}}, nil
	}

	var targets []scanTarget
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name != "." && (name == ".git" || name == "node_modules" || name == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		kind, ok, err := classifyFile(p, false)
		if err != nil {
			return err
		}
		if ok {
			targets = append(targets, scanTarget{Path: p, Kind: kind})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %q: %w", root, err)
	}

	sort.Slice(targets, func(i, j int) bool {
		return targets[i].Path < targets[j].Path
	})

	if len(targets) == 0 {
		return nil, fmt.Errorf("no MCP config JSON, SKILL.md, or GitHub Actions workflow YAML files found under %q", root)
	}
	return targets, nil
}

func classifyFile(path string, explicit bool) (targetKind, bool, error) {
	base := filepath.Base(path)
	if strings.EqualFold(base, "SKILL.md") {
		return targetSkill, true, nil
	}
	ext := strings.ToLower(filepath.Ext(base))
	if ext == ".yml" || ext == ".yaml" {
		if explicit || inWorkflowsDir(path) {
			return targetWorkflow, true, nil
		}
	}
	if ext == ".json" {
		data, err := os.ReadFile(path)
		if err != nil {
			return 0, false, fmt.Errorf("read %q: %w", path, err)
		}
		if isMCPConfigJSON(data) {
			return targetMCP, true, nil
		}
		if explicit {
			return 0, false, fmt.Errorf("%q is not a recognized MCP config JSON (missing mcpServers/servers object)", path)
		}
	}
	return 0, false, nil
}

func isMCPConfigJSON(data []byte) bool {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return false
	}
	for _, key := range []string{"mcpServers", "servers"} {
		val, ok := raw[key]
		if !ok {
			continue
		}
		var obj map[string]json.RawMessage
		if json.Unmarshal(val, &obj) == nil {
			return true
		}
	}
	return false
}

func inWorkflowsDir(path string) bool {
	dir := filepath.ToSlash(filepath.Clean(filepath.Dir(path)))
	return dir == ".github/workflows" || strings.HasSuffix(dir, "/.github/workflows")
}
