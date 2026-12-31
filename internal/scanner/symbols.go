package scanner

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"strings"
	"unicode"
)

type extractedSymbol struct {
	Name     string
	Kind     string // "func", "type", "class", "def", "const", "test"
	Language string // "go", "python", "js", "ts"
	IsTest   bool
}

var (
	pyTopDefRe    = regexp.MustCompile(`^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	pyTopClassRe  = regexp.MustCompile(`^class\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	pyMethodTstRe = regexp.MustCompile(`^\s+(?:async\s+)?def\s+(test_[A-Za-z0-9_]*)\s*\(`)

	jsFuncRe       = regexp.MustCompile(`^(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\b`)
	jsClassRe      = regexp.MustCompile(`^(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)\b`)
	jsConstArrowRe = regexp.MustCompile(`^(?:export\s+)?const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=>`)
	tsTypeRe       = regexp.MustCompile(`^(?:export\s+)?(?:interface|type)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b`)
	jsTestCallRe   = regexp.MustCompile(`^\s*(it|test|describe)(?:\.(?:only|skip|each|todo))?\s*\(\s*(?:'([^']+)'|"([^"]+)"|` + "`([^`]+)`" + `)`)
)

func isTestFile(relPath string) bool {
	norm := strings.TrimPrefix(relPath, "./")
	base := path.Base(norm)
	if strings.HasSuffix(base, "_test.go") {
		return true
	}
	if strings.HasSuffix(base, ".py") && (strings.HasPrefix(base, "test_") || strings.HasSuffix(base, "_test.py")) {
		return true
	}
	if _, ok := jsTSLanguage(norm); ok {
		if strings.HasPrefix(norm, "__tests__/") || strings.Contains(norm, "/__tests__/") {
			return true
		}
		ext := path.Ext(base)
		stem := strings.TrimSuffix(base, ext)
		if strings.HasSuffix(stem, ".test") || strings.HasSuffix(stem, ".spec") {
			return true
		}
	}
	return false
}

func jsTSLanguage(relPath string) (string, bool) {
	switch strings.ToLower(path.Ext(relPath)) {
	case ".js", ".jsx", ".mjs", ".cjs":
		return "js", true
	case ".ts", ".tsx", ".mts", ".cts":
		return "ts", true
	default:
		return "", false
	}
}

// extractSymbols parses top-level symbols and test definitions for supported
// languages. Returns ok=false when the file language is unsupported or cannot
// be parsed (preventing false-positive deletion reports on broken WIP files).
func extractSymbols(relPath string, src []byte) ([]extractedSymbol, bool) {
	if strings.HasSuffix(relPath, ".go") {
		return extractGoSymbols(relPath, src)
	}
	if strings.HasSuffix(relPath, ".py") {
		return extractPythonSymbols(src), true
	}
	if lang, ok := jsTSLanguage(relPath); ok {
		return extractJSTSSymbols(lang, src), true
	}
	return nil, false
}

func extractPythonSymbols(src []byte) []extractedSymbol {
	var syms []extractedSymbol
	seen := make(map[string]bool)
	add := func(sym extractedSymbol) {
		key := symbolKey(sym)
		if seen[key] {
			return
		}
		seen[key] = true
		syms = append(syms, sym)
	}

	for _, rawLine := range strings.Split(string(src), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if m := pyTopDefRe.FindStringSubmatch(line); m != nil {
			name := m[1]
			if strings.HasPrefix(name, "test_") {
				add(extractedSymbol{Name: name, Kind: "test", Language: "python", IsTest: true})
			} else {
				add(extractedSymbol{Name: name, Kind: "def", Language: "python"})
			}
			continue
		}
		if m := pyTopClassRe.FindStringSubmatch(line); m != nil {
			add(extractedSymbol{Name: m[1], Kind: "class", Language: "python"})
			continue
		}
		if m := pyMethodTstRe.FindStringSubmatch(line); m != nil {
			add(extractedSymbol{Name: m[1], Kind: "test", Language: "python", IsTest: true})
		}
	}
	return syms
}

func extractJSTSSymbols(lang string, src []byte) []extractedSymbol {
	var syms []extractedSymbol
	seen := make(map[string]bool)
	add := func(sym extractedSymbol) {
		key := symbolKey(sym)
		if seen[key] {
			return
		}
		seen[key] = true
		syms = append(syms, sym)
	}

	for _, rawLine := range strings.Split(string(src), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if m := jsFuncRe.FindStringSubmatch(line); m != nil {
			add(extractedSymbol{Name: m[1], Kind: "function", Language: lang})
			continue
		}
		if m := jsClassRe.FindStringSubmatch(line); m != nil {
			add(extractedSymbol{Name: m[1], Kind: "class", Language: lang})
			continue
		}
		if m := jsConstArrowRe.FindStringSubmatch(line); m != nil {
			add(extractedSymbol{Name: m[1], Kind: "const", Language: lang})
			continue
		}
		if lang == "ts" {
			if m := tsTypeRe.FindStringSubmatch(line); m != nil {
				add(extractedSymbol{Name: m[1], Kind: "type", Language: lang})
				continue
			}
		}
		if m := jsTestCallRe.FindStringSubmatch(line); m != nil {
			label := m[2]
			if label == "" {
				label = m[3]
			}
			if label == "" {
				label = m[4]
			}
			add(extractedSymbol{
				Name:     fmt.Sprintf("%s(%q)", m[1], label),
				Kind:     "test",
				Language: lang,
				IsTest:   true,
			})
		}
	}
	return syms
}

func symbolKey(sym extractedSymbol) string {
	if sym.IsTest {
		return "test:" + sym.Name
	}
	return sym.Name
}

func extractGoSymbols(relPath string, src []byte) ([]extractedSymbol, bool) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, src, 0)
	if err != nil {
		return nil, false
	}

	inTestFile := strings.HasSuffix(path.Base(relPath), "_test.go")
	var syms []extractedSymbol
	seen := make(map[string]bool)

	add := func(sym extractedSymbol) {
		key := symbolKey(sym)
		if seen[key] {
			return
		}
		seen[key] = true
		syms = append(syms, sym)
	}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			name := d.Name.Name
			if d.Recv == nil {
				if inTestFile && isGoTestFunc(name) {
					add(extractedSymbol{Name: name, Kind: "test", Language: "go", IsTest: true})
				} else {
					add(extractedSymbol{Name: name, Kind: "func", Language: "go"})
				}
			} else if len(d.Recv.List) > 0 {
				if recv := receiverTypeName(d.Recv.List[0].Type); recv != "" {
					add(extractedSymbol{Name: recv + "." + name, Kind: "func", Language: "go"})
				}
			}
		case *ast.GenDecl:
			if d.Tok != token.TYPE {
				continue
			}
			for _, spec := range d.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				add(extractedSymbol{Name: ts.Name.Name, Kind: "type", Language: "go"})
			}
		}
	}
	return syms, true
}

func isGoTestFunc(name string) bool {
	if !strings.HasPrefix(name, "Test") {
		return false
	}
	if len(name) == len("Test") {
		return true
	}
	return !unicode.IsLower(rune(name[len("Test")]))
}

func receiverTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return receiverTypeName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return receiverTypeName(t.X)
	case *ast.IndexListExpr:
		return receiverTypeName(t.X)
	default:
		return ""
	}
}

func diffRemovedSymbols(baseSyms, curSyms []extractedSymbol) []extractedSymbol {
	present := make(map[string]bool, len(curSyms))
	for _, s := range curSyms {
		present[symbolKey(s)] = true
	}
	var removed []extractedSymbol
	for _, s := range baseSyms {
		if !present[symbolKey(s)] {
			removed = append(removed, s)
		}
	}
	return removed
}
