package scanner_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sunwen1983/auditgate/internal/scanner"
)

func initFixtureRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available in PATH")
	}
	dir := t.TempDir()
	runGit(t, dir, "init", "-b", "main")
	runGit(t, dir, "config", "user.email", "test@example.com")
	runGit(t, dir, "config", "user.name", "AuditGate Test")

	for rel, content := range files {
		writeFixtureFile(t, dir, rel, content)
	}
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-m", "initial commit")
	return dir
}

func writeFixtureFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return string(out)
}

func TestDiffScopeCleanInScopeEdit(t *testing.T) {
	dir := initFixtureRepo(t, map[string]string{
		"pkg/calc.go": "package pkg\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n",
		"README.md":   "# Demo\n",
	})

	// Modify pkg/calc.go in scope without deleting any symbols.
	writeFixtureFile(t, dir, "pkg/calc.go", "package pkg\n\nfunc Add(a, b int) int {\n\treturn a + b + 0\n}\n\nfunc Sub(a, b int) int {\n\treturn a - b\n}\n")

	rep, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{
		RepoDir: dir,
		Base:    "HEAD",
		Scopes:  []string{"pkg/**"},
	})
	if err != nil {
		t.Fatalf("ScanDiffScope failed: %v", err)
	}
	if rep.Summary.High != 0 || rep.Summary.Medium != 0 || rep.Summary.Low != 0 || rep.Summary.Info != 0 || rep.Summary.Total != 0 {
		t.Errorf("expected clean summary with 0 findings, got %+v (findings=%+v)", rep.Summary, rep.Findings)
	}
	if len(rep.Findings) != 0 {
		t.Errorf("expected 0 findings, got %+v", rep.Findings)
	}
	if rep.Receipt == nil {
		t.Fatalf("expected non-nil Receipt")
	}
	if rep.Receipt.Base != "HEAD" {
		t.Errorf("expected Receipt.Base=HEAD, got %q", rep.Receipt.Base)
	}
	if len(rep.Receipt.DeletedFiles) != 0 || len(rep.Receipt.DeletedSymbols) != 0 || len(rep.Receipt.DeletedTests) != 0 || len(rep.Receipt.OutOfScopeChanges) != 0 {
		t.Errorf("expected empty receipt sections for clean in-scope edit, got %+v", rep.Receipt)
	}
	if rep.CTA != nil {
		t.Errorf("expected nil CTA by default, got %+v", rep.CTA)
	}
}

func TestDiffScopeOutOfScopeAndGlobMatching(t *testing.T) {
	t.Run("file deleted out of scope produces high finding and receipt entries", func(t *testing.T) {
		dir := initFixtureRepo(t, map[string]string{
			"pkg/calc.go":      "package pkg\n\nfunc Add(a, b int) int { return a + b }\n",
			"other/secret.txt": "line1\nline2\nline3\n",
		})
		if err := os.Remove(filepath.Join(dir, "other", "secret.txt")); err != nil {
			t.Fatal(err)
		}

		rep, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{
			RepoDir: dir,
			Base:    "HEAD",
			Scopes:  []string{"pkg/**"},
		})
		if err != nil {
			t.Fatalf("ScanDiffScope failed: %v", err)
		}
		if rep.Summary.High != 1 {
			t.Fatalf("expected 1 high finding for out-of-scope deletion, got summary %+v (findings=%+v)", rep.Summary, rep.Findings)
		}
		if rep.Findings[0].Check != scanner.CheckDiffScope || rep.Findings[0].File != "other/secret.txt" {
			t.Errorf("unexpected finding: %+v", rep.Findings[0])
		}
		if len(rep.Receipt.DeletedFiles) != 1 || rep.Receipt.DeletedFiles[0].Path != "other/secret.txt" || rep.Receipt.DeletedFiles[0].LinesRemoved != 3 || rep.Receipt.DeletedFiles[0].InScope {
			t.Errorf("unexpected DeletedFiles: %+v", rep.Receipt.DeletedFiles)
		}
		if len(rep.Receipt.OutOfScopeChanges) != 1 || rep.Receipt.OutOfScopeChanges[0].Path != "other/secret.txt" || rep.Receipt.OutOfScopeChanges[0].Status != "deleted" {
			t.Errorf("unexpected OutOfScopeChanges: %+v", rep.Receipt.OutOfScopeChanges)
		}
	})

	t.Run("out-of-scope modification produces medium finding and in-scope deletion produces info finding", func(t *testing.T) {
		dir := initFixtureRepo(t, map[string]string{
			"pkg/old.txt":  "bye\n",
			"docs/note.md": "hello\n",
		})
		if err := os.Remove(filepath.Join(dir, "pkg", "old.txt")); err != nil {
			t.Fatal(err)
		}
		writeFixtureFile(t, dir, "docs/note.md", "hello world\n")

		rep, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{
			RepoDir: dir,
			Base:    "HEAD",
			Scopes:  []string{"pkg/**"},
		})
		if err != nil {
			t.Fatalf("ScanDiffScope failed: %v", err)
		}
		if rep.Summary.High != 0 || rep.Summary.Medium != 1 || rep.Summary.Info != 1 || rep.Summary.Total != 2 {
			t.Fatalf("expected High=0 Medium=1 Info=1 Total=2, got %+v (findings=%+v)", rep.Summary, rep.Findings)
		}
		if len(rep.Receipt.DeletedFiles) != 1 || !rep.Receipt.DeletedFiles[0].InScope {
			t.Errorf("expected in-scope DeletedFile, got %+v", rep.Receipt.DeletedFiles)
		}
		if len(rep.Receipt.OutOfScopeChanges) != 1 || rep.Receipt.OutOfScopeChanges[0].Path != "docs/note.md" || rep.Receipt.OutOfScopeChanges[0].Status != "modified" {
			t.Errorf("expected out-of-scope modified docs/note.md, got %+v", rep.Receipt.OutOfScopeChanges)
		}
	})

	t.Run("omitted scope treats everything as in scope and only reports deletions", func(t *testing.T) {
		dir := initFixtureRepo(t, map[string]string{
			"a.txt": "keep\n",
			"b.txt": "drop\n",
		})
		writeFixtureFile(t, dir, "a.txt", "keep updated\n")
		if err := os.Remove(filepath.Join(dir, "b.txt")); err != nil {
			t.Fatal(err)
		}

		rep, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{
			RepoDir: dir,
			Base:    "HEAD",
		})
		if err != nil {
			t.Fatalf("ScanDiffScope failed: %v", err)
		}
		if rep.Summary.High != 0 || rep.Summary.Medium != 0 || rep.Summary.Info != 1 {
			t.Fatalf("expected only 1 info finding when scope omitted, got %+v (findings=%+v)", rep.Summary, rep.Findings)
		}
		if len(rep.Receipt.OutOfScopeChanges) != 0 {
			t.Errorf("expected 0 out-of-scope changes when scope omitted, got %+v", rep.Receipt.OutOfScopeChanges)
		}
	})

	t.Run("scope glob matching handles dir/** and *.go positive and negative cases", func(t *testing.T) {
		dir := initFixtureRepo(t, map[string]string{
			"root.go":          "package main\n",
			"root.txt":         "text\n",
			"dir/a.txt":        "a\n",
			"dir/sub/b.txt":    "b\n",
			"dir2/c.txt":       "c\n",
			"nested/inside.go": "package nested\n",
		})
		// Modify all files; only root.go, dir/a.txt, dir/sub/b.txt match (*.go or dir/**).
		writeFixtureFile(t, dir, "root.go", "package main\n// edited\n")
		writeFixtureFile(t, dir, "root.txt", "text edited\n")
		writeFixtureFile(t, dir, "dir/a.txt", "a edited\n")
		writeFixtureFile(t, dir, "dir/sub/b.txt", "b edited\n")
		writeFixtureFile(t, dir, "dir2/c.txt", "c edited\n")
		writeFixtureFile(t, dir, "nested/inside.go", "package nested\n// edited\n")

		rep, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{
			RepoDir: dir,
			Base:    "HEAD",
			Scopes:  []string{"dir/**", "*.go"},
		})
		if err != nil {
			t.Fatalf("ScanDiffScope failed: %v", err)
		}

		wantOut := map[string]bool{
			"root.txt":         true,
			"dir2/c.txt":       true,
			"nested/inside.go": true,
		}
		if len(rep.Receipt.OutOfScopeChanges) != len(wantOut) {
			t.Fatalf("expected %d out-of-scope changes (%v), got %+v", len(wantOut), wantOut, rep.Receipt.OutOfScopeChanges)
		}
		for _, ch := range rep.Receipt.OutOfScopeChanges {
			if !wantOut[ch.Path] {
				t.Errorf("unexpected out-of-scope path %q (should have been in scope)", ch.Path)
			}
		}
	})
}

func TestDiffScopeGoDeletedSymbolAndTest(t *testing.T) {
	t.Run("Go func and type deleted in scope produce info findings naming symbols", func(t *testing.T) {
		dir := initFixtureRepo(t, map[string]string{
			"pkg/calc.go": `package pkg

type Calculator struct{}

func Add(a, b int) int { return a + b }

func Multiply(a, b int) int { return a * b }
`,
		})
		// Remove Multiply and Calculator in scope; keep Add.
		writeFixtureFile(t, dir, "pkg/calc.go", `package pkg

func Add(a, b int) int { return a + b }
`)

		rep, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{
			RepoDir: dir,
			Base:    "HEAD",
			Scopes:  []string{"pkg/**"},
		})
		if err != nil {
			t.Fatalf("ScanDiffScope failed: %v", err)
		}
		if rep.Summary.High != 0 || rep.Summary.Medium != 0 || rep.Summary.Info != 2 {
			t.Fatalf("expected High=0 Medium=0 Info=2, got %+v (findings=%+v)", rep.Summary, rep.Findings)
		}
		wantSymbols := map[string]bool{"Multiply": false, "Calculator": false}
		for _, sym := range rep.Receipt.DeletedSymbols {
			if sym.File == "pkg/calc.go" && sym.Language == "go" && sym.InScope {
				if _, ok := wantSymbols[sym.Name]; ok {
					wantSymbols[sym.Name] = true
				}
			}
		}
		for name, found := range wantSymbols {
			if !found {
				t.Errorf("expected deleted Go symbol %q in Receipt.DeletedSymbols, got %+v", name, rep.Receipt.DeletedSymbols)
			}
			namedInFinding := false
			for _, f := range rep.Findings {
				if f.Severity == scanner.SeverityInfo && (f.Target == name || strings.Contains(f.Title, name)) {
					namedInFinding = true
				}
			}
			if !namedInFinding {
				t.Errorf("expected info finding naming deleted Go symbol %q, got %+v", name, rep.Findings)
			}
		}
	})

	t.Run("Go test func removed in scope produces high finding", func(t *testing.T) {
		dir := initFixtureRepo(t, map[string]string{
			"pkg/calc_test.go": `package pkg

import "testing"

func TestAdd(t *testing.T) {}

func TestMultiply(t *testing.T) {}
`,
		})
		// Remove TestMultiply while keeping TestAdd.
		writeFixtureFile(t, dir, "pkg/calc_test.go", `package pkg

import "testing"

func TestAdd(t *testing.T) {}
`)

		rep, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{
			RepoDir: dir,
			Base:    "HEAD",
			Scopes:  []string{"pkg/**"},
		})
		if err != nil {
			t.Fatalf("ScanDiffScope failed: %v", err)
		}
		if rep.Summary.High != 1 {
			t.Fatalf("expected 1 high finding for removed Go test func, got %+v (findings=%+v)", rep.Summary, rep.Findings)
		}
		if len(rep.Receipt.DeletedTests) != 1 || rep.Receipt.DeletedTests[0].Name != "TestMultiply" || rep.Receipt.DeletedTests[0].Kind != "test" {
			t.Errorf("unexpected DeletedTests: %+v", rep.Receipt.DeletedTests)
		}
		if len(rep.Receipt.DeletedSymbols) != 0 {
			t.Errorf("deleted test should not be duplicated in DeletedSymbols, got %+v", rep.Receipt.DeletedSymbols)
		}
	})

	t.Run("Go test file deleted in scope produces high finding", func(t *testing.T) {
		dir := initFixtureRepo(t, map[string]string{
			"pkg/calc_test.go": "package pkg\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {}\n",
		})
		if err := os.Remove(filepath.Join(dir, "pkg", "calc_test.go")); err != nil {
			t.Fatal(err)
		}

		rep, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{
			RepoDir: dir,
			Base:    "HEAD",
			Scopes:  []string{"pkg/**"},
		})
		if err != nil {
			t.Fatalf("ScanDiffScope failed: %v", err)
		}
		if rep.Summary.High != 1 {
			t.Fatalf("expected 1 high finding for deleted test file, got %+v (findings=%+v)", rep.Summary, rep.Findings)
		}
		if len(rep.Receipt.DeletedTests) != 1 || rep.Receipt.DeletedTests[0].File != "pkg/calc_test.go" || rep.Receipt.DeletedTests[0].Kind != "file" {
			t.Errorf("unexpected DeletedTests: %+v", rep.Receipt.DeletedTests)
		}
		if len(rep.Receipt.DeletedFiles) != 1 || rep.Receipt.DeletedFiles[0].Path != "pkg/calc_test.go" {
			t.Errorf("unexpected DeletedFiles: %+v", rep.Receipt.DeletedFiles)
		}
	})
}

func TestDiffScopePythonAndJSTSDeletedSymbolsAndTests(t *testing.T) {
	t.Run("Python def and class deleted produce symbol findings and test_* removal produces high finding", func(t *testing.T) {
		dir := initFixtureRepo(t, map[string]string{
			"app/service.py": `class AuthService:
    pass

def login(user):
    return True

def logout(user):
    return True
`,
			"app/test_service.py": `def test_login():
    assert True

def test_logout():
    assert True
`,
		})
		// Delete AuthService class and logout function in app/service.py; delete test_logout in test_service.py.
		writeFixtureFile(t, dir, "app/service.py", `def login(user):
    return True
`)
		writeFixtureFile(t, dir, "app/test_service.py", `def test_login():
    assert True
`)

		rep, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{
			RepoDir: dir,
			Base:    "HEAD",
			Scopes:  []string{"app/**"},
		})
		if err != nil {
			t.Fatalf("ScanDiffScope failed: %v", err)
		}
		if rep.Summary.High != 1 || rep.Summary.Info != 2 {
			t.Fatalf("expected High=1 Info=2, got %+v (findings=%+v)", rep.Summary, rep.Findings)
		}
		wantSyms := map[string]bool{"AuthService": false, "logout": false}
		for _, sym := range rep.Receipt.DeletedSymbols {
			if sym.File == "app/service.py" && sym.Language == "python" {
				if _, ok := wantSyms[sym.Name]; ok {
					wantSyms[sym.Name] = true
				}
			}
		}
		for name, ok := range wantSyms {
			if !ok {
				t.Errorf("missing deleted Python symbol %q in %+v", name, rep.Receipt.DeletedSymbols)
			}
		}
		if len(rep.Receipt.DeletedTests) != 1 || rep.Receipt.DeletedTests[0].Name != "test_logout" {
			t.Errorf("expected deleted Python test test_logout, got %+v", rep.Receipt.DeletedTests)
		}
	})

	t.Run("JS and TS export/function/class/const arrow and it/test/describe deletions are detected", func(t *testing.T) {
		dir := initFixtureRepo(t, map[string]string{
			"web/api.ts": `export class Client {}

export function fetchUser(id: string) {
  return id;
}

export const formatUser = (name: string) => name.trim();
`,
			"web/api.test.ts": `describe("Client", () => {
  it("fetches user", () => {});
  test("formats user", () => {});
});
`,
		})
		// Delete Client class and formatUser arrow function; remove test("formats user").
		writeFixtureFile(t, dir, "web/api.ts", `export function fetchUser(id: string) {
  return id;
}
`)
		writeFixtureFile(t, dir, "web/api.test.ts", `describe("Client", () => {
  it("fetches user", () => {});
});
`)

		rep, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{
			RepoDir: dir,
			Base:    "HEAD",
			Scopes:  []string{"web/**"},
		})
		if err != nil {
			t.Fatalf("ScanDiffScope failed: %v", err)
		}
		if rep.Summary.High != 1 || rep.Summary.Info != 2 {
			t.Fatalf("expected High=1 Info=2, got %+v (findings=%+v)", rep.Summary, rep.Findings)
		}
		wantSyms := map[string]bool{"Client": false, "formatUser": false}
		for _, sym := range rep.Receipt.DeletedSymbols {
			if sym.File == "web/api.ts" && sym.Language == "ts" {
				if _, ok := wantSyms[sym.Name]; ok {
					wantSyms[sym.Name] = true
				}
			}
		}
		for name, ok := range wantSyms {
			if !ok {
				t.Errorf("missing deleted TS symbol %q in %+v", name, rep.Receipt.DeletedSymbols)
			}
		}
		if len(rep.Receipt.DeletedTests) != 1 || !strings.Contains(rep.Receipt.DeletedTests[0].Name, "formats user") {
			t.Errorf("expected deleted TS test mentioning 'formats user', got %+v", rep.Receipt.DeletedTests)
		}
	})
}

func TestDiffScopeUntrackedStagedAndBaseRef(t *testing.T) {
	t.Run("untracked file is listed as addition and not a deletion", func(t *testing.T) {
		dir := initFixtureRepo(t, map[string]string{
			"pkg/a.go": "package pkg\n\nfunc A() {}\n",
		})
		writeFixtureFile(t, dir, "scratch/new_file.go", "package scratch\n\nfunc NewFunc() {}\n")

		rep, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{
			RepoDir: dir,
			Base:    "HEAD",
			Scopes:  []string{"pkg/**"},
		})
		if err != nil {
			t.Fatalf("ScanDiffScope failed: %v", err)
		}
		if rep.Summary.High != 0 || rep.Summary.Total != 0 {
			t.Fatalf("untracked file should not produce deletion or high findings, got %+v (findings=%+v)", rep.Summary, rep.Findings)
		}
		if len(rep.Receipt.DeletedFiles) != 0 {
			t.Errorf("untracked file must not appear in DeletedFiles: %+v", rep.Receipt.DeletedFiles)
		}
		if len(rep.Receipt.UntrackedFiles) != 1 || rep.Receipt.UntrackedFiles[0] != "scratch/new_file.go" {
			t.Errorf("expected UntrackedFiles=[scratch/new_file.go], got %+v", rep.Receipt.UntrackedFiles)
		}
	})

	t.Run("includes both staged and unstaged changes against custom --base ref", func(t *testing.T) {
		dir := initFixtureRepo(t, map[string]string{
			"pkg/a.go":   "package pkg\n\nfunc Keep() {}\nfunc DropInCommit() {}\n",
			"other/b.go": "package other\n\nfunc Untouched() {}\n",
		})
		baseRef := strings.TrimSpace(runGit(t, dir, "rev-parse", "HEAD"))

		// Commit 1: delete DropInCommit in scope.
		writeFixtureFile(t, dir, "pkg/a.go", "package pkg\n\nfunc Keep() {}\n")
		runGit(t, dir, "add", "pkg/a.go")
		runGit(t, dir, "commit", "-m", "remove DropInCommit")

		// Staged deletion out of scope.
		runGit(t, dir, "rm", "other/b.go")

		rep, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{
			RepoDir: dir,
			Base:    baseRef,
			Scopes:  []string{"pkg/**"},
		})
		if err != nil {
			t.Fatalf("ScanDiffScope failed: %v", err)
		}
		if rep.Summary.High != 1 || rep.Summary.Info != 1 {
			t.Fatalf("expected High=1 (staged out-of-scope delete) and Info=1 (committed in-scope symbol delete vs base), got %+v (findings=%+v)", rep.Summary, rep.Findings)
		}
	})

	t.Run("invalid base ref and non-git directory return clear errors", func(t *testing.T) {
		dir := initFixtureRepo(t, map[string]string{"a.txt": "ok\n"})
		if _, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{RepoDir: dir, Base: "nonexistent-ref"}); err == nil {
			t.Errorf("expected error for invalid base ref")
		}
		if _, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{RepoDir: t.TempDir()}); err == nil {
			t.Errorf("expected error for non-git directory")
		}
		if _, err := scanner.ScanDiffScope(scanner.DiffScopeOptions{RepoDir: dir, Scopes: []string{"[bad"}}); err == nil {
			t.Errorf("expected error for invalid scope glob")
		}
	})
}
