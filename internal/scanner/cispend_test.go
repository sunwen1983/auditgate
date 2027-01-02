package scanner_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sunwen1983/auditgate/internal/scanner"
)

func scanWorkflowYAML(t *testing.T, content string) scanner.Report {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ci.yml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := scanner.Scan(p)
	if err != nil {
		t.Fatalf("Scan workflow failed: %v", err)
	}
	return rep
}

const wantBudgetHardStop = "GitHub Settings → Billing → Budgets and alerts → New budget (Product: Actions) with 'Stop usage when budget limit is reached'"

func TestCISpendRiskFixturesAndRegistration(t *testing.T) {
	t.Run("ci-spend-risk is registered in AllChecks as the 9th check", func(t *testing.T) {
		checks := scanner.AllChecks()
		if len(checks) != 9 {
			t.Fatalf("expected 9 registered checks, got %d: %v", len(checks), checks)
		}
		found := false
		for _, c := range checks {
			if c == scanner.CheckCISpendRisk {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected %q in AllChecks(), got %v", scanner.CheckCISpendRisk, checks)
		}
	})

	t.Run("risky workflow directory reports push/no-concurrency medium, escalated macOS high, missing timeout low", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "workflows_risky"))
		if err != nil {
			t.Fatalf("Scan(workflows_risky) failed: %v", err)
		}
		if len(rep.FilesScanned) != 1 {
			t.Fatalf("expected 1 workflow file scanned, got %d: %v", len(rep.FilesScanned), rep.FilesScanned)
		}

		got := findingsByCheck(rep.Findings, scanner.CheckCISpendRisk)
		if len(got) != 3 {
			t.Fatalf("expected 3 ci-spend-risk findings (1 high macOS escalated, 1 medium push/concurrency, 1 low timeout), got %d: %+v", len(got), got)
		}

		var highCount, medCount, lowCount int
		for _, f := range got {
			switch f.Severity {
			case scanner.SeverityHigh:
				highCount++
				if !strings.Contains(strings.ToLower(f.Evidence), "macos") {
					t.Errorf("expected high finding evidence to be macOS line, got %q", f.Evidence)
				}
			case scanner.SeverityMedium:
				medCount++
				if !strings.Contains(strings.ToLower(f.Evidence), "push") {
					t.Errorf("expected medium finding evidence to be push line, got %q", f.Evidence)
				}
			case scanner.SeverityLow:
				lowCount++
				if f.Evidence == "" {
					t.Errorf("expected non-empty evidence on low timeout finding: %+v", f)
				}
			}
			if f.Evidence != strings.TrimSpace(f.Evidence) {
				t.Errorf("expected trimmed evidence, got %q", f.Evidence)
			}
			if f.Line <= 0 {
				t.Errorf("expected positive line number for %+v", f)
			}
			if !strings.Contains(f.Fix, wantBudgetHardStop) {
				t.Errorf("expected fix to include budget hard-stop instruction, got %q", f.Fix)
			}
		}

		if highCount != 1 || medCount != 1 || lowCount != 1 {
			t.Errorf("expected 1 high, 1 medium, 1 low; got high=%d medium=%d low=%d (%+v)", highCount, medCount, lowCount, got)
		}
	})

	t.Run("clean workflow directory reports zero ci-spend-risk findings", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "workflows_clean"))
		if err != nil {
			t.Fatalf("Scan(workflows_clean) failed: %v", err)
		}
		if len(rep.FilesScanned) != 1 {
			t.Fatalf("expected 1 workflow file scanned, got %d: %v", len(rep.FilesScanned), rep.FilesScanned)
		}
		if got := findingsByCheck(rep.Findings, scanner.CheckCISpendRisk); len(got) != 0 {
			t.Fatalf("expected 0 ci-spend-risk findings for clean workflow, got %+v", got)
		}
		if rep.Summary.Total != 0 {
			t.Fatalf("expected Total=0 for clean workflow, got %+v", rep.Summary)
		}
	})

	t.Run("single workflow file scan works directly", func(t *testing.T) {
		rep, err := scanner.Scan(fixturePath(t, "workflows_risky/.github/workflows/ci.yml"))
		if err != nil {
			t.Fatalf("Scan(single workflow file) failed: %v", err)
		}
		if len(rep.FilesScanned) != 1 {
			t.Fatalf("expected 1 file scanned, got %d", len(rep.FilesScanned))
		}
		if rep.Summary.High != 1 || rep.Summary.Total != 3 {
			t.Fatalf("expected High=1 Total=3 on single risky workflow file, got %+v", rep.Summary)
		}
	})
}

func TestCISpendRiskLargerRunnersAndEscalation(t *testing.T) {
	t.Run("larger runner labels flag medium without false positives on standard runners", func(t *testing.T) {
		yml := `name: Build
on:
  pull_request:

jobs:
  std-linux:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo ok
  std-win:
    runs-on: windows-latest
    timeout-minutes: 10
    steps:
      - run: echo ok
  large-runner:
    runs-on: ubuntu-22.04-large
    timeout-minutes: 10
    steps:
      - run: echo ok
  xlarge-runner:
    runs-on: ubuntu-24.04-xlarge
    timeout-minutes: 10
    steps:
      - run: echo ok
  cores-runner:
    runs-on: ubuntu-22.04-16-cores
    timeout-minutes: 10
    steps:
      - run: echo ok
  core-prefix-runner:
    runs-on: linux-16-core-64gb
    timeout-minutes: 10
    steps:
      - run: echo ok
`
		rep := scanWorkflowYAML(t, yml)
		got := findingsByCheck(rep.Findings, scanner.CheckCISpendRisk)
		if len(got) != 4 {
			t.Fatalf("expected 4 larger-runner findings, got %d: %+v", len(got), got)
		}
		wantEvidences := []string{
			"runs-on: ubuntu-22.04-large",
			"runs-on: ubuntu-24.04-xlarge",
			"runs-on: ubuntu-22.04-16-cores",
			"runs-on: linux-16-core-64gb",
		}
		seen := make(map[string]bool)
		for _, f := range got {
			if f.Severity != scanner.SeverityMedium {
				t.Errorf("expected medium severity for larger runner, got %q (%+v)", f.Severity, f)
			}
			if !strings.HasSuffix(f.Fix, "without a budget, Actions spending is unlimited by default.") {
				t.Errorf("expected fix to end with budget hard-stop instruction, got %q", f.Fix)
			}
			seen[f.Evidence] = true
		}
		for _, want := range wantEvidences {
			if !seen[want] {
				t.Errorf("missing expected larger-runner evidence %q in %+v", want, got)
			}
		}
	})

	t.Run("macOS stays medium without push or when cancel-in-progress is true", func(t *testing.T) {
		noPush := `name: PR Mac
on:
  pull_request:
jobs:
  mac:
    runs-on: macos-14
    timeout-minutes: 15
    steps:
      - run: echo ok
`
		rep := scanWorkflowYAML(t, noPush)
		got := findingsByCheck(rep.Findings, scanner.CheckCISpendRisk)
		if len(got) != 1 || got[0].Severity != scanner.SeverityMedium {
			t.Fatalf("expected 1 medium macOS finding without push, got %+v", got)
		}

		withCancel := `name: Push Mac Cancelled
on:
  push:
concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: true
jobs:
  mac:
    runs-on: macos-14
    timeout-minutes: 15
    steps:
      - run: echo ok
`
		rep = scanWorkflowYAML(t, withCancel)
		got = findingsByCheck(rep.Findings, scanner.CheckCISpendRisk)
		if len(got) != 1 || got[0].Severity != scanner.SeverityMedium {
			t.Fatalf("expected 1 medium macOS finding when cancel-in-progress is true, got %+v", got)
		}
	})

	t.Run("cancel-in-progress false does not prevent push finding or macOS high escalation", func(t *testing.T) {
		yml := `name: Push Mac Not Cancelled
on:
  push:
concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: false
jobs:
  mac:
    runs-on: macos-14-xlarge
    timeout-minutes: 15
    steps:
      - run: echo ok
`
		rep := scanWorkflowYAML(t, yml)
		got := findingsByCheck(rep.Findings, scanner.CheckCISpendRisk)
		// Expect: 1 high (macOS escalated), 1 medium (push without cancel-in-progress), 1 medium (xlarge larger runner)
		if len(got) != 3 {
			t.Fatalf("expected 3 findings (1 high macOS, 1 medium push, 1 medium xlarge), got %d: %+v", len(got), got)
		}
		if rep.Summary.High != 1 || rep.Summary.Medium != 2 {
			t.Fatalf("expected High=1 Medium=2, got %+v", rep.Summary)
		}
	})
}

func TestCISpendRiskScheduleCron(t *testing.T) {
	t.Run("sub-daily crons flag medium with trimmed evidence and budget hard-stop fix", func(t *testing.T) {
		yml := `name: Frequent Cron
on:
  schedule:
    - cron: '*/5 * * * *'
    - cron: "0 * * * *"
    - cron: '0 */2 * * *'
    - cron: '0 0,12 * * *'
    - cron: '*/15 9 * * *'
    - cron: '0 9-17 * * 1-5'
jobs:
  ping:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo ok
`
		rep := scanWorkflowYAML(t, yml)
		got := findingsByCheck(rep.Findings, scanner.CheckCISpendRisk)
		if len(got) != 6 {
			t.Fatalf("expected 6 sub-daily schedule findings, got %d: %+v", len(got), got)
		}
		for _, f := range got {
			if f.Severity != scanner.SeverityMedium {
				t.Errorf("expected medium severity for frequent cron, got %q (%+v)", f.Severity, f)
			}
			if !strings.HasPrefix(f.Evidence, "- cron:") {
				t.Errorf("expected trimmed cron line as evidence, got %q", f.Evidence)
			}
			if !strings.Contains(f.Fix, wantBudgetHardStop) {
				t.Errorf("expected fix to include budget hard-stop instruction, got %q", f.Fix)
			}
		}
	})

	t.Run("daily, weekly, and monthly crons do not flag", func(t *testing.T) {
		yml := `name: Nightly
on:
  schedule:
    - cron: '0 2 * * *'
    - cron: '30 4 * * 1'
    - cron: '0 0 1 * *'
    - cron: '0 0 * * 1,4'
jobs:
  nightly:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo ok
`
		rep := scanWorkflowYAML(t, yml)
		got := findingsByCheck(rep.Findings, scanner.CheckCISpendRisk)
		if len(got) != 0 {
			t.Fatalf("expected 0 findings for daily/weekly/monthly crons, got %+v", got)
		}
	})
}

func TestCISpendRiskEdgeCasesAndDiscovery(t *testing.T) {
	t.Run("inline push forms and same-indent YAML sequences are detected", func(t *testing.T) {
		cases := []struct {
			name string
			yml  string
			want int
		}{
			{
				name: "scalar on: push",
				yml:  "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - run: echo ok\n",
				want: 1,
			},
			{
				name: "flow list on: [pull_request, push]",
				yml:  "on: [pull_request, push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - run: echo ok\n",
				want: 1,
			},
			{
				name: "same-indent sequence under on:",
				yml:  "on:\n- push\n- pull_request\njobs:\n  t:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - run: echo ok\n",
				want: 1,
			},
			{
				name: "same-indent sequence under schedule:",
				yml:  "on:\n  schedule:\n  - cron: '*/10 * * * *'\njobs:\n  t:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - run: echo ok\n",
				want: 1,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rep := scanWorkflowYAML(t, tc.yml)
				got := findingsByCheck(rep.Findings, scanner.CheckCISpendRisk)
				if len(got) != tc.want {
					t.Fatalf("%s: expected %d finding(s), got %d: %+v", tc.name, tc.want, len(got), got)
				}
			})
		}
	})

	t.Run("comments neither trigger nor suppress findings, and multiple jobs emit one timeout finding", func(t *testing.T) {
		yml := `name: Comments Test
on:
  pull_request:
  # push:
  # schedule:
  #   - cron: '*/5 * * * *'

jobs:
  job1:
    runs-on: ubuntu-latest # not macos
    # timeout-minutes: 15
    steps:
      - run: git push origin main
  job2:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`
		rep := scanWorkflowYAML(t, yml)
		got := findingsByCheck(rep.Findings, scanner.CheckCISpendRisk)
		if len(got) != 1 {
			t.Fatalf("expected exactly 1 finding (one file-level missing timeout-minutes), got %d: %+v", len(got), got)
		}
		if got[0].Severity != scanner.SeverityLow {
			t.Errorf("expected low severity for missing timeout-minutes, got %q", got[0].Severity)
		}
	})

	t.Run("directory discovery finds .yaml workflows under .github/workflows and ignores unrelated YAML", func(t *testing.T) {
		dir := t.TempDir()
		wfDir := filepath.Join(dir, ".github", "workflows")
		if err := os.MkdirAll(wfDir, 0o755); err != nil {
			t.Fatal(err)
		}
		wfPath := filepath.Join(wfDir, "deploy.yaml")
		wfContent := "on: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - run: echo ok\n"
		if err := os.WriteFile(wfPath, []byte(wfContent), 0o600); err != nil {
			t.Fatal(err)
		}
		// Unrelated YAML outside .github/workflows must be ignored during directory walk.
		otherYAML := filepath.Join(dir, "docker-compose.yml")
		if err := os.WriteFile(otherYAML, []byte("on: push\njobs:\n  x:\n    runs-on: macos-latest\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		rep, err := scanner.Scan(dir)
		if err != nil {
			t.Fatalf("Scan(dir) failed: %v", err)
		}
		if len(rep.FilesScanned) != 1 || rep.FilesScanned[0] != wfPath {
			t.Fatalf("expected only %s scanned, got %v", wfPath, rep.FilesScanned)
		}
		if rep.Summary.High != 0 || rep.Summary.Medium != 1 {
			t.Fatalf("expected High=0 Medium=1 (docker-compose.yml ignored), got %+v", rep.Summary)
		}
	})

	t.Run("unsupported file and empty directory errors mention workflow YAML", func(t *testing.T) {
		dir := t.TempDir()
		_, err := scanner.Scan(dir)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "workflow yaml") {
			t.Errorf("expected empty dir error mentioning workflow YAML, got: %v", err)
		}

		txt := filepath.Join(dir, "notes.txt")
		if err := os.WriteFile(txt, []byte("hello"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = scanner.Scan(txt)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "workflow yaml") {
			t.Errorf("expected unsupported file error mentioning workflow YAML, got: %v", err)
		}
	})

	t.Run("templated runs-on, object-list matrix, and run block scalars are handled accurately", func(t *testing.T) {
		yml := `name: Advanced Matrix
on:
  pull_request:

jobs:
  templated:
    strategy:
      matrix:
        ver: [13, 14]
        os: [ubuntu-22.04]
    runs-on: macos-${{ matrix.ver }}
    steps:
      - run: |
          cat <<'EOF'
          runs-on: macos-14-xlarge
          timeout-minutes: 15
          EOF
  templated-large:
    strategy:
      matrix:
        os: [ubuntu-22.04]
    runs-on: ${{ matrix.os }}-xlarge
    steps:
      - run: echo ok
  obj-matrix:
    strategy:
      matrix:
        target:
          - os: macos-14
            arch: arm64
    runs-on: ${{ matrix.target.os }}
    steps:
      - run: echo ok
`
		rep := scanWorkflowYAML(t, yml)
		got := findingsByCheck(rep.Findings, scanner.CheckCISpendRisk)
		// Expected:
		// 1. medium: templated job macos-${{ matrix.ver }}
		// 2. medium: templated-large job ${{ matrix.os }}-xlarge
		// 3. medium: obj-matrix job os: macos-14
		// 4. low: missing timeout-minutes (not suppressed by run: | block scalar)
		if len(got) != 4 {
			t.Fatalf("expected 4 findings (3 medium runner + 1 low timeout), got %d: %+v", len(got), got)
		}
		if rep.Summary.Medium != 3 || rep.Summary.Low != 1 {
			t.Fatalf("expected Medium=3 Low=1, got %+v (%+v)", rep.Summary, got)
		}
	})
}
