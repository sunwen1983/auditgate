package scanner

const (
	MCPGateURL   = "https://mcpgate-cloud.fly.dev"
	ProofGateURL = "https://github.com/sunwen1983/proofgate"
	CTAMessage   = "Lock these down with scoped tokens: https://mcpgate-cloud.fly.dev"
)

type Severity string

const (
	SeverityHigh   Severity = "high"
	SeverityMedium Severity = "medium"
	SeverityLow    Severity = "low"
	SeverityInfo   Severity = "info"
)

func (s Severity) Rank() int {
	switch s {
	case SeverityHigh:
		return 0
	case SeverityMedium:
		return 1
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 3
	default:
		return 4
	}
}

type CheckID string

const (
	CheckDestructive           CheckID = "destructive-action"
	CheckNetworkEgress         CheckID = "network-egress"
	CheckSecretExposure        CheckID = "secret-exposure"
	CheckOverPrivilege         CheckID = "over-privilege"
	CheckUnpinnedSupplyChain   CheckID = "unpinned-supply-chain"
	CheckPromptInjection       CheckID = "prompt-injection"
	CheckDiffScope             CheckID = "diff-scope"
	CheckKnownMaliciousPackage CheckID = "known-malicious-package"
	CheckCISpendRisk           CheckID = "ci-spend-risk"
)

// AllChecks returns every check implemented by AuditGate in canonical order.
func AllChecks() []CheckID {
	return []CheckID{
		CheckDestructive,
		CheckNetworkEgress,
		CheckSecretExposure,
		CheckOverPrivilege,
		CheckUnpinnedSupplyChain,
		CheckPromptInjection,
		CheckDiffScope,
		CheckKnownMaliciousPackage,
		CheckCISpendRisk,
	}
}

type Finding struct {
	Check    CheckID  `json:"check"`
	Severity Severity `json:"severity"`
	File     string   `json:"file"`
	Line     int      `json:"line,omitempty"`
	Target   string   `json:"target,omitempty"`
	Title    string   `json:"title"`
	Evidence string   `json:"evidence"`
	Fix      string   `json:"fix"`
}

type Summary struct {
	High   int `json:"high"`
	Medium int `json:"medium"`
	Low    int `json:"low"`
	Info   int `json:"info"`
	Total  int `json:"total"`
}

type DeletedFile struct {
	Path         string `json:"path"`
	LinesRemoved int    `json:"lines_removed"`
	InScope      bool   `json:"in_scope"`
}

type DeletedSymbol struct {
	File     string `json:"file"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Language string `json:"language"`
	InScope  bool   `json:"in_scope"`
}

type DeletedTest struct {
	File    string `json:"file"`
	Name    string `json:"name,omitempty"`
	Kind    string `json:"kind"`
	InScope bool   `json:"in_scope"`
}

type OutOfScopeChange struct {
	Path         string `json:"path"`
	Status       string `json:"status"`
	LinesAdded   int    `json:"lines_added"`
	LinesRemoved int    `json:"lines_removed"`
}

type DiffScopeReceipt struct {
	Base              string             `json:"base"`
	Scopes            []string           `json:"scopes,omitempty"`
	DeletedFiles      []DeletedFile      `json:"deleted_files"`
	DeletedSymbols    []DeletedSymbol    `json:"deleted_symbols"`
	DeletedTests      []DeletedTest      `json:"deleted_tests"`
	OutOfScopeChanges []OutOfScopeChange `json:"out_of_scope_changes"`
	UntrackedFiles    []string           `json:"untracked_files"`
}

type CTA struct {
	Message      string `json:"message"`
	MCPGateURL   string `json:"mcpgate_url"`
	ProofGateURL string `json:"proofgate_url"`
}

type Report struct {
	Target       string            `json:"target"`
	FilesScanned []string          `json:"files_scanned"`
	Summary      Summary           `json:"summary"`
	Findings     []Finding         `json:"findings"`
	Receipt      *DiffScopeReceipt `json:"receipt,omitempty"`
	CTA          *CTA              `json:"cta,omitempty"`
}

// DefaultCTA returns the opt-in remediation CTA block.
func DefaultCTA() *CTA {
	return &CTA{
		Message:      CTAMessage,
		MCPGateURL:   MCPGateURL,
		ProofGateURL: ProofGateURL,
	}
}
