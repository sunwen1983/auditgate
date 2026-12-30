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
)

func (s Severity) Rank() int {
	switch s {
	case SeverityHigh:
		return 0
	case SeverityMedium:
		return 1
	case SeverityLow:
		return 2
	default:
		return 3
	}
}

type CheckID string

const (
	CheckDestructive         CheckID = "destructive-action"
	CheckNetworkEgress       CheckID = "network-egress"
	CheckSecretExposure      CheckID = "secret-exposure"
	CheckOverPrivilege       CheckID = "over-privilege"
	CheckUnpinnedSupplyChain CheckID = "unpinned-supply-chain"
	CheckPromptInjection     CheckID = "prompt-injection"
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
	Total  int `json:"total"`
}

type CTA struct {
	Message      string `json:"message"`
	MCPGateURL   string `json:"mcpgate_url"`
	ProofGateURL string `json:"proofgate_url"`
}

type Report struct {
	Target       string    `json:"target"`
	FilesScanned []string  `json:"files_scanned"`
	Summary      Summary   `json:"summary"`
	Findings     []Finding `json:"findings"`
	CTA          *CTA      `json:"cta,omitempty"`
}

// DefaultCTA returns the opt-in remediation CTA block.
func DefaultCTA() *CTA {
	return &CTA{
		Message:      CTAMessage,
		MCPGateURL:   MCPGateURL,
		ProofGateURL: ProofGateURL,
	}
}
