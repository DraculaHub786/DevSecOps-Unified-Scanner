package orchestrator

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"time"
)

// Severity levels
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
)

// Categories
const (
	CategorySAST       = "sast"
	CategorySCA        = "sca"
	CategorySecret     = "secret"
	CategoryIaC        = "iac"
	CategoryDAST       = "dast"
	CategoryResilience = "resilience"
)

// Fix kinds
const (
	FixKindDependencyBump = "dependency-bump"
	FixKindCodePatch      = "code-patch"
	FixKindConfigPatch    = "config-patch"
	FixKindManualAction   = "manual-action"
)

// Engine provenance
const (
	EngineExternal = "external" // real tool ran (e.g., semgrep, gitleaks, trivy CLI)
	EngineEmbedded = "embedded" // built-in lite fallback engine ran
	EngineNative   = "native"   // first-party engine by design (e.g., resilience, threat modeling)
)

// Finding represents a unified normalized security flaw across all scanners.
type Finding struct {
	ID                string    `json:"id"`
	Source            string    `json:"source"`
	Engine            string    `json:"engine"` // "external" | "embedded"
	Category          string    `json:"category"`
	Rule              string    `json:"rule"`
	Severity          string    `json:"severity"`
	CWE               string    `json:"cwe,omitempty"`
	CVE               string    `json:"cve,omitempty"`
	Package           string    `json:"package,omitempty"` // name@version for SCA
	CVSS              float64   `json:"cvss,omitempty"`
	EPSS              float64   `json:"epss,omitempty"` // 0.0–1.0 exploit probability (FIRST EPSS)
	KEV               bool      `json:"kev,omitempty"`  // true if listed in CISA Known Exploited Vulnerabilities
	File              string    `json:"file"`
	LineStart         int       `json:"line_start"`
	LineEnd           int       `json:"line_end"`
	Message           string    `json:"message"`
	Snippet           string    `json:"snippet,omitempty"`
	OWASP             string    `json:"owasp,omitempty"`
	Reachable         *bool     `json:"reachable,omitempty"`
	ReachabilityLevel string    `json:"reachability_level,omitempty"` // "proven" | "imported" | "unimported" | "unknown"
	Exposed           *bool     `json:"exposed,omitempty"`
	RiskScore         float64   `json:"risk_score"`
	License           string    `json:"license,omitempty"`
	FixSuggestion     *Fix      `json:"fix_suggestion,omitempty"`
	FirstSeen         time.Time `json:"first_seen"`
	Fingerprint       string    `json:"fingerprint"`
	Sources           []string  `json:"sources,omitempty"`
}

// Fix describes an automated or guided remediation proposal.
type Fix struct {
	Kind        string `json:"kind"`
	Description string `json:"description"`
	Diff        string `json:"diff,omitempty"`
	Confidence  string `json:"confidence"` // high | medium | low
}

// GenerateID produces a deterministic identifier from source, rule, file, and line.
func GenerateID(source, rule, file string, line int) string {
	raw := fmt.Sprintf("%s:%s:%s:%d", strings.ToLower(source), strings.ToLower(rule), file, line)
	hash := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("SENT-%x", hash[:6])
}

// GenerateFingerprint produces a stable fingerprint for tracking across scans even if lines shift slightly.
func GenerateFingerprint(category, rule, file, snippet string) string {
	raw := fmt.Sprintf("%s:%s:%s:%s", category, rule, file, strings.TrimSpace(snippet))
	hash := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%x", hash[:12])
}

// SeverityRank converts severity to numeric rank for sorting/filtering.
func SeverityRank(sev string) int {
	switch strings.ToLower(sev) {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// RedactSecret masks a sensitive secret value for safe reporting.
func RedactSecret(secret string) string {
	if len(secret) <= 6 {
		h := sha256.Sum256([]byte(secret))
		return fmt.Sprintf("sha256:%x", h[:4])
	}
	prefix := secret[:3]
	suffix := secret[len(secret)-3:]
	return fmt.Sprintf("%s%s%s", prefix, strings.Repeat("*", len(secret)-6), suffix)
}

// CarryForwardFirstSeen keeps the original detection timestamp for findings that were
// already present in the previous scan. Without it every finding is "first seen now"
// on every run, which makes report diffing useless (R-7).
func CarryForwardFirstSeen(current, prior []Finding) {
	if len(current) == 0 || len(prior) == 0 {
		return
	}
	byFingerprint := make(map[string]time.Time, len(prior))
	byID := make(map[string]time.Time, len(prior))
	for i := range prior {
		p := &prior[i]
		if p.FirstSeen.IsZero() {
			continue
		}
		if p.Fingerprint != "" {
			if _, exists := byFingerprint[p.Fingerprint]; !exists {
				byFingerprint[p.Fingerprint] = p.FirstSeen
			}
		}
		if p.ID != "" {
			if _, exists := byID[p.ID]; !exists {
				byID[p.ID] = p.FirstSeen
			}
		}
	}
	for i := range current {
		c := &current[i]
		if ts, ok := byFingerprint[c.Fingerprint]; ok {
			c.FirstSeen = ts
			continue
		}
		if ts, ok := byID[c.ID]; ok {
			c.FirstSeen = ts
		}
	}
}
