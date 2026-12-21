package orchestrator

import (
	"encoding/json"
	"math/rand"
	"reflect"
	"testing"
	"time"
)

func determinismSample() []Finding {
	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return []Finding{
		{
			ID:          GenerateID("semgrep", "org-supplychain-docker-latest-tag", "Dockerfile", 1),
			Source:      "semgrep",
			Engine:      EngineExternal,
			Category:    CategoryIaC,
			Rule:        "org-supplychain-docker-latest-tag",
			Severity:    SeverityHigh,
			File:        "Dockerfile",
			LineStart:   1,
			LineEnd:     1,
			Message:     "docker latest",
			Snippet:     "FROM node:latest",
			FirstSeen:   ts,
			Fingerprint: "fp-semgrep-docker",
		},
		{
			ID:          GenerateID("trivy", "DS-0001", "Dockerfile", 1),
			Source:      "trivy",
			Engine:      EngineExternal,
			Category:    CategoryIaC,
			Rule:        "DS-0001",
			Severity:    SeverityMedium,
			File:        "Dockerfile",
			LineStart:   1,
			LineEnd:     1,
			Message:     "':latest' tag used",
			Snippet:     "':latest' tag used",
			FirstSeen:   ts,
			Fingerprint: "fp-trivy-docker",
		},
		{
			ID:          GenerateID("osv", "CVE-2021-23337", "package.json", 9),
			Source:      "osv",
			Engine:      EngineExternal,
			Category:    CategorySCA,
			Rule:        "CVE-2021-23337",
			CVE:         "CVE-2021-23337",
			Severity:    SeverityHigh,
			CVSS:        7.2,
			File:        "package.json",
			LineStart:   9,
			LineEnd:     9,
			Message:     "osv message",
			Snippet:     "lodash@4.17.15",
			FirstSeen:   ts,
			Fingerprint: "fp-osv-lodash",
		},
		{
			ID:          GenerateID("trivy", "CVE-2021-23337", "package.json", 1),
			Source:      "trivy",
			Engine:      EngineExternal,
			Category:    CategorySCA,
			Rule:        "CVE-2021-23337",
			CVE:         "CVE-2021-23337",
			Severity:    SeverityHigh,
			CVSS:        7.8,
			File:        "package.json",
			LineStart:   1,
			LineEnd:     1,
			Message:     "trivy message",
			Snippet:     "lodash@4.17.15",
			FirstSeen:   ts,
			Fingerprint: "fp-trivy-lodash",
		},
		{
			ID:          GenerateID("gitleaks", "github-pat", "app.py", 7),
			Source:      "gitleaks",
			Engine:      EngineExternal,
			Category:    CategorySecret,
			Rule:        "github-pat",
			Severity:    SeverityCritical,
			File:        "app.py",
			LineStart:   7,
			LineEnd:     7,
			Message:     "gitleaks message",
			Snippet:     "RED**TED",
			FirstSeen:   ts,
			Fingerprint: "fp-gitleaks-secret",
		},
		{
			ID:          GenerateID("semgrep", "org-hardcoded-github-token", "app.py", 7),
			Source:      "semgrep",
			Engine:      EngineExternal,
			Category:    CategorySecret,
			Rule:        "org-hardcoded-github-token",
			Severity:    SeverityHigh,
			File:        "app.py",
			LineStart:   7,
			LineEnd:     7,
			Message:     "semgrep secret message",
			Snippet:     "[REDACTED_SECRET]",
			FirstSeen:   ts,
			Fingerprint: "fp-semgrep-secret",
		},
	}
}

// The merge winner used to be whichever adapter goroutine finished first, so two runs
// over the same tree produced different finding IDs, sources and categories (R-1).
// Correlation must now be independent of input order.
func TestCorrelateIsOrderIndependent(t *testing.T) {
	sample := determinismSample()
	want, err := json.Marshal(CorrelateAndDeduplicate(sample))
	if err != nil {
		t.Fatalf("marshal reference: %v", err)
	}

	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 200; i++ {
		shuffled := append([]Finding(nil), sample...)
		rng.Shuffle(len(shuffled), func(a, b int) { shuffled[a], shuffled[b] = shuffled[b], shuffled[a] })

		got, err := json.Marshal(CorrelateAndDeduplicate(shuffled))
		if err != nil {
			t.Fatalf("marshal shuffled: %v", err)
		}
		if string(got) != string(want) {
			t.Fatalf("correlation depends on input order\nwant: %s\ngot:  %s", want, got)
		}
	}
}

func TestCorrelateMergeBaseIsAuthoritativeSource(t *testing.T) {
	merged := CorrelateAndDeduplicate(determinismSample())
	byFile := map[string]Finding{}
	for _, f := range merged {
		byFile[f.File] = f
	}

	if got := byFile["Dockerfile"].Source; got != "trivy+semgrep" {
		t.Errorf("Dockerfile source = %q, want trivy+semgrep", got)
	}
	if got := byFile["Dockerfile"].Severity; got != SeverityHigh {
		t.Errorf("Dockerfile severity = %q, want highest (high)", got)
	}
	if got := byFile["app.py"].Source; got != "gitleaks+semgrep" {
		t.Errorf("secret source = %q, want gitleaks+semgrep", got)
	}
	if got := byFile["package.json"].Source; got != "osv+trivy" {
		t.Errorf("sca source = %q, want osv+trivy", got)
	}
	if got := byFile["package.json"].CVSS; got != 7.8 {
		t.Errorf("sca CVSS = %v, want highest 7.8", got)
	}
}

func TestSummarizeMatchesFindings(t *testing.T) {
	findings := []Finding{
		{Severity: SeverityCritical},
		{Severity: SeverityHigh},
		{Severity: SeverityHigh},
		{Severity: SeverityMedium},
		{Severity: SeverityLow},
		{Severity: SeverityInfo},
		{Severity: "unknown"},
	}
	s := Summarize(findings)
	if s.Total != 7 || s.Critical != 1 || s.High != 2 || s.Medium != 1 || s.Low != 1 || s.Info != 1 {
		t.Fatalf("unexpected summary: %+v", s)
	}
}

func TestFilterToChangedFiles(t *testing.T) {
	findings := []Finding{
		{Category: CategorySAST, File: "app.py"},
		{Category: CategoryIaC, File: "Dockerfile"},
		{Category: CategoryResilience, File: "server"},
		{Category: CategorySAST, File: "untouched.go"},
	}
	kept := filterToChangedFiles(findings, []string{"./app.py", "Dockerfile"})
	files := map[string]bool{}
	for _, f := range kept {
		files[f.File] = true
	}
	if !files["app.py"] || !files["Dockerfile"] || !files["server"] {
		t.Errorf("expected changed files and resilience to be kept, got %v", files)
	}
	if files["untouched.go"] {
		t.Errorf("unchanged file must be filtered out in incremental mode")
	}
}

func TestParseCVSSv3Base(t *testing.T) {
	cases := []struct {
		vector string
		want   float64
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},
		{"CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N", 6.1},
		{"not-a-vector", 0},
		{"", 0},
	}
	for _, tc := range cases {
		if got := ParseCVSSv3Base(tc.vector); got != tc.want {
			t.Errorf("ParseCVSSv3Base(%q) = %v, want %v", tc.vector, got, tc.want)
		}
	}
}

func TestSeverityFromCVSS(t *testing.T) {
	if got := SeverityFromCVSS(9.8); got != SeverityCritical {
		t.Errorf("9.8 -> %q, want critical", got)
	}
	if got := SeverityFromCVSS(7.5); got != SeverityHigh {
		t.Errorf("7.5 -> %q, want high", got)
	}
	if got := SeverityFromCVSS(5.0); got != SeverityMedium {
		t.Errorf("5.0 -> %q, want medium", got)
	}
	if got := SeverityFromCVSS(0); got != "" {
		t.Errorf("0 -> %q, want empty", got)
	}
}

func TestSortFindingsIsTotalOrder(t *testing.T) {
	findings := determinismSample()
	SortFindings(findings)
	sorted := append([]Finding(nil), findings...)
	rng := rand.New(rand.NewSource(7))
	rng.Shuffle(len(sorted), func(a, b int) { sorted[a], sorted[b] = sorted[b], sorted[a] })
	SortFindings(sorted)
	if !reflect.DeepEqual(findings, sorted) {
		t.Fatalf("SortFindings is not a stable total order")
	}
}
