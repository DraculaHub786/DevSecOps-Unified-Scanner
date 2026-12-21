package orchestrator

import (
	"context"
	"testing"
)

func TestScanFilesDeterministicOrder(t *testing.T) {
	files := []string{"a.go", "b.go", "c.go", "d.go", "e.go"}
	res, err := ScanFiles(context.Background(), files, func(f string) ([]Finding, error) {
		return []Finding{{File: f}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != len(files) {
		t.Fatalf("want %d findings, got %d", len(files), len(res))
	}
	for i, f := range files {
		if res[i].File != f {
			t.Errorf("index %d: want %s, got %s", i, f, res[i].File)
		}
	}
}

func TestFileCacheRoundTripAndSecretSafety(t *testing.T) {
	t.Setenv("SENTINEL_NO_CACHE", "")
	cache := NewFileCache(t.TempDir())
	key := CacheKey("1.0.2", "rules-v1", "app.go", []byte("package main"))

	cache.Put(key, []Finding{{ID: "SENT-1", Category: CategorySAST, Snippet: "eval(x)"}})
	got, ok := cache.Get(key)
	if !ok || len(got) != 1 || got[0].ID != "SENT-1" {
		t.Fatalf("expected cache hit with SENT-1, got ok=%v findings=%+v", ok, got)
	}

	// Defense-in-depth: refuse to cache unredacted long secret snippets.
	badKey := CacheKey("1.0.2", "rules-v1", "secret.go", []byte("const k = ..."))
	cache.Put(badKey, []Finding{{ID: "SENT-2", Category: CategorySecret, Snippet: "this-is-a-very-long-raw-secret-token-value"}})
	if _, ok := cache.Get(badKey); ok {
		t.Error("expected unredacted secret snippet to be refused by cache")
	}
}

func TestRiskScoreEPSSAndKEV(t *testing.T) {
	base := &Finding{Category: CategorySCA, Severity: SeverityMedium, CVSS: 5.0}
	baseScore := CalculateRiskScore(base)

	withEPSS := &Finding{Category: CategorySCA, Severity: SeverityMedium, CVSS: 5.0, EPSS: 0.8}
	epssScore := CalculateRiskScore(withEPSS)
	if epssScore <= baseScore {
		t.Errorf("expected EPSS score (%v) > base score (%v)", epssScore, baseScore)
	}

	withKEV := &Finding{Category: CategorySCA, Severity: SeverityMedium, CVSS: 5.0, KEV: true}
	kevScore := CalculateRiskScore(withKEV)
	if kevScore < 85.0 {
		t.Errorf("expected KEV score >= 85.0, got %v", kevScore)
	}
}

func TestCorrelateMultipleDistinctSecretsSameLine(t *testing.T) {
	a := Finding{ID: "1", Source: "gitleaks", Category: CategorySecret, Rule: "aws-access-key-id", File: "cfg.js", LineStart: 4, Snippet: "AKI***111", Severity: SeverityCritical}
	b := Finding{ID: "2", Source: "gitleaks", Category: CategorySecret, Rule: "github-pat", File: "cfg.js", LineStart: 4, Snippet: "ghp***999", Severity: SeverityCritical}
	merged := CorrelateAndDeduplicate([]Finding{a, b})
	if len(merged) != 2 {
		t.Fatalf("expected 2 distinct secrets on the same line to remain separate, got %d", len(merged))
	}
}
