package baseline

import (
	"testing"
	"time"

	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/orchestrator"
)

func TestBaselineGovernanceExpiry(t *testing.T) {
	findings := []orchestrator.Finding{
		{ID: "SENT-1", Fingerprint: "fp-active"},
	}

	// Expired baseline stops suppressing findings.
	dExpired := t.TempDir()
	yesterday := time.Now().UTC().AddDate(0, 0, -1).Format("2006-01-02")
	if _, err := SaveWithOptions(dExpired, findings, SaveOptions{
		Owner:   "@sec",
		Reason:  "temporary exception",
		Expires: yesterday,
	}); err != nil {
		t.Fatal(err)
	}
	set, err := Load(dExpired)
	if err != nil {
		t.Fatal(err)
	}
	if set["fp-active"] {
		t.Error("expired baseline entry should not suppress finding")
	}

	// Future baseline still suppresses findings.
	dActive := t.TempDir()
	nextMonth := time.Now().UTC().AddDate(0, 1, 0).Format("2006-01-02")
	if _, err := SaveWithOptions(dActive, findings, SaveOptions{
		Owner:   "@sec",
		Reason:  "accepted risk",
		Expires: nextMonth,
	}); err != nil {
		t.Fatal(err)
	}
	set, err = Load(dActive)
	if err != nil {
		t.Fatal(err)
	}
	if !set["fp-active"] {
		t.Error("active baseline entry should suppress finding")
	}

	// Invalid expiry format fails loudly.
	if _, err := SaveWithOptions(t.TempDir(), findings, SaveOptions{Expires: "not-a-date"}); err == nil {
		t.Error("expected invalid expiry date to return an error")
	}
}
