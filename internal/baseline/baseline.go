package baseline

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/orchestrator"
)

// BaselineVersionCurrent represents current fingerprinting scheme version (v2.0).
const BaselineVersionCurrent = "2.0"

// BaselineEntry records an accepted finding fingerprint with optional governance metadata.
type BaselineEntry struct {
	Fingerprint string `json:"fingerprint"`
	Owner       string `json:"owner,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Expires     string `json:"expires,omitempty"` // YYYY-MM-DD; expired entries stop suppressing findings
}

// BaselineFile represents saved state of accepted findings.
type BaselineFile struct {
	Version      string          `json:"version"`
	CreatedAt    time.Time       `json:"created_at"`
	Owner        string          `json:"owner,omitempty"`
	Reason       string          `json:"reason,omitempty"`
	Expires      string          `json:"expires,omitempty"`
	Fingerprints []string        `json:"fingerprints,omitempty"` // backwards-compatible v2.0 list
	Entries      []BaselineEntry `json:"entries,omitempty"`      // governance-annotated entries (v2.1+)
}

// SaveOptions carries optional governance metadata when writing a baseline file.
type SaveOptions struct {
	Owner   string
	Reason  string
	Expires string // YYYY-MM-DD
}

// GetBaselinePath returns path to .sentinel/baseline.json.
func GetBaselinePath(repoPath string) string {
	return filepath.Join(repoPath, ".sentinel", "baseline.json")
}

// Save writes current scan findings fingerprints to baseline.json.
func Save(repoPath string, findings []orchestrator.Finding) (string, error) {
	return SaveWithOptions(repoPath, findings, SaveOptions{})
}

// SaveWithOptions writes current scan findings with optional owner, reason, and expiry metadata.
func SaveWithOptions(repoPath string, findings []orchestrator.Finding, opts SaveOptions) (string, error) {
	if opts.Expires != "" {
		if _, err := time.Parse("2006-01-02", opts.Expires); err != nil {
			return "", fmt.Errorf("invalid baseline expires date %q: must be YYYY-MM-DD", opts.Expires)
		}
	}
	outPath := GetBaselinePath(repoPath)
	if err := os.MkdirAll(filepath.Dir(outPath), 0755); err != nil {
		return "", err
	}

	fingerprints := make([]string, 0, len(findings))
	entries := make([]BaselineEntry, 0, len(findings))
	seen := make(map[string]bool)
	for _, f := range findings {
		fp := f.Fingerprint
		if fp == "" {
			fp = f.ID
		}
		if !seen[fp] {
			seen[fp] = true
			fingerprints = append(fingerprints, fp)
			entries = append(entries, BaselineEntry{
				Fingerprint: fp,
				Owner:       opts.Owner,
				Reason:      opts.Reason,
				Expires:     opts.Expires,
			})
		}
	}

	b := BaselineFile{
		Version:      BaselineVersionCurrent,
		CreatedAt:    time.Now().UTC(),
		Owner:        opts.Owner,
		Reason:       opts.Reason,
		Expires:      opts.Expires,
		Fingerprints: fingerprints,
		Entries:      entries,
	}

	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return "", err
	}

	return outPath, os.WriteFile(outPath, data, 0644)
}

// Load loads active (non-expired) baseline fingerprints from .sentinel/baseline.json.
func Load(repoPath string) (map[string]bool, error) {
	path := GetBaselinePath(repoPath)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("baseline file not found at %s: %w", path, err)
	}

	var b BaselineFile
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("failed to parse baseline file: %w", err)
	}

	if b.Version != BaselineVersionCurrent {
		fmt.Fprintf(os.Stderr, "⚠️ Notice: Baseline format updated to v2.0 (source snippet fingerprints). Run 'sentinel baseline' to refresh baseline.\n")
	}

	today := time.Now().UTC().Format("2006-01-02")
	isExpired := func(exp string) bool {
		if exp == "" {
			return false
		}
		t, err := time.Parse("2006-01-02", exp)
		if err != nil {
			return true // invalid expiry fails closed (stops suppressing)
		}
		return t.Format("2006-01-02") < today
	}

	set := make(map[string]bool, len(b.Fingerprints)+len(b.Entries))
	if len(b.Entries) > 0 {
		for _, e := range b.Entries {
			exp := e.Expires
			if exp == "" {
				exp = b.Expires
			}
			if !isExpired(exp) {
				set[e.Fingerprint] = true
			}
		}
		return set, nil
	}
	if isExpired(b.Expires) {
		return set, nil
	}
	for _, fp := range b.Fingerprints {
		set[fp] = true
	}
	return set, nil
}

// FilterNewFindings filters out any finding that already exists in the baseline set.
func FilterNewFindings(findings []orchestrator.Finding, baselineSet map[string]bool) []orchestrator.Finding {
	if len(baselineSet) == 0 {
		return findings
	}
	var newOnly []orchestrator.Finding
	for _, f := range findings {
		fp := f.Fingerprint
		if fp == "" {
			fp = f.ID
		}
		if !baselineSet[fp] {
			newOnly = append(newOnly, f)
		}
	}
	return newOnly
}
