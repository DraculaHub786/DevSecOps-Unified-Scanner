package gitleaks

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/adapters"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/config"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/orchestrator"
)

// GitleaksAdapter wraps the Gitleaks CLI for secrets scanning, with an embedded
// high-entropy pattern scanner fallback when the binary is not present in PATH.
type GitleaksAdapter struct{}

func New() *GitleaksAdapter {
	return &GitleaksAdapter{}
}

func (a *GitleaksAdapter) Name() string {
	return "gitleaks"
}

func (a *GitleaksAdapter) Category() string {
	return orchestrator.CategorySecret
}

func (a *GitleaksAdapter) IsApplicable(discovery *orchestrator.DiscoveryResult) bool {
	return true
}

type gitleaksReportEntry struct {
	Description string `json:"Description"`
	StartLine   int    `json:"StartLine"`
	EndLine     int    `json:"EndLine"`
	File        string `json:"File"`
	RuleID      string `json:"RuleID"`
	Secret      string `json:"Secret"`
	Match       string `json:"Match"`
}

func (a *GitleaksAdapter) Run(ctx context.Context, repoPath string, cfg *config.Config, discovery *orchestrator.DiscoveryResult) ([]orchestrator.Finding, error) {
	if !cfg.Scanners.Secrets.Enabled {
		return nil, nil
	}

	var prebuiltFiles []string
	if discovery != nil && len(discovery.Files) > 0 {
		prebuiltFiles = discovery.Files
	}

	if cfg.Engine == "embedded" {
		return a.runNativeFallbackWithFiles(ctx, repoPath, cfg, prebuiltFiles)
	}

	binPath, err := adapters.FindToolBinary("gitleaks")
	if err != nil || binPath == "" {
		if cfg.Engine == "external" {
			return nil, fmt.Errorf("gitleaks executable not found in PATH and engine is configured as 'external'")
		}
		return a.runNativeFallbackWithFiles(ctx, repoPath, cfg, prebuiltFiles)
	}

	return a.runCLI(ctx, binPath, repoPath, cfg)
}

func (a *GitleaksAdapter) runCLI(ctx context.Context, binPath, repoPath string, cfg *config.Config) ([]orchestrator.Finding, error) {
	tmpReport, err := os.CreateTemp("", "sentinel-gitleaks-*.json")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp report file for gitleaks: %w", err)
	}
	tmpReportPath := tmpReport.Name()
	tmpReport.Close()
	defer os.Remove(tmpReportPath)

	args := []string{
		"detect",
		"--source", repoPath,
		"--report-format", "json",
		"--report-path", tmpReportPath,
		"--redact",
		"--exit-code", "0",
	}
	if !cfg.TrustRepo {
		args = append(args, "--ignore-gitleaks-allow")
	}

	if !cfg.Scanners.Secrets.ScanHistory || !discoveryHasGit(repoPath) {
		args = append(args, "--no-git")
	}

	toolRes, err := adapters.RunTool(ctx, binPath, args...)
	if err != nil {
		return nil, fmt.Errorf("gitleaks execution failed: %w", err)
	}

	if toolRes.ExitCode != 0 {
		return nil, fmt.Errorf("gitleaks error (exit %d): %s", toolRes.ExitCode, strings.TrimSpace(string(toolRes.Stderr)))
	}

	data, err := os.ReadFile(tmpReportPath)
	if err != nil || len(data) == 0 {
		// Clean exit with 0 findings is completely normal!
		return []orchestrator.Finding{}, nil
	}

	return ParseReport(data, repoPath, cfg)
}

// ParseReport parses JSON output from Gitleaks and converts to normalized findings.
func ParseReport(data []byte, repoPath string, cfg *config.Config) ([]orchestrator.Finding, error) {
	if len(data) == 0 {
		return []orchestrator.Finding{}, nil
	}

	var entries []gitleaksReportEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("failed to parse gitleaks output report: %w", err)
	}

	findings := make([]orchestrator.Finding, 0, len(entries))
	for _, entry := range entries {
		relFile, _ := filepath.Rel(repoPath, entry.File)
		if relFile == "" {
			relFile = entry.File
		}
		relFile = filepath.ToSlash(relFile)

		if cfg.ShouldIgnorePath(relFile) {
			continue
		}

		redacted := redactSecret(entry.Secret)
		findingID := orchestrator.GenerateID("gitleaks", entry.RuleID, relFile, entry.StartLine)
		if cfg.ShouldIgnoreFinding(findingID) {
			continue
		}

		f := orchestrator.Finding{
			ID:          findingID,
			Source:      "gitleaks",
			Engine:      orchestrator.EngineExternal,
			Category:    orchestrator.CategorySecret,
			Rule:        entry.RuleID,
			Severity:    orchestrator.SeverityCritical,
			CWE:         "CWE-798", // Use of Hard-coded Credentials
			OWASP:       "A07:2021-Identification and Authentication Failures",
			File:        relFile,
			LineStart:   entry.StartLine,
			LineEnd:     entry.EndLine,
			Message:     fmt.Sprintf("%s (Redacted: %s)", entry.Description, redacted),
			Snippet:     redacted,
			FirstSeen:   time.Now().UTC(),
			Fingerprint: orchestrator.GenerateFingerprint(orchestrator.CategorySecret, entry.RuleID, relFile, redacted),
		}
		f.RiskScore = orchestrator.CalculateRiskScore(&f)
		f.FixSuggestion = orchestrator.GenerateRemediation(repoPath, &f)
		findings = append(findings, f)
	}

	return findings, nil
}

type secretRule struct {
	ID          string
	Description string
	Pattern     *regexp.Regexp
	CWE         string
	MinEntropy  float64 // Shannon entropy floor (bits/byte); 0 disables entropy gating
}

func (a *GitleaksAdapter) runNativeFallback(repoPath string, cfg *config.Config) ([]orchestrator.Finding, error) {
	return a.runNativeFallbackWithFiles(context.Background(), repoPath, cfg, nil)
}

func (a *GitleaksAdapter) runNativeFallbackWithFiles(ctx context.Context, repoPath string, cfg *config.Config, prebuiltFiles []string) ([]orchestrator.Finding, error) {
	rules := []secretRule{
		{
			ID:          "aws-access-key-id",
			Description: "Identified hardcoded AWS Access Key ID",
			// Match the bare AKIA prefix too. Requiring an "aws_access_key_id" assignment
			// (as this rule previously did) missed the most common real-world form,
			// `const k = "AKIA..."`, which is exactly what a pre-commit guard must catch.
			Pattern: regexp.MustCompile(`\b(AKIA[0-9A-Z]{16})\b|(?i)(?:aws_access_key_id|aws_key|aws_access_key)[\s=:'"]*(AKIA[0-9A-Z]{16})`),
			CWE:     "CWE-798",
		},
		{
			ID:          "aws-secret-access-key",
			Description: "Identified hardcoded AWS Secret Access Key",
			Pattern:     regexp.MustCompile(`(?i)(?:aws_secret_access_key|aws_secret|secret_key)[\s=:'"]*([0-9a-zA-Z/+]{40})`),
			CWE:         "CWE-798",
		},
		{
			ID:          "github-pat",
			Description: "Identified GitHub Personal Access Token",
			Pattern:     regexp.MustCompile(`ghp_[0-9a-zA-Z]{36}`),
			CWE:         "CWE-798",
		},
		{
			ID:          "slack-token",
			Description: "Identified Slack API Bot/User Token",
			Pattern:     regexp.MustCompile(`xox[baprs]-[0-9a-zA-Z]{10,48}`),
			CWE:         "CWE-798",
		},
		{
			ID:          "slack-webhook",
			Description: "Identified incoming Slack Webhook URL",
			Pattern:     regexp.MustCompile(`https://hooks\.slack\.com/services/T[0-9a-zA-Z_]+/B[0-9a-zA-Z_]+/[0-9a-zA-Z_]+`),
			CWE:         "CWE-798",
		},
		{
			ID:          "private-key",
			Description: "Identified unencrypted Private Key header",
			Pattern:     regexp.MustCompile(`-----BEGIN (?:RSA|EC|OPENSSH|PGP|DSA) PRIVATE KEY-----`),
			CWE:         "CWE-312",
		},
		{
			ID:          "generic-secret-assignment",
			Description: "Identified hardcoded secret, API key, or credential assignment",
			Pattern:     regexp.MustCompile(`(?i)(?:api_key|apikey|secret_token|auth_token|client_secret|db_password)\s*[:=]\s*["']([a-zA-Z0-9_\-\.\$]{12,})["']`),
			CWE:         "CWE-798",
			MinEntropy:  2.8,
		},
		{ID: "github-fine-grained-pat", Description: "Identified GitHub fine-grained token", CWE: "CWE-798",
			Pattern: regexp.MustCompile(`github_pat_[0-9a-zA-Z_]{60,}`)},
		{ID: "stripe-live-key", Description: "Identified Stripe live key", CWE: "CWE-798",
			Pattern: regexp.MustCompile(`\b[sr]k_live_[0-9a-zA-Z]{20,}`)},
		{ID: "google-api-key", Description: "Identified Google API key", CWE: "CWE-798",
			Pattern: regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{30,}`)},
		{ID: "password-assignment", Description: "Identified Hardcoded password", CWE: "CWE-798",
			Pattern: regexp.MustCompile(`(?i)(?:password|passwd|pwd)["']?\s*[:=]\s*["']([^"'\s$<{]{8,})["']`)},
		{ID: "env-secret", Description: "Identified Unquoted secret in env file", CWE: "CWE-798",
			Pattern:    regexp.MustCompile(`^\s*(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API_KEY)[A-Z0-9_]*=([^\s#"\'$<{]{8,})`),
			MinEntropy: 2.5},
	}

	// Build file list once (reuse DiscoveryResult.Files when provided).
	files := prebuiltFiles
	if len(files) == 0 {
		_ = filepath.Walk(repoPath, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			if info.IsDir() {
				base := info.Name()
				if base == ".git" || base == "node_modules" || base == "vendor" || base == ".sentinel" {
					return filepath.SkipDir
				}
				return nil
			}
			if info.Size() > orchestrator.MaxScanFileSize {
				return nil
			}
			rel, _ := filepath.Rel(repoPath, path)
			files = append(files, filepath.ToSlash(rel))
			return nil
		})
	}

	cache := orchestrator.NewFileCache(repoPath)
	_, generatedHash := loadGenerated()
	rulesHash := "embedded-gitleaks-v3-" + generatedHash

	scanOne := func(rel string) ([]orchestrator.Finding, error) {
		if cfg.ShouldIgnorePath(rel) {
			return nil, nil
		}
		fullPath := filepath.Join(repoPath, filepath.FromSlash(rel))
		content, err := os.ReadFile(fullPath)
		if err != nil || len(content) > orchestrator.MaxScanFileSize {
			return nil, nil
		}
		cacheKey := orchestrator.CacheKey(orchestrator.ScannerVersion, rulesHash, rel, content)
		if cached, ok := cache.Get(cacheKey); ok {
			var filtered []orchestrator.Finding
			for _, f := range cached {
				if !cfg.ShouldIgnoreFinding(f.ID) {
					filtered = append(filtered, f)
				}
			}
			return filtered, nil
		}

		isEnv := strings.Contains(strings.ToLower(filepath.Base(rel)), ".env")
		scanner := bufio.NewScanner(strings.NewReader(string(content)))
		scanner.Buffer(make([]byte, 64*1024), orchestrator.MaxScanFileSize+1)
		var fileFindings []orchestrator.Finding
		lineNum := 0
		for scanner.Scan() {
			lineNum++
			line := scanner.Text()
			for _, r := range rules {
				if r.ID == "env-secret" && !isEnv {
					continue
				}
				allSubs := r.Pattern.FindAllStringSubmatch(line, -1)
				for _, sub := range allSubs {
					secretVal := extractSecret(sub)
					if secretVal == "" || isLikelyPlaceholder(secretVal, line) {
						continue
					}
					if r.MinEntropy > 0 && shannonEntropy(secretVal) < r.MinEntropy {
						continue
					}
					redacted := redactSecret(secretVal)
					findingID := orchestrator.GenerateID("gitleaks", r.ID+"|"+redacted, rel, lineNum)
					f := orchestrator.Finding{
						ID:          findingID,
						Source:      "gitleaks",
						Engine:      orchestrator.EngineEmbedded,
						Category:    orchestrator.CategorySecret,
						Rule:        r.ID,
						Severity:    orchestrator.SeverityCritical,
						CWE:         r.CWE,
						OWASP:       "A07:2021-Identification and Authentication Failures",
						File:        rel,
						LineStart:   lineNum,
						LineEnd:     lineNum,
						Message:     fmt.Sprintf("%s (Redacted: %s)", r.Description, redacted),
						Snippet:     redacted,
						FirstSeen:   time.Now().UTC(),
						Fingerprint: orchestrator.GenerateFingerprint(orchestrator.CategorySecret, r.ID, rel, redacted),
					}
					f.RiskScore = orchestrator.CalculateRiskScore(&f)
					f.FixSuggestion = orchestrator.GenerateRemediation(repoPath, &f)
					fileFindings = append(fileFindings, f)
				}
			}
			// Generated rules add coverage where the hand-written ones found nothing.
			if len(fileFindings) == 0 || fileFindings[len(fileFindings)-1].LineStart != lineNum {
				for _, h := range matchGenerated(rel, line) {
					if isLikelyPlaceholder(h.secret, line) {
						continue
					}
					redacted := redactSecret(h.secret)
					f := orchestrator.Finding{
						ID:          orchestrator.GenerateID("gitleaks", h.rule.ID+"|"+redacted, rel, lineNum),
						Source:      "gitleaks",
						Engine:      orchestrator.EngineEmbedded,
						Category:    orchestrator.CategorySecret,
						Rule:        h.rule.ID,
						Severity:    orchestrator.SeverityCritical,
						CWE:         "CWE-798",
						OWASP:       "A07:2021-Identification and Authentication Failures",
						File:        rel,
						LineStart:   lineNum,
						LineEnd:     lineNum,
						Message:     fmt.Sprintf("%s (Redacted: %s)", h.rule.Description, redacted),
						Snippet:     redacted,
						FirstSeen:   time.Now().UTC(),
						Fingerprint: orchestrator.GenerateFingerprint(orchestrator.CategorySecret, h.rule.ID, rel, redacted),
					}
					f.RiskScore = orchestrator.CalculateRiskScore(&f)
					f.FixSuggestion = orchestrator.GenerateRemediation(repoPath, &f)
					fileFindings = append(fileFindings, f)
				}
			}
		}
		// Cache findings (all snippets are already redacted by redactSecret).
		cache.Put(cacheKey, fileFindings)

		var kept []orchestrator.Finding
		for _, f := range fileFindings {
			if !cfg.ShouldIgnoreFinding(f.ID) {
				kept = append(kept, f)
			}
		}
		return kept, nil
	}

	findings, err := orchestrator.ScanFiles(ctx, files, scanOne)
	if cfg.Scanners.Secrets.ScanHistory && discoveryHasGit(repoPath) {
		if histFindings, herr := scanGitHistoryNative(repoPath, cfg, rules); herr == nil {
			findings = append(findings, histFindings...)
		}
	}
	return findings, err
}

func redactSecret(secret string) string {
	return orchestrator.RedactSecret(secret)
}

func discoveryHasGit(repoPath string) bool {
	fi, err := os.Stat(filepath.Join(repoPath, ".git"))
	return err == nil && (fi.IsDir() || fi.Mode().IsRegular())
}
