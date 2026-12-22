package gitleaks

import (
	"bufio"
	"bytes"
	"fmt"
	"math"
	"os/exec"
	"strings"
	"time"

	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/config"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/orchestrator"
)

// shannonEntropy computes the Shannon entropy (bits per byte) of s.
// Cryptographic tokens and API keys exhibit high entropy (>3.0–4.5 bits/char),
// whereas placeholders and repeated strings exhibit low entropy.
func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// isLikelyPlaceholder suppresses obvious documentation/test placeholders and
// explicit inline allowlist comments (gitleaks:allow, sentinel:ignore).
// hasInlineAllow reports an inline suppression comment. The repository controls
// these comments, so they only count when the repo policy is trusted.
func hasInlineAllow(line string) bool {
	low := strings.ToLower(line)
	return strings.Contains(low, "gitleaks:allow") || strings.Contains(low, "sentinel:ignore")
}

// skipSecret decides whether a match is a placeholder or an allowed line.
func skipSecret(cfg *config.Config, secret, line string) bool {
	return (cfg.TrustRepo && hasInlineAllow(line)) || isLikelyPlaceholder(secret, line)
}

func isLikelyPlaceholder(secret, line string) bool {
	low := strings.ToLower(strings.TrimSpace(secret))
	if low == "" {
		return true
	}
	// All identical characters (e.g. "xxxxxxxxxxxx", "00000000").
	allSame := true
	for i := 1; i < len(low); i++ {
		if low[i] != low[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return true
	}
	placeholders := []string{
		"changeme", "change_me", "your_api_key", "your-api-key", "your_token",
		"your-token", "your_secret", "your-secret", "your_password", "your-password",
		"replace_me", "replace-me", "placeholder", "<secret>", "<token>", "<password>",
		"example_key", "example_token", "akiaiosfodnn7example", "dummy_secret", "test_password", "not_a_secret",
	}
	for _, p := range placeholders {
		if strings.Contains(low, p) {
			return true
		}
	}
	return false
}

// scanGitHistoryNative scans the last 200 commits' added lines in git history for
// hardcoded secrets using the embedded rule set when the external gitleaks binary is absent.
func scanGitHistoryNative(repoPath string, cfg *config.Config, rules []secretRule) ([]orchestrator.Finding, error) {
	args := []string{"log", "-p", "--no-color", "-U0", "--diff-filter=AM"}
	if cfg.HistoryRange != "" {
		args = append(args, cfg.HistoryRange, "--") // "--" so a range is never read as a path
	} else {
		args = append(args, "-n", "200")
	}
	cmd := exec.Command("git", args...)
	cmd.Dir = repoPath
	out, err := cmd.Output()
	if err != nil {
		return nil, nil // non-git dir or empty history
	}

	var (
		findings   []orchestrator.Finding
		seen       = make(map[string]bool)
		curCommit  string
		curFile    string
		curLineNum int
	)

	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024+1)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "commit "):
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				curCommit = fields[1]
				if len(curCommit) > 8 {
					curCommit = curCommit[:8]
				}
			}
		case strings.HasPrefix(line, "+++ b/"):
			curFile = strings.TrimPrefix(line, "+++ b/")
			curLineNum = 0
		case strings.HasPrefix(line, "@@ "):
			// Parse "+<start>" from hunk header "@@ -a,b +c,d @@".
			if idx := strings.Index(line, "+"); idx >= 0 {
				rest := line[idx+1:]
				num := 0
				for i := 0; i < len(rest) && rest[i] >= '0' && rest[i] <= '9'; i++ {
					num = num*10 + int(rest[i]-'0')
				}
				curLineNum = num
			}
		case strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++"):
			if curFile == "" || cfg.ShouldIgnorePath(curFile) {
				curLineNum++
				continue
			}
			added := line[1:]
			isEnv := strings.Contains(strings.ToLower(curFile), ".env")
			for _, r := range rules {
				if r.ID == "env-secret" && !isEnv {
					continue
				}
				matches := r.Pattern.FindAllStringSubmatch(added, -1)
				for _, sub := range matches {
					secretVal := extractSecret(sub)
					if secretVal == "" || skipSecret(cfg, secretVal, added) {
						continue
					}
					if r.MinEntropy > 0 && shannonEntropy(secretVal) < r.MinEntropy {
						continue
					}
					redacted := redactSecret(secretVal)
					dedupKey := curFile + "|" + r.ID + "|" + redacted
					if seen[dedupKey] {
						continue
					}
					seen[dedupKey] = true
					findingID := orchestrator.GenerateID("gitleaks-history", r.ID+"|"+redacted, curFile, curLineNum)
					if cfg.ShouldIgnoreFinding(findingID) {
						continue
					}
					f := orchestrator.Finding{
						ID:          findingID,
						Source:      "gitleaks",
						Engine:      orchestrator.EngineEmbedded,
						Category:    orchestrator.CategorySecret,
						Rule:        r.ID,
						Severity:    orchestrator.SeverityCritical,
						CWE:         r.CWE,
						OWASP:       "A07:2021-Identification and Authentication Failures",
						File:        curFile,
						LineStart:   curLineNum,
						LineEnd:     curLineNum,
						Message:     fmt.Sprintf("%s in git history commit %s (Redacted: %s)", r.Description, curCommit, redacted),
						Snippet:     redacted,
						FirstSeen:   time.Now().UTC(),
						Fingerprint: orchestrator.GenerateFingerprint(orchestrator.CategorySecret, r.ID, curFile, redacted),
					}
					f.RiskScore = orchestrator.CalculateRiskScore(&f)
					f.FixSuggestion = orchestrator.GenerateRemediation(repoPath, &f)
					findings = append(findings, f)
				}
			}
			curLineNum++
		}
	}
	return findings, nil
}

func extractSecret(sub []string) string {
	for _, g := range sub[1:] {
		if g != "" {
			return g
		}
	}
	if len(sub) > 0 {
		return sub[0]
	}
	return ""
}
