// Package astgrep runs ast-grep (a Rust, tree-sitter based structural search tool) as
// a real SAST engine when Semgrep is not installed. It replaces the embedded 15-regex
// fallback, which cannot understand syntax and misses anything spanning a line.
//
// ast-grep is optional: if the binary is missing, or a rule file is rejected, Scan
// returns an error and the semgrep adapter falls back to the embedded regex engine, so
// a broken rule can never break a scan.
package astgrep

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/adapters"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/config"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/orchestrator"
)

// PatternCount is the number of structural rules shipped in rulesYAML. It is exported
// so coverage reporting can state honestly how broad the fallback is.
const PatternCount = 9

// rulesYAML is a small ast-grep rule set covering the highest-confidence patterns.
// These are structural (AST) matches, so they do not fire on a comment or a string that
// merely contains the text.
const rulesYAML = `id: js-eval-dynamic
language: JavaScript
severity: error
message: eval() executes its argument as code; a tainted argument is remote code execution.
rule:
  pattern: eval($ARG)
---
id: js-child-process-exec
language: JavaScript
severity: error
message: child_process.exec runs a shell; pass an argument list to execFile/spawn instead.
rule:
  pattern: $CP.exec($ARG)
constraints:
  CP:
    regex: child_process
---
id: js-innerhtml-assign
language: JavaScript
severity: warning
message: Assigning innerHTML with untrusted data is a cross-site scripting sink.
rule:
  pattern: $EL.innerHTML = $VAL
---
id: go-exec-command
language: Go
severity: error
message: exec.Command with a non-constant program or arguments can be command injection.
rule:
  pattern: exec.Command($ARG, $$$REST)
---
id: go-sql-concat
language: Go
severity: error
message: SQL query built by concatenation with a variable.
rule:
  pattern: $DB.Query($Q + $VAR)
---
id: py-subprocess-shell
language: Python
severity: error
message: subprocess with shell=True executes through a shell and is injection-prone.
rule:
  pattern: subprocess.$FN(..., shell=True, ...)
---
id: py-pickle-loads
language: Python
severity: error
message: pickle.loads on untrusted data allows arbitrary code execution.
rule:
  pattern: pickle.loads($ARG)
---
id: py-yaml-unsafe-load
language: Python
severity: error
message: yaml.load without SafeLoader can construct arbitrary Python objects.
rule:
  pattern: yaml.load($ARG)
---
id: ts-reject-unauthorized
language: JavaScript
severity: warning
message: rejectUnauthorized: false disables TLS certificate validation.
rule:
  pattern: rejectUnauthorized: false
`

// Available reports whether an ast-grep binary is installed.
func Available() bool {
	_, err := findBinary()
	return err == nil
}

func findBinary() (string, error) {
	for _, name := range []string{"ast-grep", "sg"} {
		if p, err := adapters.FindToolBinary(name); err == nil && p != "" {
			return p, nil
		}
	}
	return "", fmt.Errorf("ast-grep not found on PATH or in plugins/")
}

// match is the subset of ast-grep's JSON output Sentinel consumes.
type match struct {
	RuleID string `json:"ruleId"`
	File   string `json:"file"`
	Lines  string `json:"lines"`
	Range  struct {
		Start struct {
			Line int `json:"line"`
		} `json:"start"`
		End struct {
			Line int `json:"line"`
		} `json:"end"`
	} `json:"range"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

// Scan runs ast-grep with the embedded structural rules and returns normalised findings.
// It returns an error when ast-grep is unavailable, exits non-zero, or emits something
// that does not parse — callers then fall back to the embedded regex engine.
func Scan(ctx context.Context, repoPath string, cfg *config.Config) ([]orchestrator.Finding, error) {
	bin, err := findBinary()
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		cfg = config.DefaultConfig()
	}

	ruleFile, cleanup, err := writeRulesFile()
	if err != nil {
		return nil, fmt.Errorf("ast-grep rules: %w", err)
	}
	defer cleanup()

	runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	res, err := adapters.RunTool(runCtx, bin, "scan", "--rule", ruleFile, "--json=pretty", "--no-ignore", repoPath)
	if err != nil {
		return nil, fmt.Errorf("ast-grep failed to execute: %w", err)
	}
	if res.ExitCode >= 2 {
		return nil, fmt.Errorf("ast-grep exited %d: %s", res.ExitCode, firstLine(res.Stderr))
	}
	findings, err := ParseOutput(res.Stdout, repoPath, cfg)
	if err != nil {
		return nil, err
	}
	return findings, nil
}

func writeRulesFile() (string, func(), error) {
	f, err := os.CreateTemp("", "sentinel-astgrep-*.yml")
	if err != nil {
		return "", nil, err
	}
	name := f.Name()
	if _, err := f.WriteString(rulesYAML); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", nil, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", nil, err
	}
	return name, func() { _ = os.Remove(name) }, nil
}

// ParseOutput converts ast-grep JSON into Sentinel findings. Exported for tests.
func ParseOutput(data []byte, repoPath string, cfg *config.Config) ([]orchestrator.Finding, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, nil
	}
	var matches []match
	if err := json.Unmarshal(data, &matches); err != nil {
		return nil, fmt.Errorf("failed to parse ast-grep JSON output: %w", err)
	}

	findings := make([]orchestrator.Finding, 0, len(matches))
	for _, m := range matches {
		if m.File == "" || m.RuleID == "" {
			continue
		}
		// ast-grep reports 0-based line numbers.
		lineStart := m.Range.Start.Line + 1
		lineEnd := m.Range.End.Line + 1
		if lineStart <= 0 {
			continue
		}
		if lineEnd < lineStart {
			lineEnd = lineStart
		}

		relFile, relErr := filepath.Rel(repoPath, m.File)
		if relErr != nil || strings.HasPrefix(relFile, "..") {
			relFile = m.File
		}
		relFile = filepath.ToSlash(relFile)
		if cfg.ShouldIgnorePath(relFile) {
			continue
		}

		findingID := orchestrator.GenerateID("ast-grep", m.RuleID, relFile, lineStart)
		if cfg.ShouldIgnoreFinding(findingID) {
			continue
		}

		snippet := strings.TrimSpace(m.Lines)
		f := orchestrator.Finding{
			ID:          findingID,
			Source:      "ast-grep",
			Engine:      orchestrator.EngineExternal,
			Category:    orchestrator.CategorySAST,
			Rule:        m.RuleID,
			Severity:    severityFromLevel(m.Severity),
			File:        relFile,
			LineStart:   lineStart,
			LineEnd:     lineEnd,
			Message:     strings.TrimSpace(m.Message),
			Snippet:     snippet,
			FirstSeen:   time.Now().UTC(),
			Fingerprint: orchestrator.GenerateFingerprint(orchestrator.CategorySAST, m.RuleID, relFile, snippet),
		}
		f.RiskScore = orchestrator.CalculateRiskScore(&f)
		f.FixSuggestion = orchestrator.GenerateRemediation(repoPath, &f)
		findings = append(findings, f)
	}

	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].LineStart != findings[j].LineStart {
			return findings[i].LineStart < findings[j].LineStart
		}
		return findings[i].Rule < findings[j].Rule
	})
	return findings, nil
}

func severityFromLevel(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "error":
		return orchestrator.SeverityHigh
	case "warning":
		return orchestrator.SeverityMedium
	case "info", "hint":
		return orchestrator.SeverityLow
	default:
		return orchestrator.SeverityMedium
	}
}

func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.Index(s, "\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		return s[:157] + "..."
	}
	return strconv.Quote(s)
}
