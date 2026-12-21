package semgrep

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/adapters"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/adapters/astgrep"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/config"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/orchestrator"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/rules"
)

// SemgrepAdapter executes Semgrep for static application security testing (SAST),
// with an embedded AST/pattern inspection engine when Semgrep is not installed.
type SemgrepAdapter struct{}

func New() *SemgrepAdapter {
	return &SemgrepAdapter{}
}

func (a *SemgrepAdapter) Name() string {
	return "semgrep"
}

// LitePatternCount is the number of hand-written regex rules in the embedded
// fallback engine. It is exported so coverage reporting can state honestly how
// narrow lite mode is instead of implying full SAST coverage (P-06).
const LitePatternCount = 29

func (a *SemgrepAdapter) Category() string {
	return orchestrator.CategorySAST
}

func (a *SemgrepAdapter) IsApplicable(discovery *orchestrator.DiscoveryResult) bool {
	return len(discovery.Languages) > 0
}

type semgrepOutput struct {
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line int `json:"line"`
			Col  int `json:"col"`
		} `json:"start"`
		End struct {
			Line int `json:"line"`
			Col  int `json:"col"`
		} `json:"end"`
		Extra struct {
			Message  string `json:"message"`
			Severity string `json:"severity"`
			Lines    string `json:"lines"`
			Metadata struct {
				CWE        interface{} `json:"cwe"`
				OWASP      interface{} `json:"owasp"`
				Category   string      `json:"category"`
				Confidence string      `json:"confidence"`
				CVSS       float64     `json:"cvss"`
			} `json:"metadata"`
		} `json:"extra"`
	} `json:"results"`
	Errors []struct {
		Level   string `json:"level"`
		Message string `json:"message"`
		Path    string `json:"path"`
	} `json:"errors"`
}

func (a *SemgrepAdapter) Run(ctx context.Context, repoPath string, cfg *config.Config, discovery *orchestrator.DiscoveryResult) ([]orchestrator.Finding, error) {
	if !cfg.Scanners.SAST.Enabled {
		return nil, nil
	}

	if cfg.Engine == "embedded" {
		return a.runNativeFallback(repoPath, cfg)
	}

	binPath, err := adapters.FindToolBinary("semgrep")
	if err != nil || binPath == "" {
		if cfg.Engine == "external" {
			return nil, fmt.Errorf("semgrep executable not found in PATH and engine is configured as 'external'")
		}
		return a.runStructuralFallback(ctx, repoPath, cfg)
	}

	return a.runCLI(ctx, binPath, repoPath, cfg)
}

// runStructuralFallback prefers ast-grep (Rust/tree-sitter, AST-aware) when Semgrep is
// not installed, and only then the embedded regex subset. ast-grep failing for any reason
// (missing rule support, unsupported language, bad exit) must never break the category,
// so it falls through to the regex engine.
func (a *SemgrepAdapter) runStructuralFallback(ctx context.Context, repoPath string, cfg *config.Config) ([]orchestrator.Finding, error) {
	if astgrep.Available() {
		if findings, err := astgrep.Scan(ctx, repoPath, cfg); err == nil {
			return findings, nil
		} else {
			fmt.Fprintf(os.Stderr, "semgrep: ast-grep unavailable for this run (%v), using embedded regex rules\n", err)
		}
	}
	return a.runNativeFallback(repoPath, cfg)
}

// resolveRulesConfig returns the Semgrep config to use. Sentinel's bundled rules are
// always extracted from the binary; a rules/ directory inside the scanned repository
// (or the working directory) is never trusted as configuration. An explicit ruleset
// (a registry pack or a path the user chose) replaces the bundle.
func resolveRulesConfig(repoPath string, cfg *config.Config) (string, func(), error) {
	if rs := cfg.Scanners.SAST.Ruleset; rs != "" && rs != "auto" {
		return rs, nil, nil
	}
	tmpDir, err := os.MkdirTemp("", "sentinel-rules-*")
	if err != nil {
		return "", nil, fmt.Errorf("cannot create rules directory: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }
	entries, err := rules.Content.ReadDir(".")
	if err != nil {
		cleanup()
		return "", nil, err
	}
	for _, entry := range entries {
		// resilience-*.yml belongs to the resilience adapter; running it here would
		// report every resilience issue twice.
		if entry.IsDir() || strings.HasPrefix(entry.Name(), "resilience") {
			continue
		}
		data, err := rules.Content.ReadFile(entry.Name())
		if err != nil {
			cleanup()
			return "", nil, err
		}
		if err := os.WriteFile(filepath.Join(tmpDir, entry.Name()), data, 0600); err != nil {
			cleanup()
			return "", nil, err
		}
	}
	return tmpDir, cleanup, nil
}

// confinedPath resolves rel inside root and reports false if the result (after
// following symlinks) escapes root.
func confinedPath(root, rel string) (string, bool) {
	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", false
	}
	full, err := filepath.EvalSymlinks(filepath.Join(root, rel))
	if err != nil {
		return "", false
	}
	r, err := filepath.Rel(rootReal, full)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", false
	}
	return full, true
}

var (
	warnedExtraRules = make(map[string]bool)
	warnedExtraMu    sync.Mutex
)

// resolveExtraRule resolves extraRule checking cfg.ConfigDir, repoPath, and cwd.
func resolveExtraRule(configDir, repoPath, extraRule string) (string, bool) {
	candidates := []string{}
	if filepath.IsAbs(extraRule) {
		candidates = append(candidates, extraRule)
	} else {
		if configDir != "" {
			candidates = append(candidates, filepath.Join(configDir, extraRule))
		}
		candidates = append(candidates, filepath.Join(repoPath, extraRule))
		candidates = append(candidates, extraRule)
	}

	for _, cand := range candidates {
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			abs, err := filepath.Abs(cand)
			if err == nil {
				return abs, true
			}
			return cand, true
		}
	}
	return "", false
}

// registryReachable is a quick probe so an offline or firewalled run does not wait
// for the full adapter timeout.
func registryReachable() bool {
	conn, err := net.DialTimeout("tcp", "semgrep.dev:443", 3*time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// Semgrep prefixes every rule ID with the directory of the config file it came from.
// The same rule can therefore arrive as "org-x", "rules.org-x" (from an extra_rules
// path) or "sentinel-rules-12345.org-x" (from the extracted bundle). Left unnormalised,
// each prefix hashes to a different finding ID and cross-tool correlation sees two
// distinct issues for one real problem (B-01).
//
// Rather than guessing at directory prefixes, canonicalise against the set of rule IDs
// Sentinel actually ships: if a returned ID ends with ".<known-rule>", it is that rule.
// Registry packs (p/default) are not in the set and are passed through untouched.
var (
	bundledRuleIDsOnce sync.Once
	bundledRuleIDs     map[string]struct{}
	bundledRuleIDSlice []string
	knownRuleIDPattern = regexp.MustCompile(`(?m)^\s*-\s*id:\s*([A-Za-z0-9_.\-]+)\s*$`)
)

// loadBundledRuleIDs parses every embedded, Semgrep-compatible rule pack once and
// records the declared rule IDs.
func loadBundledRuleIDs() {
	bundledRuleIDs = make(map[string]struct{})
	entries, err := rules.Content.ReadDir(".")
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yml") {
			continue
		}
		// Resilience rules are native and never executed by Semgrep.
		if strings.HasPrefix(entry.Name(), "resilience") {
			continue
		}
		data, err := rules.Content.ReadFile(entry.Name())
		if err != nil {
			continue
		}
		for _, m := range knownRuleIDPattern.FindAllSubmatch(data, -1) {
			id := string(m[1])
			if _, seen := bundledRuleIDs[id]; seen {
				continue
			}
			bundledRuleIDs[id] = struct{}{}
			bundledRuleIDSlice = append(bundledRuleIDSlice, id)
		}
	}
	// Longest first so that "org-jwt-none-algorithm-python" is matched before its
	// prefix "org-jwt-none-algorithm" when stripping a directory qualifier.
	sort.Slice(bundledRuleIDSlice, func(i, j int) bool {
		return len(bundledRuleIDSlice[i]) > len(bundledRuleIDSlice[j])
	})
}

// normalizeRuleID strips any directory prefix Semgrep added, resolving the ID back to
// the canonical bundled rule ID so findings stay stable and deduplicable across runs.
func normalizeRuleID(id string) string {
	bundledRuleIDsOnce.Do(loadBundledRuleIDs)

	if _, ok := bundledRuleIDs[id]; ok {
		return id
	}
	for _, known := range bundledRuleIDSlice {
		if strings.HasSuffix(id, "."+known) {
			return known
		}
	}
	// Unknown (e.g. registry pack) rule: drop the directory qualifier Semgrep added
	// so the ID is the pack's own rule ID and stays stable between runs.
	id = tempRulesPrefix.ReplaceAllString(id, "")
	return vendoredRulesPrefix.ReplaceAllString(id, "")
}

// tempRulesPrefix matches the volatile extraction directory Semgrep prepends to rule
// IDs when the rules were loaded from a generated temp directory.
var tempRulesPrefix = regexp.MustCompile(`^.*sentinel-rules-\d+\.`)

// vendoredRulesPrefix matches the qualifier Semgrep adds when a rule comes from the
// vendored pack at .sentinel/rules/*.json ("sentinel.rules.python.…").
var vendoredRulesPrefix = regexp.MustCompile(`^(?:\.?sentinel\.rules\.)+`)

func (a *SemgrepAdapter) runCLI(ctx context.Context, binPath, repoPath string, cfg *config.Config) ([]orchestrator.Finding, error) {
	// --disable-version-check stops Semgrep phoning home (and stalling when offline).
	args := []string{"scan", "--json", "--quiet", "--metrics=off", "--disable-version-check"}
	if !cfg.TrustRepo {
		args = append(args, "--disable-nosem")
	}

	ruleTarget, cleanupRules, err := resolveRulesConfig(repoPath, cfg)
	if err != nil {
		return nil, fmt.Errorf("semgrep rules: %w", err)
	}
	if cleanupRules != nil {
		defer cleanupRules()
	}
	args = append(args, "--config", ruleTarget)

	// Registry rules are fetched live and are NOT version-addressable: the registry
	// content changes without the Semgrep binary changing, so an implicit p/default
	// makes two scans of the same commit disagree (R-3). Fetch it only when the user
	// opts in with scanners.sast.use_registry.
	if rs := cfg.Scanners.SAST.Ruleset; (rs == "" || rs == "auto") && !cfg.Offline && cfg.Scanners.SAST.UseRegistry {
		if registryReachable() {
			args = append(args, "--config", "p/default")
		} else {
			fmt.Fprintln(os.Stderr, "semgrep: registry unreachable, running bundled rules only")
		}
	}

	// Configured packs: a local file (for example a pack vendored by
	// `sentinel rules sync`) is always usable, including offline. Only a bare
	// registry pack name needs the network.
	for _, pack := range cfg.Scanners.SAST.Packs {
		pack = strings.TrimSpace(pack)
		if pack == "" {
			continue
		}
		if resolved, ok := resolveExtraRule(cfg.ConfigDir, repoPath, pack); ok {
			args = append(args, "--config", resolved)
			continue
		}
		if cfg.Offline {
			fmt.Fprintf(os.Stderr, "semgrep: skipping registry pack %q in offline mode\n", pack)
			continue
		}
		if !registryReachable() {
			fmt.Fprintf(os.Stderr, "semgrep: registry unreachable, skipping registry pack %q\n", pack)
			continue
		}
		args = append(args, "--config", pack)
	}

	for _, extraRule := range cfg.Scanners.SAST.ExtraRules {
		resolvedPath, ok := resolveExtraRule(cfg.ConfigDir, repoPath, extraRule)
		if !ok {
			warnedExtraMu.Lock()
			if !warnedExtraRules[extraRule] {
				warnedExtraRules[extraRule] = true
				fmt.Fprintf(os.Stderr, "semgrep: ignoring extra rule %q (missing or not found in config dir / repo)\n", extraRule)
			}
			warnedExtraMu.Unlock()
			continue
		}
		args = append(args, "--config", resolvedPath)
	}

	args = append(args, repoPath)

	toolRes, err := adapters.RunTool(ctx, binPath, args...)
	if err != nil {
		return nil, fmt.Errorf("semgrep failed to execute: %w", err)
	}

	// Exit code 0 (clean) and exit code 1 (findings found) are standard. 2+ is a runtime error.
	if toolRes.ExitCode >= 2 {
		logPath := adapters.LogEngineStderr(repoPath, "semgrep", toolRes.Stderr)
		logSuffix := ""
		if logPath != "" {
			logSuffix = fmt.Sprintf(" (details: %s)", logPath)
		}

		// P-02: If stdout parses as Semgrep JSON and contains results, return partial findings with ErrPartial
		var rawReport semgrepOutput
		if len(toolRes.Stdout) > 0 && json.Unmarshal(toolRes.Stdout, &rawReport) == nil && len(rawReport.Results) > 0 {
			findings, pErr := ParseOutput(toolRes.Stdout, repoPath, cfg)
			if pErr == nil && len(findings) > 0 {
				var parseErrs []string
				for _, e := range rawReport.Errors {
					parseErrs = append(parseErrs, fmt.Sprintf("%s: %s", e.Path, e.Message))
				}
				errLine := strings.TrimSpace(string(toolRes.Stderr))
				if idx := strings.Index(errLine, "\n"); idx != -1 {
					errLine = strings.TrimSpace(errLine[:idx])
				}
				if errLine != "" {
					parseErrs = append(parseErrs, errLine)
				}
				return findings, fmt.Errorf("%w: semgrep exit %d: %s%s", orchestrator.ErrPartial, toolRes.ExitCode, strings.Join(parseErrs, "; "), logSuffix)
			}
		}

		errLine := strings.TrimSpace(string(toolRes.Stderr))
		if idx := strings.Index(errLine, "\n"); idx != -1 {
			errLine = strings.TrimSpace(errLine[:idx])
		}
		if len(errLine) > 120 {
			errLine = errLine[:117] + "..."
		}
		return nil, fmt.Errorf("semgrep exited with error code %d: %s%s", toolRes.ExitCode, errLine, logSuffix)
	}

	var rawReport semgrepOutput
	if err := json.Unmarshal(toolRes.Stdout, &rawReport); err == nil && len(rawReport.Errors) > 0 {
		var parseErrs []string
		for _, e := range rawReport.Errors {
			if strings.ToLower(e.Level) == "error" {
				parseErrs = append(parseErrs, fmt.Sprintf("%s: %s", e.Path, e.Message))
			}
		}
		findings, pErr := ParseOutput(toolRes.Stdout, repoPath, cfg)
		if pErr != nil {
			return nil, pErr
		}
		if len(parseErrs) > 0 {
			return findings, fmt.Errorf("%w: %s", orchestrator.ErrPartial, strings.Join(parseErrs, "; "))
		}
		return findings, nil
	}

	return ParseOutput(toolRes.Stdout, repoPath, cfg)
}

// ParseOutput parses raw JSON from Semgrep and maps it into normalized findings.
func ParseOutput(data []byte, repoPath string, cfg *config.Config) ([]orchestrator.Finding, error) {
	var report semgrepOutput
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("failed to parse semgrep JSON output: %w", err)
	}

	findings := make([]orchestrator.Finding, 0, len(report.Results))
	for _, res := range report.Results {
		// A result with no file or a non-positive line cannot be located in the source
		// tree. Semgrep never emits this, but a patched or compromised engine can, and a
		// negative line would propagate into SARIF, the terminal renderer and the risk
		// scorer. Drop it rather than reporting an unactionable finding (found by
		// FuzzParseOutput).
		if res.Start.Line <= 0 || strings.TrimSpace(res.Path) == "" {
			continue
		}

		relFile, _ := filepath.Rel(repoPath, res.Path)
		if relFile == "" {
			relFile = res.Path
		}
		relFile = filepath.ToSlash(relFile)

		if cfg.ShouldIgnorePath(relFile) {
			continue
		}

		res.CheckID = normalizeRuleID(res.CheckID)
		findingID := orchestrator.GenerateID("semgrep", res.CheckID, relFile, res.Start.Line)
		if cfg.ShouldIgnoreFinding(findingID) {
			continue
		}

		sev := orchestrator.SeverityMedium
		switch strings.ToUpper(res.Extra.Severity) {
		case "ERROR":
			sev = orchestrator.SeverityHigh
		case "WARNING":
			sev = orchestrator.SeverityMedium
		case "INFO":
			sev = orchestrator.SeverityLow
		}

		// A rule with no CWE metadata has no CWE. Defaulting to CWE-20 (Improper Input
		// Validation) invented a classification the rule never made (R-8).
		cweStr := ""
		if res.Extra.Metadata.CWE != nil {
			cweStr = fmt.Sprintf("%v", res.Extra.Metadata.CWE)
		}

		owaspStr := ""
		if res.Extra.Metadata.OWASP != nil {
			owaspStr = fmt.Sprintf("%v", res.Extra.Metadata.OWASP)
		}

		category := orchestrator.CategorySAST
		catLower := strings.ToLower(res.Extra.Metadata.Category)
		checkLower := strings.ToLower(res.CheckID)
		if catLower == "secret" || catLower == "secrets" ||
			strings.Contains(checkLower, "secret") ||
			strings.Contains(checkLower, "credential") ||
			strings.Contains(checkLower, "hardcoded-token") ||
			strings.Contains(checkLower, "hardcoded-key") {
			category = orchestrator.CategorySecret
		}
		// Rules about infrastructure configuration belong to the IaC category no matter
		// which engine matched them. Without this the same Dockerfile:1 defect was 'iac'
		// when reported by Trivy and 'sast' when reported by Semgrep, so per-category
		// counts depended on which engine finished first (R-1).
		if category == orchestrator.CategorySAST &&
			(strings.Contains(checkLower, "docker") ||
				strings.Contains(checkLower, "terraform") ||
				strings.Contains(checkLower, "k8s") ||
				strings.Contains(checkLower, "kubernetes") ||
				strings.Contains(checkLower, "github-action") ||
				strings.Contains(checkLower, "gha-") ||
				catLower == "infrastructure") {
			category = orchestrator.CategoryIaC
		}

		snippet := strings.TrimSpace(res.Extra.Lines)
		if snippet == "requires login" {
			snippet = ""
		}
		if category == orchestrator.CategorySecret {
			snippet = "[REDACTED_SECRET]"
		}

		f := orchestrator.Finding{
			ID:          findingID,
			Source:      "semgrep",
			Engine:      orchestrator.EngineExternal,
			Category:    category,
			Rule:        res.CheckID,
			Severity:    sev,
			CWE:         cweStr,
			OWASP:       owaspStr,
			CVSS:        res.Extra.Metadata.CVSS,
			File:        relFile,
			LineStart:   res.Start.Line,
			LineEnd:     res.End.Line,
			Message:     res.Extra.Message,
			Snippet:     snippet,
			FirstSeen:   time.Now().UTC(),
			Fingerprint: orchestrator.GenerateFingerprint(category, res.CheckID, relFile, snippet),
		}
		f.RiskScore = orchestrator.CalculateRiskScore(&f)
		f.FixSuggestion = orchestrator.GenerateRemediation(repoPath, &f)
		findings = append(findings, f)
	}

	return findings, nil
}

type sastRule struct {
	ID       string
	Severity string
	CWE      string
	Message  string
	Pattern  *regexp.Regexp
	Exts     []string
}

func (a *SemgrepAdapter) runNativeFallback(repoPath string, cfg *config.Config) ([]orchestrator.Finding, error) {
	// The embedded engine is a deliberately narrow regex subset. It cannot perform
	// taint tracking or inter-procedural analysis, so its findings must not be
	// presented as equivalent to a Semgrep run.
	rules := []sastRule{
		{
			ID:       "sast-sql-injection-concat",
			Severity: orchestrator.SeverityHigh,
			CWE:      "CWE-89",
			Message:  "Potential SQL Injection: detected dynamic string concatenation or formatting inside database query call",
			Pattern:  regexp.MustCompile(`(?i)(?:const|let|var)?\s*[a-zA-Z0-9_]*(?:query|sql|q)\s*=\s*["'].*(?:SELECT|INSERT|UPDATE|DELETE).*\+|(?:db\.(?:Query|Exec|QueryRow|Raw|query|execute)|cursor\.execute)\s*\(\s*(?:fmt\.Sprintf|["'].*\+.*["']|` + "`" + `.*\$` + "`" + `)`),
			Exts:     []string{".go", ".js", ".ts", ".py"},
		},
		{
			ID:       "sast-command-injection",
			Severity: orchestrator.SeverityCritical,
			CWE:      "CWE-78",
			Message:  "Potential Command Injection: subprocess or shell execution invoked with unescaped variable",
			Pattern:  regexp.MustCompile(`(?i)(?:exec\.Command|os\.system|child_process\.exec|subprocess\.(?:Popen|call|run|check_output))\s*\([^"'\)]+|subprocess\.(?:Popen|call|run|check_output)\s*\(.*shell\s*=\s*True`),
			Exts:     []string{".go", ".js", ".ts", ".py"},
		},
		{
			ID:       "sast-tls-skip-verify",
			Severity: orchestrator.SeverityHigh,
			CWE:      "CWE-295",
			Message:  "Disabled TLS certificate validation detected (insecure TLS verification enabled)",
			Pattern:  regexp.MustCompile(`(?i)(?:InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|verify\s*=\s*False)`),
			Exts:     []string{".go", ".js", ".ts", ".py"},
		},
		{
			ID:       "sast-insecure-eval",
			Severity: orchestrator.SeverityCritical,
			CWE:      "CWE-95",
			Message:  "Use of eval() or dynamic code execution on variable input",
			Pattern:  regexp.MustCompile(`(?i)\beval\s*\([a-zA-Z0-9_\$]+\)`),
			Exts:     []string{".js", ".ts", ".py"},
		},
		{
			ID:       "sast-path-traversal",
			Severity: orchestrator.SeverityHigh,
			CWE:      "CWE-22",
			Message:  "Potential Path Traversal: user input directly used in filesystem path without filepath.Clean or boundary check",
			Pattern:  regexp.MustCompile(`(?i)(?:os\.Open|ioutil\.ReadFile|fs\.readFile|open)\s*\(\s*(?:req\.|r\.URL|request\.|param|filename|filepath\.Join\([^,]+,\s*[a-zA-Z0-9_]+\))`),
			Exts:     []string{".go", ".js", ".ts", ".py"},
		},
		{
			ID:       "sast-weak-crypto-md5-sha1",
			Severity: orchestrator.SeverityHigh,
			CWE:      "CWE-327",
			Message:  "Use of broken or weak cryptographic hashing algorithm (MD5/SHA-1)",
			Pattern:  regexp.MustCompile(`(?i)(?:crypto\.createHash\(\s*["'](?:md5|sha1)["']|md5\.New\(\)|hashlib\.(?:md5|sha1)\(\)|des\.NewCipher)`),
			Exts:     []string{".go", ".js", ".ts", ".py"},
		},
		{
			ID:       "sast-insecure-random",
			Severity: orchestrator.SeverityMedium,
			CWE:      "CWE-338",
			Message:  "Use of cryptographically insecure pseudo-random number generator for security context",
			Pattern:  regexp.MustCompile(`(?i)(?:rand\.Intn?\(|random\.random\(|Math\.random\(\))`),
			Exts:     []string{".go", ".js", ".ts", ".py"},
		},
		{
			ID:       "sast-jwt-none-algorithm",
			Severity: orchestrator.SeverityCritical,
			CWE:      "CWE-327",
			Message:  "Insecure JWT configuration permitting 'none' algorithm disables signature verification",
			Pattern:  regexp.MustCompile(`(?i)(?:algorithms\s*=\s*\[\s*["']none["']\s*\]|jwt\.SigningMethodNone|algorithm\s*:\s*["']none["']|Algorithm\.none\(\))`),
			Exts:     []string{".go", ".js", ".ts", ".py"},
		},
		{
			ID:       "sast-unsafe-deserialization",
			Severity: orchestrator.SeverityCritical,
			CWE:      "CWE-502",
			Message:  "Unsafe object deserialization from untrusted data",
			Pattern:  regexp.MustCompile(`(?i)(?:pickle\.loads?\(|yaml\.(?:unsafe_load|load\s*\([^,\)]+\)))`),
			Exts:     []string{".py"},
		},
		{
			ID:       "sast-open-redirect",
			Severity: orchestrator.SeverityMedium,
			CWE:      "CWE-601",
			Message:  "Unvalidated open redirect to user-controlled URL",
			Pattern:  regexp.MustCompile(`(?i)(?:res\.redirect\s*\(\s*req\.|http\.Redirect\s*\(.*r\.URL|redirect\s*\(\s*request\.)`),
			Exts:     []string{".go", ".js", ".ts", ".py"},
		},
		{
			ID:       "sast-ssrf",
			Severity: orchestrator.SeverityHigh,
			CWE:      "CWE-918",
			Message:  "Server-Side Request Forgery: outbound HTTP request with user-controlled destination",
			Pattern:  regexp.MustCompile(`(?i)(?:requests\.(?:get|post)\s*\(\s*request\.|axios\.(?:get|post)\s*\(\s*req\.|http\.Get\s*\(\s*r\.URL)`),
			Exts:     []string{".go", ".js", ".ts", ".py"},
		},
		{
			ID:       "sast-xss-innerhtml",
			Severity: orchestrator.SeverityHigh,
			CWE:      "CWE-79",
			Message:  "Potential Cross-Site Scripting (XSS) via raw innerHTML assignment",
			Pattern:  regexp.MustCompile(`(?i)(?:\.innerHTML\s*=\s*|dangerouslySetInnerHTML)`),
			Exts:     []string{".js", ".ts"},
		},
		{
			ID:       "sast-ssti",
			Severity: orchestrator.SeverityHigh,
			CWE:      "CWE-1336",
			Message:  "Server-Side Template Injection: user input directly rendered in template engine",
			Pattern:  regexp.MustCompile(`(?i)(?:render_template_string\s*\(|ejs\.render\s*\(|Template\([^)]+\)\.render\()`),
			Exts:     []string{".js", ".ts", ".py"},
		},
		{
			ID:       "sast-cors-wildcard",
			Severity: orchestrator.SeverityMedium,
			CWE:      "CWE-346",
			Message:  "CORS policy combines wildcard origin with allowed credentials",
			Pattern:  regexp.MustCompile(`(?i)(?:origin\s*:\s*["']\*["'].*credentials\s*:\s*true|credentials\s*:\s*true.*origin\s*:\s*["']\*["'])`),
			Exts:     []string{".js", ".ts"},
		},
		{
			ID:       "sast-xxe-processing",
			Severity: orchestrator.SeverityHigh,
			CWE:      "CWE-611",
			Message:  "XML parser configured with external entity resolution allows XXE attacks",
			Pattern:  regexp.MustCompile(`(?i)(?:XMLParser\s*\(.*resolve_entities\s*=\s*True|xml\.sax\.make_parser)`),
			Exts:     []string{".py"},
		},

		// --- PHP ---
		{
			ID:       "sast-php-sql-injection-concat",
			Severity: orchestrator.SeverityHigh,
			CWE:      "CWE-89",
			Message:  "Potential SQL Injection: PDO/mysqli query built by string concatenation",
			Pattern:  regexp.MustCompile(`(?i)->(?:query|exec)\s*\(\s*["'][^"']*["']\s*\.`),
			Exts:     []string{".php"},
		},
		{
			ID:       "sast-php-command-injection",
			Severity: orchestrator.SeverityCritical,
			CWE:      "CWE-78",
			Message:  "Potential Command Injection: shell execution with a variable argument",
			Pattern:  regexp.MustCompile(`(?i)\b(?:shell_exec|system|exec|passthru|popen)\s*\(\s*\$`),
			Exts:     []string{".php"},
		},
		{
			ID:       "sast-php-unsafe-unserialize",
			Severity: orchestrator.SeverityCritical,
			CWE:      "CWE-502",
			Message:  "Unsafe PHP object deserialization via unserialize()",
			Pattern:  regexp.MustCompile(`(?i)\bunserialize\s*\(`),
			Exts:     []string{".php"},
		},
		{
			ID:       "sast-php-weak-crypto-md5",
			Severity: orchestrator.SeverityHigh,
			CWE:      "CWE-327",
			Message:  "Use of broken hashing algorithm (md5/sha1) in PHP",
			Pattern:  regexp.MustCompile(`(?i)\b(?:md5|sha1)\s*\(`),
			Exts:     []string{".php"},
		},
		{
			ID:       "sast-php-path-traversal",
			Severity: orchestrator.SeverityHigh,
			CWE:      "CWE-22",
			Message:  "Potential Path Traversal: file function called with a variable path",
			Pattern:  regexp.MustCompile(`(?i)\b(?:file_get_contents|fopen|readfile)\s*\(\s*\$`),
			Exts:     []string{".php"},
		},

		// --- Ruby ---
		{
			ID:       "sast-ruby-sql-injection-concat",
			Severity: orchestrator.SeverityHigh,
			CWE:      "CWE-89",
			Message:  "Potential SQL Injection: query built by string concatenation in Ruby",
			Pattern:  regexp.MustCompile(`(?i)\.execute\s*\(\s*["'][^"']*["']\s*\+`),
			Exts:     []string{".rb"},
		},
		{
			ID:       "sast-ruby-command-injection",
			Severity: orchestrator.SeverityCritical,
			CWE:      "CWE-78",
			Message:  "Potential Command Injection: shell command built by concatenation",
			Pattern:  regexp.MustCompile(`(?i)\b(?:system|exec|spawn)\s*\(\s*["'][^"']*["']\s*\+`),
			Exts:     []string{".rb"},
		},
		{
			ID:       "sast-ruby-unsafe-marshal",
			Severity: orchestrator.SeverityCritical,
			CWE:      "CWE-502",
			Message:  "Unsafe deserialization: Marshal.load constructs arbitrary Ruby objects",
			Pattern:  regexp.MustCompile(`(?i)\bMarshal\.load\s*\(`),
			Exts:     []string{".rb"},
		},
		{
			ID:       "sast-ruby-weak-crypto-md5",
			Severity: orchestrator.SeverityHigh,
			CWE:      "CWE-327",
			Message:  "Use of broken hashing algorithm (Digest::MD5) in Ruby",
			Pattern:  regexp.MustCompile(`(?i)\bDigest::(?:MD5|SHA1)\b`),
			Exts:     []string{".rb"},
		},
		{
			ID:       "sast-ruby-yaml-load",
			Severity: orchestrator.SeverityHigh,
			CWE:      "CWE-502",
			Message:  "Unsafe YAML load that can instantiate arbitrary objects",
			Pattern:  regexp.MustCompile(`(?i)\bYAML\.load\s*\(\s*[^,\)]+\s*\)`),
			Exts:     []string{".rb"},
		},

		// --- Java ---
		{
			ID:       "sast-java-sql-injection-concat",
			Severity: orchestrator.SeverityHigh,
			CWE:      "CWE-89",
			Message:  "Potential SQL Injection: JDBC query built by string concatenation",
			Pattern:  regexp.MustCompile(`(?i)\.execute(?:Query|Update)?\s*\(\s*"[^"]*"\s*\+`),
			Exts:     []string{".java"},
		},
		{
			ID:       "sast-java-command-injection",
			Severity: orchestrator.SeverityCritical,
			CWE:      "CWE-78",
			Message:  "Potential Command Injection: Runtime.exec with a concatenated command",
			Pattern:  regexp.MustCompile(`(?i)Runtime\.getRuntime\(\)\.exec\s*\(\s*"[^"]*"\s*\+`),
			Exts:     []string{".java"},
		},
		{
			ID:       "sast-java-unsafe-deserialization",
			Severity: orchestrator.SeverityCritical,
			CWE:      "CWE-502",
			Message:  "Unsafe Java deserialization via ObjectInputStream.readObject()",
			Pattern:  regexp.MustCompile(`(?i)\.readObject\s*\(\s*\)`),
			Exts:     []string{".java"},
		},
		{
			ID:       "sast-java-weak-crypto-md5",
			Severity: orchestrator.SeverityHigh,
			CWE:      "CWE-327",
			Message:  "Use of broken hashing algorithm (MD5/SHA-1) in Java",
			Pattern:  regexp.MustCompile(`(?i)MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']`),
			Exts:     []string{".java"},
		},
	}

	var findings []orchestrator.Finding

	err := filepath.Walk(repoPath, func(path string, info os.FileInfo, err error) error {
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

		rel, _ := filepath.Rel(repoPath, path)
		rel = filepath.ToSlash(rel)

		if cfg.ShouldIgnorePath(rel) {
			return nil
		}

		ext := strings.ToLower(filepath.Ext(path))

		file, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer file.Close()

		scanner := bufio.NewScanner(file)
		lineNum := 0
		for scanner.Scan() {
			lineNum++
			line := scanner.Text()

			for _, r := range rules {
				extMatch := false
				for _, e := range r.Exts {
					if e == ext {
						extMatch = true
						break
					}
				}
				if !extMatch {
					continue
				}

				if r.Pattern.MatchString(line) {
					findingID := orchestrator.GenerateID("semgrep", r.ID, rel, lineNum)
					if cfg.ShouldIgnoreFinding(findingID) {
						continue
					}

					f := orchestrator.Finding{
						ID:          findingID,
						Source:      "semgrep",
						Engine:      orchestrator.EngineEmbedded,
						Category:    orchestrator.CategorySAST,
						Rule:        r.ID,
						Severity:    r.Severity,
						CWE:         r.CWE,
						OWASP:       "A03:2021-Injection",
						CVSS:        7.8,
						File:        rel,
						LineStart:   lineNum,
						LineEnd:     lineNum,
						Message:     fmt.Sprintf("%s: %s", r.Message, strings.TrimSpace(line)),
						Snippet:     strings.TrimSpace(line),
						FirstSeen:   time.Now().UTC(),
						Fingerprint: orchestrator.GenerateFingerprint(orchestrator.CategorySAST, r.ID, rel, strings.TrimSpace(line)),
					}
					f.RiskScore = orchestrator.CalculateRiskScore(&f)
					f.FixSuggestion = orchestrator.GenerateRemediation(repoPath, &f)
					findings = append(findings, f)
				}
			}
		}
		if err := scanner.Err(); err != nil {
			return nil
		}

		return nil
	})

	return findings, err
}
