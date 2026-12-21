package orchestrator

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// RuleTaxonomy maps tool-specific rule IDs to a canonical issue key (P-14). Two tools
// that describe the same underlying defect must map to the same key so correlation can
// merge them instead of reporting the issue twice.
var RuleTaxonomy = map[string]string{
	// --- Dockerfile / container misconfiguration ---
	// Trivy emits "DS-0001"; older builds used "AVD-DS-0001". Both are registered.
	"avd-ds-0001":                       "docker-latest-tag",
	"ds-0001":                           "docker-latest-tag",
	"ds001":                             "docker-latest-tag",
	"org-supplychain-docker-latest-tag": "docker-latest-tag",
	"docker-latest-tag":                 "docker-latest-tag",

	"avd-ds-0002":                      "docker-run-as-root",
	"ds-0002":                          "docker-run-as-root",
	"ds002":                            "docker-run-as-root",
	"org-supplychain-docker-root-user": "docker-run-as-root",
	"docker-run-as-root":               "docker-run-as-root",

	"avd-ds-0026":                           "docker-missing-healthcheck",
	"ds-0026":                               "docker-missing-healthcheck",
	"ds026":                                 "docker-missing-healthcheck",
	"org-supplychain-docker-no-healthcheck": "docker-missing-healthcheck",
	"docker-missing-healthcheck":            "docker-missing-healthcheck",

	// --- Secrets ---
	"github-pat":                    "secret-github-pat",
	"aws-access-key-id":             "secret-aws-access-key",
	"aws-secret-access-key":         "secret-aws-secret-key",
	"slack-bot-token":               "secret-slack-token",
	"slack-webhook-url":             "secret-slack-webhook",
	"org-hardcoded-github-token":    "secret-github-pat",
	"org-hardcoded-aws-credentials": "secret-aws-access-key",
	"org-hardcoded-slack-webhook":   "secret-slack-webhook",

	// --- Injection ---
	"org-js-sql-injection-concat":        "sast-sql-injection",
	"org-go-sql-injection-concat":        "sast-sql-injection",
	"org-go-sql-injection-sprintf":       "sast-sql-injection",
	"org-python-sql-injection-format":    "sast-sql-injection",
	"org-java-sql-injection-concat":      "sast-sql-injection",
	"org-js-command-injection-exec":      "sast-command-injection",
	"org-go-command-injection-sh":        "sast-command-injection",
	"org-python-command-injection-shell": "sast-command-injection",
	"org-java-command-injection-runtime": "sast-command-injection",

	// --- Transport / TLS ---
	"org-go-insecure-skip-verify":      "sast-tls-verify-disabled",
	"org-python-requests-verify-false": "sast-tls-verify-disabled",
	"org-js-reject-unauthorized-false": "sast-tls-verify-disabled",

	// --- Registry pack (p/default) equivalents of the bundled rules above.
	// Observed on testdata/vulnerable-app: the same defect was reported twice, once by
	// the bundled rule and once by the registry rule, because the registry IDs were not
	// in the taxonomy. Keys are the normalised rule IDs (no "sentinel.rules." prefix).
	"python.lang.security.audit.subprocess-shell-true.subprocess-shell-true":                                      "sast-command-injection",
	"python.requests.security.disabled-cert-validation.disabled-cert-validation":                                  "sast-tls-verify-disabled",
	"problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification.bypass-tls-verification":            "sast-tls-verify-disabled",
	"javascript.lang.security.detect-child-process.detect-child-process":                                          "sast-command-injection",
	"javascript.lang.security.detect-eval-with-expression.detect-eval-with-expression":                            "sast-code-injection",
	"javascript.browser.security.eval-detected.eval-detected":                                                     "sast-code-injection",
	"dockerfile.security.missing-user.missing-user":                                                               "docker-run-as-root",
	"dockerfile.security.missing-user-entrypoint.missing-user-entrypoint":                                         "docker-run-as-root",
	"go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter":              "sast-xss",
	"go.lang.security.audit.crypto.missing-ssl-minversion.missing-ssl-minversion":                                 "sast-tls-min-version",
	"go.lang.security.audit.net.use-tls.use-tls":                                                                  "sast-tls-verify-disabled",
	"javascript.express.security.audit.express-check-csurf-middleware-usage.express-check-csurf-middleware-usage": "sast-csrf-missing",
	"python.django.security.injection.sql.sql-injection-db-cursor-execute.sql-injection-db-cursor-execute":        "sast-sql-injection",
	"python.django.security.audit.raw-query.avoid-raw-sql":                                                        "sast-sql-injection",
	"java.lang.security.audit.formatted-sql-string.formatted-sql-string":                                          "sast-sql-injection",
	"java.lang.security.audit.sqli.jdbc-sqli.jdbc-sqli":                                                           "sast-sql-injection",

	// --- PHP / Ruby / Java embedded fallback rules (Phase 4.2) ---
	"sast-php-sql-injection-concat":    "sast-sql-injection",
	"sast-php-command-injection":       "sast-command-injection",
	"sast-php-unsafe-unserialize":      "sast-deserialization",
	"sast-php-weak-crypto-md5":         "sast-weak-crypto",
	"sast-php-path-traversal":          "sast-path-traversal",
	"sast-ruby-sql-injection-concat":   "sast-sql-injection",
	"sast-ruby-command-injection":      "sast-command-injection",
	"sast-ruby-unsafe-marshal":         "sast-deserialization",
	"sast-ruby-weak-crypto-md5":        "sast-weak-crypto",
	"sast-ruby-yaml-load":              "sast-deserialization",
	"sast-java-sql-injection-concat":   "sast-sql-injection",
	"sast-java-command-injection":      "sast-command-injection",
	"sast-java-unsafe-deserialization": "sast-deserialization",
	"sast-java-weak-crypto-md5":        "sast-weak-crypto",

	// --- ast-grep structural fallback rules (Phase 4.1) ---
	"js-eval-dynamic":        "sast-code-injection",
	"js-child-process-exec":  "sast-command-injection",
	"js-innerhtml-assign":    "sast-xss",
	"go-exec-command":        "sast-command-injection",
	"go-sql-concat":          "sast-sql-injection",
	"py-subprocess-shell":    "sast-command-injection",
	"py-pickle-loads":        "sast-deserialization",
	"py-yaml-unsafe-load":    "sast-deserialization",
	"ts-reject-unauthorized": "sast-tls-verify-disabled",
}

// CanonicalIssueType resolves a rule into a canonical taxonomy issue key. Lookup is
// tolerant of the directory qualifier Semgrep adds ("rules.org-x"), of "avd-" prefixes,
// and of zero-padding differences ("DS-0001" vs "DS001") (B-02).
func CanonicalIssueType(category, rule string) string {
	lower := strings.ToLower(strings.TrimSpace(rule))
	if lower == "" {
		return ""
	}

	candidates := []string{lower}

	// Strip any directory qualifier: "rules.org-x" -> "org-x".
	if idx := strings.LastIndex(lower, "."); idx != -1 && idx < len(lower)-1 {
		candidates = append(candidates, lower[idx+1:])
	}

	// Normalise the Trivy "avd-ds-NNNN" / "ds-NNNN" / "dsNNN" family to a single form.
	for _, c := range candidates {
		trimmed := strings.TrimPrefix(c, "avd-")
		candidates = append(candidates, trimmed)
		if strings.HasPrefix(trimmed, "ds-") || strings.HasPrefix(trimmed, "ds0") {
			digits := strings.TrimLeft(trimmed, "ds-")
			digits = strings.TrimPrefix(digits, "ds")
			candidates = append(candidates, "ds-"+digits, "ds"+digits)
		}
	}

	for _, c := range candidates {
		if canon, ok := RuleTaxonomy[c]; ok {
			return canon
		}
	}
	return ""
}

// sourcePriority fixes which tool is authoritative when two engines report the same
// defect, and the order tool names are joined into Finding.Source. It replaces the old
// "whichever goroutine finished first wins" behaviour, which made the surviving finding
// ID, rule, category and message change between runs (R-1).
var sourcePriority = map[string]int{
	"gitleaks":    10,
	"osv":         20,
	"trivy":       30,
	"semgrep":     40,
	"govulncheck": 50,
	"nuclei":      60,
	"resilience":  70,
}

func sourceRank(name string) int {
	if r, ok := sourcePriority[name]; ok {
		return r
	}
	if name == "" {
		return 1000
	}
	return 500
}

// splitSources expands a "+"-joined Source string into individual tool names.
func splitSources(f Finding) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, dup := seen[s]; dup {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	for _, s := range f.Sources {
		for _, part := range strings.Split(s, "+") {
			add(part)
		}
	}
	for _, part := range strings.Split(f.Source, "+") {
		add(part)
	}
	return out
}

// canonicalSources dedupes and orders tool names by sourcePriority so the joined
// Finding.Source string never depends on arrival order.
func canonicalSources(names []string) []string {
	uniq := make(map[string]struct{}, len(names))
	out := make([]string, 0, len(names))
	for _, n := range names {
		if n == "" {
			continue
		}
		if _, dup := uniq[n]; dup {
			continue
		}
		uniq[n] = struct{}{}
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := sourceRank(out[i]), sourceRank(out[j])
		if ri != rj {
			return ri < rj
		}
		return out[i] < out[j]
	})
	return out
}

// primarySource is the authoritative tool name for a finding.
func primarySource(f *Finding) string {
	srcs := canonicalSources(splitSources(*f))
	if len(srcs) == 0 {
		return ""
	}
	return srcs[0]
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

// compareForMerge orders findings so the merge base is chosen by authority, then by a
// stable tiebreak, and never by the order adapter goroutines happened to finish.
func compareForMerge(a, b *Finding) int {
	pa, pb := primarySource(a), primarySource(b)
	if c := cmpInt(sourceRank(pa), sourceRank(pb)); c != 0 {
		return c
	}
	if c := strings.Compare(pa, pb); c != 0 {
		return c
	}
	if c := strings.Compare(a.Rule, b.Rule); c != 0 {
		return c
	}
	if c := strings.Compare(a.File, b.File); c != 0 {
		return c
	}
	if c := cmpInt(a.LineStart, b.LineStart); c != 0 {
		return c
	}
	if c := strings.Compare(a.Category, b.Category); c != 0 {
		return c
	}
	if c := strings.Compare(a.Message, b.Message); c != 0 {
		return c
	}
	if c := strings.Compare(a.Fingerprint, b.Fingerprint); c != 0 {
		return c
	}
	return strings.Compare(a.ID, b.ID)
}

// compareFindings gives every consumer the same total order: highest severity first,
// then file, line, rule, category and id.
func compareFindings(a, b *Finding) int {
	if c := cmpInt(SeverityRank(b.Severity), SeverityRank(a.Severity)); c != 0 {
		return c
	}
	if c := strings.Compare(a.File, b.File); c != 0 {
		return c
	}
	if c := cmpInt(a.LineStart, b.LineStart); c != 0 {
		return c
	}
	if c := strings.Compare(a.Rule, b.Rule); c != 0 {
		return c
	}
	if c := strings.Compare(a.Category, b.Category); c != 0 {
		return c
	}
	return strings.Compare(a.ID, b.ID)
}

// SortFindings puts a finding slice in a stable, total order.
func SortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		return compareFindings(&findings[i], &findings[j]) < 0
	})
}

// CorrelateAndDeduplicate merges findings across multiple scanners, removes duplicate
// alerts for the same vulnerability/file/line, and keeps the highest severity and richest remediation.
//
// The result is deterministic: the same inputs always produce the same base finding,
// the same joined Source string and the same ordering, regardless of which scanner
// returned first.
func CorrelateAndDeduplicate(findings []Finding) []Finding {
	if len(findings) == 0 {
		return findings
	}

	// Work on a copy: callers keep using their slice and normalisation must not mutate it.
	work := make([]Finding, len(findings))
	copy(work, findings)

	for i := range work {
		f := &work[i]
		f.File = filepath.ToSlash(f.File)

		// Set default first seen if zero
		if f.FirstSeen.IsZero() {
			f.FirstSeen = time.Now().UTC()
		}

		// Ensure deterministic fingerprint
		if f.Fingerprint == "" {
			f.Fingerprint = GenerateFingerprint(f.Category, f.Rule, f.File, f.Message)
		}

		if len(f.Sources) == 0 {
			f.Sources = splitSources(*f)
		}
	}

	// Deterministic merge base: the authoritative engine for the finding comes first
	// regardless of which adapter goroutine returned first (R-1).
	sort.SliceStable(work, func(i, j int) bool {
		return compareForMerge(&work[i], &work[j]) < 0
	})

	merged := make(map[string]*Finding)
	order := make([]string, 0)

	for i := range work {
		f := work[i]

		// Construct primary key using canonical taxonomy (P-14)
		var key string
		canonType := CanonicalIssueType(f.Category, f.Rule)
		if f.Category == CategorySecret && f.File != "" && f.LineStart > 0 {
			// Merge cross-tool reports of the same secret on a line (e.g. gitleaks + semgrep
			// where one side uses "[REDACTED_SECRET]"), while preserving multiple distinct
			// secrets that happen to appear on the same line.
			prefix := fmt.Sprintf("secret:%s:%d:", f.File, f.LineStart)
			snip := strings.TrimSpace(f.Snippet)
			if snip == "" || snip == "[REDACTED_SECRET]" {
				key = prefix + "generic"
				for _, k := range order {
					if strings.HasPrefix(k, prefix) {
						key = k
						break
					}
				}
			} else {
				key = prefix + strings.ToLower(f.Rule) + ":" + snip
				// If a generic cross-tool entry already exists on this line, join it.
				if _, ok := merged[prefix+"generic"]; ok {
					key = prefix + "generic"
				}
			}
		} else if f.CVE != "" && f.File != "" {
			// For SCA dependencies, key by CVE and manifest file (deduplicating across OSV, Trivy, govulncheck)
			prefix := fmt.Sprintf("cve:%s:%s:", strings.ToUpper(f.CVE), f.File)
			// Engines differ on the Go "v" prefix, so drop it before comparing.
			key = prefix + strings.Replace(strings.ToLower(f.Package), "@v", "@", 1)
			// An engine that reports no package joins the first match for this CVE.
			if f.Package == "" {
				for _, k := range order {
					if strings.HasPrefix(k, prefix) {
						key = k
						break
					}
				}
			}
		} else if canonType != "" && f.File != "" && f.LineStart > 0 {
			// Canonical issue key: (category, normalized-issue-type, file, line) (P-14)
			key = fmt.Sprintf("canon:%s:%s:%d", canonType, f.File, f.LineStart)
		} else {
			key = fmt.Sprintf("fp:%s", f.Fingerprint)
		}

		existing, exists := merged[key]
		if !exists {
			fCopy := f
			merged[key] = &fCopy
			order = append(order, key)
			continue
		}

		// Merge existing finding with new finding:
		// 1. Keep highest severity
		if SeverityRank(f.Severity) > SeverityRank(existing.Severity) {
			existing.Severity = f.Severity
		}

		// 2. Combine sources as a set. The joined "a+b" string is rebuilt from the
		// canonical order after the loop, never concatenated in arrival order.
		existing.Sources = canonicalSources(append(existing.Sources, f.Sources...))

		// 3. Ensure secret category is retained if either engine identified it as secret
		if f.Category == CategorySecret {
			existing.Category = CategorySecret
		}

		// 3. Keep highest CVSS
		if f.CVSS > existing.CVSS {
			existing.CVSS = f.CVSS
		}

		// 4. Fill in missing CWE/CVE
		if existing.CWE == "" && f.CWE != "" {
			existing.CWE = f.CWE
		}
		if existing.CVE == "" && f.CVE != "" {
			existing.CVE = f.CVE
		}

		// 5. Keep richer FixSuggestion
		if existing.FixSuggestion == nil && f.FixSuggestion != nil {
			existing.FixSuggestion = f.FixSuggestion
		} else if existing.FixSuggestion != nil && f.FixSuggestion != nil {
			if existing.FixSuggestion.Diff == "" && f.FixSuggestion.Diff != "" {
				existing.FixSuggestion = f.FixSuggestion
			}
		}

		// 6. Inherit reachability if known; govulncheck proven reachability takes precedence
		if f.ReachabilityLevel == "proven" || f.Source == "govulncheck" {
			existing.Reachable = f.Reachable
			existing.ReachabilityLevel = "proven"
			if f.Snippet != "" {
				existing.Snippet = f.Snippet
			}
			if strings.Contains(f.Message, "Reachability:") {
				existing.Message = f.Message
			}
		} else if existing.ReachabilityLevel == "proven" {
			// existing already has proven reachability
		} else if f.ReachabilityLevel == "imported" {
			existing.Reachable = f.Reachable
			existing.ReachabilityLevel = "imported"
		} else if existing.ReachabilityLevel == "" && f.ReachabilityLevel != "" {
			existing.ReachabilityLevel = f.ReachabilityLevel
			existing.Reachable = f.Reachable
		} else if existing.Reachable == nil && f.Reachable != nil {
			existing.Reachable = f.Reachable
		}

		if existing.Exposed == nil && f.Exposed != nil {
			existing.Exposed = f.Exposed
		}

		// 7. Engine provenance: prefer external if either tool was real external engine
		if existing.Engine != EngineExternal && f.Engine == EngineExternal {
			existing.Engine = EngineExternal
		}
	}

	result := make([]Finding, 0, len(order))
	for _, k := range order {
		item := merged[k]
		item.Sources = canonicalSources(item.Sources)
		item.Source = strings.Join(item.Sources, "+")
		item.RiskScore = CalculateRiskScore(item)
		result = append(result, *item)
	}

	sort.SliceStable(result, func(i, j int) bool {
		return compareFindings(&result[i], &result[j]) < 0
	})
	return result
}
