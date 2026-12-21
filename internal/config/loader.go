package config

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// LoadFile reads and validates an explicit configuration file by path.
func LoadFile(filePath string) (*Config, error) {
	cfg := DefaultConfig()
	absPath, err := filepath.Abs(filePath)
	if err == nil {
		cfg.ConfigDir = filepath.Dir(absPath)
	} else {
		cfg.ConfigDir = filepath.Dir(filePath)
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read configuration file %s: %w", filePath, err)
	}

	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true) // fail loudly on misspelled config keys

	if err := decoder.Decode(cfg); err != nil {
		return nil, fmt.Errorf("invalid configuration %s: %w", filePath, err)
	}

	if err := validateConfig(cfg); err != nil {
		return nil, err
	}

	return cfg, nil
}

// Load reads and parses .sentinel.yml from repoPath, or falls back to DefaultConfig.
// Enforces KnownFields(true) and requires a justification reason on every finding suppression.
func Load(repoPath string) (*Config, error) {
	candidatePaths := []string{
		filepath.Join(repoPath, ".sentinel.yml"),
		filepath.Join(repoPath, ".sentinel.yaml"),
		filepath.Join(repoPath, "sentinel.yml"),
	}

	for _, p := range candidatePaths {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return LoadFile(p)
		}
	}

	def := DefaultConfig()
	if abs, err := filepath.Abs(repoPath); err == nil {
		def.ConfigDir = abs
	} else {
		def.ConfigDir = repoPath
	}
	return def, nil
}

func validateConfig(cfg *Config) error {
	// Validation: suppressions must have a justification reason
	for idx, supp := range cfg.Ignore.Findings {
		if strings.TrimSpace(supp.ID) == "" {
			return fmt.Errorf("invalid ignore.findings[%d]: id cannot be empty", idx)
		}
		if strings.TrimSpace(supp.Reason) == "" {
			return fmt.Errorf("suppression %q requires a justification reason in .sentinel.yml", supp.ID)
		}
	}

	for _, supp := range cfg.Ignore.Findings {
		if supp.Expires != "" {
			if _, err := time.Parse("2006-01-02", supp.Expires); err != nil {
				return fmt.Errorf("suppression %q: expires must be YYYY-MM-DD", supp.ID)
			}
		}
	}

	// Validation: threshold levels
	if cfg.Thresholds.FailOn != "" {
		validLevels := map[string]bool{
			"critical": true,
			"high":     true,
			"medium":   true,
			"low":      true,
			"info":     true,
		}
		if !validLevels[strings.ToLower(cfg.Thresholds.FailOn)] {
			return fmt.Errorf("invalid thresholds.fail_on %q: must be one of critical, high, medium, low, info", cfg.Thresholds.FailOn)
		}
	}
	if cfg.Thresholds.RiskScoreMax < 0 || cfg.Thresholds.RiskScoreMax > 100 {
		return fmt.Errorf("invalid thresholds.risk_score_max %.1f: must be between 0.0 and 100.0", cfg.Thresholds.RiskScoreMax)
	}

	return nil
}

// Audit inspects a loaded configuration and reports potential security policy weaknesses or bypasses.
func Audit(cfg *Config) []string {
	var warnings []string

	if strings.EqualFold(cfg.Thresholds.FailOn, "critical") {
		warnings = append(warnings, "Policy threshold 'fail_on: critical' is weakened; high severity vulnerabilities will not halt builds")
	}

	if !cfg.Scanners.SAST.Enabled {
		warnings = append(warnings, "SAST static analysis scanner is disabled in policy")
	}
	if !cfg.Scanners.Secrets.Enabled {
		warnings = append(warnings, "Secrets scanner is disabled in policy")
	}
	if !cfg.Scanners.SCA.Enabled {
		warnings = append(warnings, "SCA dependency scanner is disabled in policy")
	}
	if !cfg.Scanners.IaC.Enabled {
		warnings = append(warnings, "IaC scanner is disabled in policy")
	}

	for _, p := range cfg.Ignore.Paths {
		clean := strings.TrimSpace(p)
		if clean == "*" || clean == "**" || clean == "**/*" || clean == "." {
			warnings = append(warnings, fmt.Sprintf("Overly broad ignore path %q disables scanning for the entire repository", p))
		}
	}

	return warnings
}

// ShouldIgnorePath matches ignore globs on whole path segments. "**" spans
// directories, "*" and "?" stay inside one segment. A pattern without a slash
// also matches the base name.
func (c *Config) ShouldIgnorePath(relPath string) bool {
	p := filepath.ToSlash(relPath)
	for _, pattern := range c.Ignore.Paths {
		pat := filepath.ToSlash(pattern)
		if globMatch(pat, p) || (!strings.Contains(pat, "/") && globMatch(pat, path.Base(p))) {
			return true
		}
	}
	return false
}

func globMatch(pattern, name string) bool {
	q := regexp.QuoteMeta(pattern)
	q = strings.ReplaceAll(q, `/\*\*`+"", `(?:/.*)?`)
	q = strings.ReplaceAll(q, `\*\*/`, `(?:.*/)?`)
	q = strings.ReplaceAll(q, `\*\*`, `.*`)
	q = strings.ReplaceAll(q, `\*`, `[^/]*`)
	q = strings.ReplaceAll(q, `\?`, `[^/]`)
	ok, _ := regexp.MatchString("^"+q+"$", name)
	return ok
}

// ShouldIgnoreFinding checks whether a finding ID is in the suppressed findings list and not expired.
func (c *Config) ShouldIgnoreFinding(findingID string) bool {
	today := time.Now().UTC()
	for _, supp := range c.Ignore.Findings {
		if strings.EqualFold(strings.TrimSpace(supp.ID), strings.TrimSpace(findingID)) {
			// Check expiration if specified
			if supp.Expires != "" {
				exp, err := time.Parse("2006-01-02", supp.Expires)
				if err == nil && today.After(exp) {
					// Suppression has expired; do not ignore
					return false
				}
			}
			return true
		}
	}
	return false
}
