package main

import "github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/config"

// restrictRepoPolicy drops settings that let the scanned repository weaken its own
// scan. It reports whether anything was changed.
func restrictRepoPolicy(cfg *config.Config) bool {
	def := config.DefaultConfig()
	s := &cfg.Scanners
	changed := len(cfg.Ignore.Paths) != len(def.Ignore.Paths) || len(cfg.Ignore.Findings) > 0 ||
		(def.Scanners.SAST.Enabled && !s.SAST.Enabled) || (def.Scanners.Secrets.Enabled && !s.Secrets.Enabled) ||
		(def.Scanners.SCA.Enabled && !s.SCA.Enabled) || (def.Scanners.IaC.Enabled && !s.IaC.Enabled) ||
		cfg.Thresholds.FailOn != def.Thresholds.FailOn || s.SAST.Ruleset != def.Scanners.SAST.Ruleset
	cfg.Ignore = def.Ignore
	cfg.Thresholds = def.Thresholds
	s.SAST.Ruleset = def.Scanners.SAST.Ruleset
	s.SAST.Enabled = s.SAST.Enabled || def.Scanners.SAST.Enabled
	s.Secrets.Enabled = s.Secrets.Enabled || def.Scanners.Secrets.Enabled
	s.SCA.Enabled = s.SCA.Enabled || def.Scanners.SCA.Enabled
	s.IaC.Enabled = s.IaC.Enabled || def.Scanners.IaC.Enabled
	return changed
}
