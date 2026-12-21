package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/config"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/orchestrator"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/toolpath"
)

func TestFixRegressions(t *testing.T) {
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "plugins"), 0755)
	os.WriteFile(filepath.Join(d, "plugins", "planted-tool"), []byte("#!/bin/sh\n"), 0755)
	t.Chdir(d)
	if p, err := toolpath.Find("planted-tool"); err == nil {
		t.Errorf("ran a tool from the scanned repo: %s", p)
	}

	cfg := config.DefaultConfig()
	cfg.Ignore.Paths = []string{"test/**"}
	if cfg.ShouldIgnorePath("latest/app.js") || !cfg.ShouldIgnorePath("test/a/b.js") {
		t.Error("glob matching is wrong")
	}

	f := orchestrator.Finding{Category: "sca", CVE: "CVE-1", File: "go.sum", Source: "osv", Severity: "high"}
	a, b := f, f
	a.Package, b.Package = "a@1", "b@1"
	if n := len(orchestrator.CorrelateAndDeduplicate([]orchestrator.Finding{a, b})); n != 2 {
		t.Errorf("want 2 packages, got %d", n)
	}

	c := f
	c.Source, c.Package = "trivy", "a@v1"
	d2 := f
	d2.Source = "govulncheck"
	if n := len(orchestrator.CorrelateAndDeduplicate([]orchestrator.Finding{a, c, d2})); n != 1 {
		t.Errorf("same package from three engines should merge, got %d", n)
	}

	cfg = config.DefaultConfig()
	cfg.Scanners.Secrets.Enabled = false
	if !restrictRepoPolicy(cfg) || !cfg.Scanners.Secrets.Enabled {
		t.Error("repo policy still disables secrets")
	}
}

// A secret that is staged, then removed from the working file only, must block.
func TestGuardReadsIndex(t *testing.T) {
	d := t.TempDir()
	git := func(args ...string) {
		c := exec.Command("git", args...)
		c.Dir = d
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s", args, out)
		}
	}
	git("init", "-q")
	name := filepath.Join(d, ".env.production")
	// Split so that this test file does not look like a leaked key.
	os.WriteFile(name, []byte("DB_PASSWORD="+"Sup3rS3cretValue99\n"), 0644)
	git("add", ".env.production")
	os.WriteFile(name, []byte("clean\n"), 0644)
	if code := runGuard(d, "pre-commit", "high", false, "", true, false); code == 0 {
		t.Error("guard passed a staged secret")
	}
}
