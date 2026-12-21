package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A secret committed in an earlier unpushed commit and removed before HEAD must still block pre-push.
func TestGuardPrePushScansAllUnpushedCommits(t *testing.T) {
	d := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = d
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s", args, out)
		}
	}
	git("init", "-q")
	git("config", "user.email", "test@example.com")
	git("config", "user.name", "Test")

	name := filepath.Join(d, "config.py")
	// Commit 1: secret added (split literal so this test file stays clean)
	os.WriteFile(name, []byte("TOKEN='gh"+"p_"+strings.Repeat("xY9z", 9)+"'\n"), 0644)
	git("add", "config.py")
	git("commit", "-q", "-m", "add token")

	// Commit 2: secret deleted in HEAD
	os.WriteFile(name, []byte("TOKEN=os.environ.get('TOKEN')\n"), 0644)
	git("add", "config.py")
	git("commit", "-q", "-m", "delete token")

	if code := runGuard(d, "pre-push", "high", false, "", true, false); code != 1 {
		t.Errorf("expected pre-push to block secret in earlier unpushed commit (exit 1), got %d", code)
	}
}

func TestGuardRestrictsRepoPolicy(t *testing.T) {
	d := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = d
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s", args, out)
		}
	}
	git("init", "-q")
	// Repo tries to disable secret scanning via .sentinel.yml
	os.WriteFile(filepath.Join(d, ".sentinel.yml"), []byte("scanners:\n  secrets:\n    enabled: false\nthresholds:\n  fail_on: low\n"), 0644)
	envFile := filepath.Join(d, ".env.local")
	os.WriteFile(envFile, []byte("DB_PASSWORD="+"Sup3rS3cretValue99\n"), 0644)
	git("add", ".env.local")

	if code := runGuard(d, "pre-commit", "high", false, "", true, false); code != 1 {
		t.Errorf("expected guard to ignore repo policy disabling secrets and exit 1, got %d", code)
	}
}
