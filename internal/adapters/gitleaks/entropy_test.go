package gitleaks

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/config"
)

func TestShannonEntropyAndPlaceholders(t *testing.T) {
	low := shannonEntropy("aaaaaaaaaaaa")
	high := shannonEntropy("4K#v9LpQzXw2Rt7Ym8N3")
	if low != 0 {
		t.Errorf("expected zero entropy for repeated chars, got %f", low)
	}
	if high < 3.5 {
		t.Errorf("expected high entropy >= 3.5 for random token, got %f", high)
	}
	if !isLikelyPlaceholder("changeme1234", `api_key = "changeme1234"`) {
		t.Error("expected changeme1234 to be filtered as placeholder")
	}
	if !isLikelyPlaceholder("realLookingToken98765", `api_key = "realLookingToken98765" // sentinel:ignore`) {
		t.Error("expected inline sentinel:ignore comment to suppress finding")
	}
	if isLikelyPlaceholder("Sup3rS3cretValue99", `DB_PASSWORD=Sup3rS3cretValue99`) {
		t.Error("real secret must not be treated as placeholder")
	}
}

func TestGitHistoryNativeCatchesDeletedSecret(t *testing.T) {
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

	name := filepath.Join(d, "app.py")
	// Split literal so this test file does not trigger scanners.
	os.WriteFile(name, []byte("TOKEN='gh"+"p_"+strings.Repeat("aB3d", 9)+"'\n"), 0644)
	git("add", "app.py")
	git("commit", "-q", "-m", "add secret")

	os.WriteFile(name, []byte("TOKEN=os.environ['TOKEN']\n"), 0644)
	git("add", "app.py")
	git("commit", "-q", "-m", "remove secret")

	cfg := config.DefaultConfig()
	cfg.Engine = "embedded"
	cfg.Scanners.Secrets.ScanHistory = true
	found, err := New().runNativeFallback(d, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) == 0 {
		t.Fatal("expected git history scan to detect secret removed in a later commit")
	}
	if !strings.Contains(found[0].Message, "git history commit") {
		t.Errorf("expected history attribution in message, got %q", found[0].Message)
	}
}
