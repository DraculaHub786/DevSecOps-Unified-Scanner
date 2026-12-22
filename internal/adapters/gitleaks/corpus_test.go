package gitleaks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/config"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/orchestrator"
)

// Cases are built with string joins so that this file does not trip the scanner.
var corpusPositive = map[string]string{
	"aws.py":      "KEY = 'AK" + "IAZ7QWERTYUIOP2345'",
	"ghpat.js":    "const t = 'gh" + "p_" + "Zx9Kq2Lm7Pw4Rt8Vb3Nc5Hy1Gs6Df0Jk2Qa4'",
	"gh_fine.py":  "T='github_" + "pat_" + strings.Repeat("a1", 35) + "'",
	"gitlab.go":   `tok := "glp` + `at-Zx9Kq2Lm7Pw4Rt8Vb3Nc"`,
	"stripe.js":   "k = 'sk_" + "live_51H8abcdefghijklmnopqrstuv'",
	"google.js":   "g = 'AI" + "zaSyA1234567890abcdefghijklmnopqrstu'",
	"slack.py":    "H = 'https://hooks.slack" + ".com/services/T01ABCDEF/B01ABCDEFG/Zx9Kq2Lm7Pw4Rt8Vb3NcHy1G'",
	"npm.js":      "t = 'np" + "m_a8Kd93jfLq02MzXp5Rt7Vb1Nc4Hy6Gw8Se2Q'",
	"pem.txt":     "-----BEGIN RSA PRIVATE " + "KEY-----\nMIIEowIBAAKCAQEAx8Kd93jfLq02MzXp5Rt7Vb1Nc4Hy6Gw8Se2Qa9Zl3Ko\n-----END RSA PRIVATE KEY-----",
	"prod.env":    "DB_PASSWORD=" + "Sup3rS3cretValue99",
	"pw.py":       `password = "` + `hunter2hunter2"`,
	"longline.js": strings.Repeat("a", 70000) + "\nconst k='AK" + "IAZ7QWERTYUIOP6677'",
}

var corpusNegative = map[string]string{
	"placeholder.py": "KEY = 'AKIAIOSFODNN7EXAMPLE'",
	"env_ref.js":     "const k = process.env.STRIPE_SECRET_KEY",
	"tmpl.env":       "DB_PASSWORD=${DB_PASSWORD}",
	"angle.md":       "Set password = \"<your-password-here>\"",
	"hash.go":        `sum := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"`,
	"uuid.py":        "ID = '123e4567-e89b-12d3-a456-426614174000'",
	"short.py":       "password = 'abc'",
	"comment.js":     "// TODO: read the token from the vault, never hardcode it",
	"url.js":         "const api = 'https://api.example.com/v1/users'",
	"b64.txt":        "data: " + strings.Repeat("QUJD", 30),
	"words.md":       "The secret to good code is review.",
	"version.json":   `{"version": "1.2.3-beta.4", "build": "20240101"}`,
}

func runCorpus(t *testing.T, cases map[string]string) map[string]bool {
	t.Helper()
	d := t.TempDir()
	for name, body := range cases {
		if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.DefaultConfig()
	cfg.Engine = "embedded"
	found, err := New().Run(context.Background(), d, cfg, &orchestrator.DiscoveryResult{})
	if err != nil {
		t.Fatal(err)
	}
	hit := map[string]bool{}
	for _, f := range found {
		hit[f.File] = true
	}
	return hit
}

// TestSecretCorpus fails when recall or precision drops below the floor.
func TestSecretCorpus(t *testing.T) {
	t.Setenv("SENTINEL_NO_CACHE", "1")
	pos, neg := runCorpus(t, corpusPositive), runCorpus(t, corpusNegative)
	tp, fp := 0, 0
	for name := range corpusPositive {
		if pos[name] {
			tp++
		} else {
			t.Logf("MISSED         %s", name)
		}
	}
	for name := range corpusNegative {
		if neg[name] {
			fp++
			t.Logf("FALSE POSITIVE %s", name)
		}
	}
	recall := float64(tp) / float64(len(corpusPositive))
	precision := 1.0
	if tp+fp > 0 {
		precision = float64(tp) / float64(tp+fp)
	}
	t.Logf("recall=%.2f (%d/%d)  precision=%.2f (fp=%d)", recall, tp, len(corpusPositive), precision, fp)
	if recall < 0.90 {
		t.Errorf("recall %.2f is below 0.90", recall)
	}
	if precision < 0.90 {
		t.Errorf("precision %.2f is below 0.90", precision)
	}
}

// A repo must not hide its own secrets with an inline comment unless trusted.
func TestInlineAllowNeedsTrust(t *testing.T) {
	t.Setenv("SENTINEL_NO_CACHE", "1")
	body := "KEY = 'AK" + "IAZ7QWERTYUIOP2345'  # gitleaks:allow"
	for _, trusted := range []bool{false, true} {
		d := t.TempDir()
		os.WriteFile(filepath.Join(d, "a.py"), []byte(body), 0o644)
		cfg := config.DefaultConfig()
		cfg.Engine, cfg.TrustRepo = "embedded", trusted
		found, err := New().Run(context.Background(), d, cfg, &orchestrator.DiscoveryResult{})
		if err != nil {
			t.Fatal(err)
		}
		if got := len(found) > 0; got == trusted {
			t.Errorf("trusted=%v but found=%v", trusted, got)
		}
	}
}
