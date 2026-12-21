package gitleaks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/config"
)

// Fake values are split so that this file does not trigger the scanner.
func TestEmbeddedRecall(t *testing.T) {
	d := t.TempDir()
	cases := map[string]string{
		"a.py":  "T='github_" + "pat_" + strings.Repeat("a1", 35) + "'",
		"b.js":  "k='sk_" + "live_51H8abcdefghijklmnopqrstuv'",
		"c.env": "DB_PASSWORD=" + "Sup3rS3cretValue99",
		"d.py":  "password = \"" + "hunter2hunter2\"",
		"e.js":  "g='AI" + "zaSyA1234567890abcdefghijklmnopqrstu'",
		"f.js":  strings.Repeat("a", 70000) + "\nconst k='AK" + "IAABCDEFGHIJKLMNOP'",
	}
	for n, s := range cases {
		os.WriteFile(filepath.Join(d, n), []byte(s), 0644)
	}
	found, err := New().runNativeFallback(d, config.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	hit := map[string]bool{}
	for _, f := range found {
		hit[f.File] = true
	}
	for n := range cases {
		if !hit[n] {
			t.Errorf("missed %s", n)
		}
	}
}
