package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrepare(t *testing.T) {
	repo := t.TempDir()
	for _, f := range []string{"a.py", ".gitleaksignore", "sub/.semgrepignore"} {
		p := filepath.Join(repo, f)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("x"), 0o644)
	}
	root, hidden, cleanup, err := Prepare(repo)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if root == repo || len(hidden) != 2 {
		t.Fatalf("root=%s hidden=%v", root, hidden)
	}
	if _, err := os.Stat(filepath.Join(root, "a.py")); err != nil {
		t.Error("source file missing from mirror")
	}
	for _, f := range hidden {
		if _, err := os.Stat(filepath.Join(root, f)); err == nil {
			t.Error("control file still present:", f)
		}
	}

	clean := t.TempDir()
	if r, _, c, _ := Prepare(clean); r != clean {
		t.Error("a clean repo must not be copied")
	} else {
		c()
	}
}
