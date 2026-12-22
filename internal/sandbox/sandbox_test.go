package sandbox

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", append([]string{"-c", "user.email=a@b", "-c", "user.name=a"}, args...)...)
	c.Dir = dir
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %s", args, out)
	}
	return string(out)
}

func TestMirrorIsBesideRepoAndKeepsGit(t *testing.T) {
	parent := t.TempDir()
	repo := filepath.Join(parent, "repo")
	os.MkdirAll(repo, 0o755)
	git(t, repo, "init", "-q")
	os.WriteFile(filepath.Join(repo, "a.txt"), []byte("1"), 0o644)
	os.WriteFile(filepath.Join(repo, ".gitleaksignore"), []byte("x"), 0o644)
	git(t, repo, "add", ".")
	git(t, repo, "commit", "-qm", "one")

	// A linked worktree has a .git file instead of a folder.
	wt := filepath.Join(parent, "wt")
	git(t, repo, "worktree", "add", "-q", wt)
	for name, dir := range map[string]string{"repo": repo, "worktree": wt} {
		root, hidden, cleanup, err := Prepare(dir)
		if err != nil || len(hidden) != 1 {
			t.Fatalf("%s: %v %v", name, hidden, err)
		}
		if filepath.Dir(root) != parent {
			t.Errorf("%s: mirror %s is not beside the repo", name, root)
		}
		if out := git(t, root, "log", "--oneline"); !strings.Contains(out, "one") {
			t.Errorf("%s: history not reachable through the mirror: %q", name, out)
		}
		cleanup()
		if _, err := os.Stat(root); err == nil {
			t.Errorf("%s: mirror not removed", name)
		}
	}
}
