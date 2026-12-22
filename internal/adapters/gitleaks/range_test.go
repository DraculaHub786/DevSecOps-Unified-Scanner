package gitleaks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/config"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/orchestrator"
)

func run(t *testing.T, dir string, args ...string) {
	t.Helper()
	c := exec.Command("git", append([]string{"-c", "user.email=a@b", "-c", "user.name=a"}, args...)...)
	c.Dir = dir
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %s", args, out)
	}
}

func TestHistoryRangeOnlyCoversUnpushedCommits(t *testing.T) {
	t.Setenv("SENTINEL_NO_CACHE", "1")
	remote, repo := t.TempDir(), t.TempDir()
	run(t, remote, "init", "-q", "--bare")
	run(t, repo, "init", "-q", "-b", "main")
	write := func(name, body string) { os.WriteFile(filepath.Join(repo, name), []byte(body), 0o644) }

	write("pushed.py", "K='AK"+"IAZ7QWERTYUIOP1111'\n") // already on the remote: out of range
	run(t, repo, "add", ".")
	run(t, repo, "commit", "-qm", "already pushed")
	run(t, repo, "remote", "add", "origin", remote)
	run(t, repo, "push", "-q", "-u", "origin", "main")

	write("added.py", "K='AK"+"IAZ7QWERTYUIOP2222'\n") // added, then deleted before the push
	run(t, repo, "add", ".")
	run(t, repo, "commit", "-qm", "add secret")
	os.Remove(filepath.Join(repo, "added.py"))
	os.Remove(filepath.Join(repo, "pushed.py")) // gone from the tree, so only history could report it
	run(t, repo, "add", "-A")
	run(t, repo, "commit", "-qm", "remove secret")

	cfg := config.DefaultConfig()
	cfg.Engine = "embedded"
	cfg.Scanners.Secrets.ScanHistory = true
	cfg.HistoryRange = "@{u}..HEAD"
	found, err := New().Run(context.Background(), repo, cfg, &orchestrator.DiscoveryResult{})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]bool{}
	for _, f := range found {
		files[f.File] = true
	}
	if !files["added.py"] {
		t.Error("a secret added then deleted in the pushed range was not reported")
	}
	if files["pushed.py"] {
		t.Error("a commit already on the upstream should be out of range")
	}
}
