package toolpath

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func plant(t *testing.T, dir, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	os.MkdirAll(dir, 0o755)
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFind(t *testing.T) {
	repo, trusted := t.TempDir(), t.TempDir()
	plant(t, repo, "planted-tool")
	plant(t, filepath.Join(repo, "plugins"), "planted-tool")
	t.Chdir(repo)
	for _, env := range []struct{ path, plugins string }{{"", ""}, {".", "plugins"}, {"plugins", "."}} {
		t.Setenv("PATH", env.path)
		t.Setenv("SENTINEL_PLUGINS_DIR", env.plugins)
		if p, err := Find("planted-tool"); err == nil {
			t.Errorf("PATH=%q plugins=%q returned %s", env.path, env.plugins, p)
		}
	}
	want := plant(t, trusted, "planted-tool")
	t.Setenv("SENTINEL_PLUGINS_DIR", trusted)
	if got, err := Find("planted-tool"); err != nil || got != want {
		t.Errorf("got %q %v, want %q", got, err, want)
	}
}

func TestWorkDir(t *testing.T) {
	if _, ok := WorkDir(context.Background()); ok {
		t.Error("unset")
	}
	if d, ok := WorkDir(WithWorkDir(context.Background(), "x")); !ok || d != "x" {
		t.Error(d, ok)
	}
}
