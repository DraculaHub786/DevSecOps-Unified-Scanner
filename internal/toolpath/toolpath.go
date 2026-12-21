// Package toolpath locates external engines without trusting the scanned repository.
package toolpath

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// Find never searches the working directory or any path relative to it.
func Find(bin string) (string, error) {
	if p, err := exec.LookPath(bin); err == nil && filepath.IsAbs(p) {
		return p, nil
	}
	var dirs []string
	if d := os.Getenv("SENTINEL_PLUGINS_DIR"); filepath.IsAbs(d) {
		dirs = append(dirs, d)
	}
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Join(filepath.Dir(exe), "plugins"), filepath.Dir(exe))
	}
	if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
		dirs = append(dirs, filepath.Join(home, "go", "bin"))
		for _, v := range []string{"Python311", "Python312"} {
			dirs = append(dirs, filepath.Join(home, "AppData", "Local", "Programs", "Python", v, "Scripts"))
		}
	}
	exts := []string{""}
	if runtime.GOOS == "windows" {
		exts = []string{".exe", ".cmd", ".bat"}
	}
	for _, d := range dirs {
		for _, ext := range exts {
			c := filepath.Join(d, bin+ext)
			if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
				return c, nil
			}
		}
	}
	return "", exec.ErrNotFound
}

type workDirKey struct{}

// WithWorkDir sets the working directory for engines started with ctx.
func WithWorkDir(ctx context.Context, dir string) context.Context {
	return context.WithValue(ctx, workDirKey{}, dir)
}

// WorkDir returns the directory set by WithWorkDir.
func WorkDir(ctx context.Context) (string, bool) {
	dir, ok := ctx.Value(workDirKey{}).(string)
	return dir, ok
}
