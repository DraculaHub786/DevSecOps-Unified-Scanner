// Package sandbox hides engine control files that a scanned repository could use
// to suppress its own findings.
package sandbox

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var controlFiles = map[string]bool{
	".gitleaks.toml": true, ".gitleaksignore": true, ".semgrepignore": true,
	"osv-scanner.toml": true, ".trivyignore": true, ".trivyignore.yaml": true,
	"trivy.yaml": true, "trivy-secret.yaml": true,
}

func isControl(name string) bool { return controlFiles[strings.ToLower(name)] }

// Prepare returns a directory that is safe to hand to external engines. A repo
// without control files is returned unchanged. Otherwise it returns a temporary
// mirror without them, plus the list of hidden files. Errors must stop the scan.
func Prepare(repo string) (root string, hidden []string, cleanup func(), err error) {
	cleanup = func() {}
	abs, err := filepath.Abs(repo)
	if err != nil {
		return "", nil, cleanup, err
	}
	if real, e := filepath.EvalSymlinks(abs); e == nil {
		abs = real
	}
	walk := func(visit func(path, rel string, d fs.DirEntry) error) error {
		return filepath.WalkDir(abs, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(abs, path)
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == ".git" {
				return filepath.SkipDir
			}
			return visit(path, rel, d)
		})
	}
	if err = walk(func(_, rel string, d fs.DirEntry) error {
		if !d.IsDir() && isControl(d.Name()) {
			hidden = append(hidden, filepath.ToSlash(rel))
		}
		return nil
	}); err != nil || len(hidden) == 0 {
		return repo, hidden, cleanup, err
	}

	// Next to the repo first, so hard links work (same filesystem). Fall back to the
	// system temp folder, where files are copied.
	sweepStale(filepath.Dir(abs))
	tmp, err := os.MkdirTemp(filepath.Dir(abs), mirrorPrefix+"*")
	if err != nil {
		tmp, err = os.MkdirTemp("", mirrorPrefix+"*")
	}
	if err != nil {
		return "", nil, cleanup, err
	}
	_ = os.WriteFile(filepath.Join(tmp, mirrorMarker), nil, 0o600)
	cleanup = func() { _ = os.RemoveAll(tmp) }
	err = walk(func(path, rel string, d fs.DirEntry) error {
		dst := filepath.Join(tmp, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(dst, 0o700)
		case isControl(d.Name()), !d.Type().IsRegular(): // symlinks are not followed
			return nil
		}
		if os.Link(path, dst) == nil {
			return nil
		}
		return copyFile(path, dst)
	})
	if err == nil {
		err = linkGit(abs, tmp)
	}
	if err != nil {
		cleanup()
		return "", nil, func() {}, err
	}
	return tmp, hidden, cleanup, nil
}

const (
	mirrorPrefix = ".sentinel-sandbox-"
	mirrorMarker = ".sentinel-sandbox-marker"
)

// linkGit points the mirror at the real git data so history scans still work.
// It handles normal repos, linked worktrees and submodules.
func linkGit(repo, mirror string) error {
	dotGit := filepath.Join(repo, ".git")
	fi, err := os.Stat(dotGit)
	if err != nil {
		return nil // not a git repo
	}
	target := dotGit
	if !fi.IsDir() {
		data, err := os.ReadFile(dotGit)
		if err != nil {
			return err
		}
		rest, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir:")
		if !ok {
			return fmt.Errorf("unrecognised .git file")
		}
		target = strings.TrimSpace(rest)
		if !filepath.IsAbs(target) {
			target = filepath.Join(repo, target)
		}
	}
	return os.WriteFile(filepath.Join(mirror, ".git"), []byte("gitdir: "+filepath.ToSlash(filepath.Clean(target))+"\n"), 0o600)
}

// sweepStale removes mirrors that a killed scan left behind.
func sweepStale(parent string) {
	entries, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), mirrorPrefix) {
			continue
		}
		p := filepath.Join(parent, e.Name())
		if fi, err := os.Stat(filepath.Join(p, mirrorMarker)); err == nil && time.Since(fi.ModTime()) > 6*time.Hour {
			_ = os.RemoveAll(p)
		}
	}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
