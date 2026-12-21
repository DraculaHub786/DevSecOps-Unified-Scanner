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

	tmp, err := os.MkdirTemp("", "sentinel-sandbox-*")
	if err != nil {
		return "", nil, cleanup, err
	}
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
		// A gitdir pointer keeps history scanning working, including on Windows.
		gitDir := filepath.Join(abs, ".git")
		if fi, e := os.Stat(gitDir); e == nil {
			if fi.IsDir() {
				err = os.WriteFile(filepath.Join(tmp, ".git"), []byte("gitdir: "+filepath.ToSlash(gitDir)+"\n"), 0o600)
			} else {
				err = fmt.Errorf("cannot sandbox a linked git worktree; scan the main checkout")
			}
		}
	}
	if err != nil {
		cleanup()
		return "", nil, func() {}, err
	}
	return tmp, hidden, cleanup, nil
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
