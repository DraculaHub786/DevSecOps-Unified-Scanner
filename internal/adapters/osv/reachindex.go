package osv

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// reachabilityIndex records every package imported by non-test application code.
// It is built once per scan instead of walking the whole repository once per
// vulnerability, which was O(vulnerabilities × files) and slow on real repositories.
type reachabilityIndex struct {
	imports map[string]struct{}
}

var (
	// JS/TS: require('x'), import ... from 'x', import('x')
	jsRequireRe = regexp.MustCompile(`(?:require\s*\(\s*['"]|from\s+['"]|import\s*\(\s*['"])([^'"]+)['"]`)
	// Python: import x.y / from x.y import z
	pyImportRe = regexp.MustCompile(`^\s*(?:import|from)\s+([A-Za-z0-9_\.]+)`)
	// Go: import "x" (single) and import ( ... ) blocks
	goImportSingleRe = regexp.MustCompile(`^\s*import\s+(?:[A-Za-z0-9_.]+\s+)?"([^"]+)"`)
	// Anchored at line starts so the word "import (" inside a comment or string
	// literal (e.g. a doc comment) is never mistaken for a Go import block.
	goImportBlockRe = regexp.MustCompile(`(?ms)^\s*import\s*\((.*?)^\s*\)`)
	quotedSpecRe    = regexp.MustCompile(`"([^"\s]+)"`)
	// Java: import a.b.C / import static a.b.C.d
	javaImportRe = regexp.MustCompile(`^\s*import\s+(?:static\s+)?([A-Za-z0-9_\.]+)`)

	reachableExts = map[string]bool{".js": true, ".jsx": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".py": true, ".go": true, ".java": true}
)

var skippedDirs = map[string]bool{
	"node_modules": true, ".git": true, "vendor": true, "dist": true, "build": true, ".sentinel": true,
}

// buildReachabilityIndex walks repoPath once and collects import specifiers from
// non-test source files. Test fixtures are excluded so reachability reflects
// application code only.
func buildReachabilityIndex(repoPath string) *reachabilityIndex {
	idx := &reachabilityIndex{imports: make(map[string]struct{})}

	_ = filepath.Walk(repoPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			if skippedDirs[info.Name()] && path != repoPath {
				return filepath.SkipDir
			}
			return nil
		}

		ext := strings.ToLower(filepath.Ext(path))
		if !reachableExts[ext] {
			return nil
		}

		slashPath := filepath.ToSlash(strings.ToLower(path))
		if strings.Contains(slashPath, "/test/") || strings.Contains(slashPath, "/tests/") ||
			strings.Contains(slashPath, "/testdata/") ||
			strings.HasSuffix(slashPath, "_test.go") ||
			strings.Contains(slashPath, ".test.") || strings.Contains(slashPath, ".spec.") ||
			strings.HasPrefix(filepath.Base(slashPath), "test_") ||
			strings.HasSuffix(slashPath, "_test.py") || strings.HasSuffix(slashPath, "/test.py") {
			return nil
		}

		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		content := string(data)

		switch ext {
		case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx":
			idx.scanJS(content)
		case ".py":
			idx.scanPython(content)
		case ".go":
			idx.scanGo(content)
		case ".java":
			idx.scanJava(content)
		}
		return nil
	})

	return idx
}

// codeLines yields lines that are not obviously comments, so a mention of a package
// in a comment or doc string is not treated as an import.
func codeLines(content string) []string {
	var out []string
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") ||
			strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") ||
			strings.HasPrefix(trimmed, "/*") {
			continue
		}
		// Drop trailing line comments so "require('x') // for y" still works and
		// "// require('x')" (handled above) never reaches the matcher.
		if i := strings.Index(trimmed, "//"); i >= 0 {
			trimmed = trimmed[:i]
		}
		out = append(out, trimmed)
	}
	return out
}

func (r *reachabilityIndex) scanJS(content string) {
	for _, line := range codeLines(content) {
		for _, m := range jsRequireRe.FindAllStringSubmatch(line, -1) {
			spec := m[1]
			if strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") {
				continue
			}
			r.addSpec(spec)
		}
	}
}

func (r *reachabilityIndex) scanPython(content string) {
	for _, line := range codeLines(content) {
		if m := pyImportRe.FindStringSubmatch(line); len(m) > 1 {
			spec := m[1]
			r.addSpec(spec)
			if dot := strings.Index(spec, "."); dot > 0 {
				r.addSpec(spec[:dot])
			}
		}
	}
}

func (r *reachabilityIndex) scanGo(content string) {
	for _, block := range goImportBlockRe.FindAllStringSubmatch(content, -1) {
		for _, line := range codeLines(block[1]) {
			if m := quotedSpecRe.FindStringSubmatch(line); len(m) > 1 {
				r.addGoSpec(m[1])
			}
		}
	}
	for _, line := range codeLines(content) {
		if m := goImportSingleRe.FindStringSubmatch(line); len(m) > 1 {
			r.addGoSpec(m[1])
		}
	}
}

func (r *reachabilityIndex) addGoSpec(spec string) {
	// stdlib packages have no slash ("fmt", "os"); module paths do.
	if !strings.Contains(spec, "/") {
		return
	}
	r.addSpec(spec)
}

func (r *reachabilityIndex) scanJava(content string) {
	for _, line := range codeLines(content) {
		if m := javaImportRe.FindStringSubmatch(line); len(m) > 1 {
			parts := strings.Split(m[1], ".")
			for i := 1; i <= len(parts); i++ {
				r.addSpec(strings.Join(parts[:i], "."))
			}
			r.addSpec(m[1])
		}
	}
}

func (r *reachabilityIndex) addSpec(spec string) {
	spec = strings.ToLower(strings.TrimSpace(spec))
	if spec == "" {
		return
	}
	r.imports[spec] = struct{}{}
	// A subpath import ("lodash/fp", "@scope/pkg/sub") implies the package itself.
	if strings.HasPrefix(spec, "@") {
		parts := strings.SplitN(spec, "/", 3)
		if len(parts) >= 2 {
			r.imports[parts[0]+"/"+parts[1]] = struct{}{}
		}
	} else if idx := strings.Index(spec, "/"); idx > 0 {
		r.imports[spec[:idx]] = struct{}{}
	}
}

// IsImported reports whether pkgName is imported by application code.
func (r *reachabilityIndex) IsImported(pkgName string) bool {
	if r == nil || pkgName == "" {
		return false
	}
	name := strings.ToLower(strings.TrimSpace(pkgName))

	if _, ok := r.imports[name]; ok {
		return true
	}
	// Module path prefix match: import "golang.org/x/crypto/ssh" satisfies
	// package "golang.org/x/crypto".
	prefix := name + "/"
	for spec := range r.imports {
		if strings.HasPrefix(spec, prefix) {
			return true
		}
	}
	return false
}
