package osv

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/orchestrator"
)

// newer compares numeric release parts. Pre-release tags are ignored.
func newer(a, b string) bool {
	part := func(v string) []int {
		v = strings.TrimPrefix(v, "v")
		if i := strings.IndexAny(v, "-+"); i >= 0 {
			v = v[:i]
		}
		var out []int
		for _, s := range strings.Split(v, ".") {
			n, _ := strconv.Atoi(s)
			out = append(out, n)
		}
		return out
	}
	x, y := part(a), part(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		var m, n int
		if i < len(x) {
			m = x[i]
		}
		if i < len(y) {
			n = y[i]
		}
		if m != n {
			return m > n
		}
	}
	return false
}

// lowestFix returns the smallest fixed version above the installed one.
func lowestFix(installed string, fixed []string) string {
	best := ""
	for _, v := range fixed {
		if v != "" && newer(v, installed) && (best == "" || newer(best, v)) {
			best = v
		}
	}
	return best
}

func bumpFix(ecosystem, name, version string) *orchestrator.Fix {
	cmd := ""
	switch ecosystem {
	case "npm":
		cmd = fmt.Sprintf("npm install %s@%s", name, version)
	case "Go":
		cmd = fmt.Sprintf("go get %s@v%s", name, strings.TrimPrefix(version, "v"))
	case "PyPI":
		cmd = fmt.Sprintf("pip install %s==%s", name, version)
	}
	d := fmt.Sprintf("Upgrade %s to %s or later.", name, version)
	if cmd != "" {
		d += " Run: " + cmd + " (check transitive dependencies and release notes first)."
	}
	return &orchestrator.Fix{Kind: orchestrator.FixKindDependencyBump, Description: d, Confidence: "medium"}
}
