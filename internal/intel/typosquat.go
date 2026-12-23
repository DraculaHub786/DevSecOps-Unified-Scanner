package intel

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SupplyChainAlert represents a suspicious dependency detected in a project manifest.
type SupplyChainAlert struct {
	Ecosystem string // "npm" | "PyPI"
	Package   string
	Version   string
	File      string
	Line      int
	Kind      string // "typosquat" | "known-malicious"
	SimilarTo string
	Message   string
}

var popularNPM = []string{
	"lodash", "express", "react", "react-dom", "axios", "chalk", "commander",
	"request", "moment", "underscore", "async", "dotenv", "webpack", "eslint",
	"typescript", "jsonwebtoken", "bcrypt", "bcryptjs", "cors", "helmet",
	"mongoose", "sequelize", "nodemailer", "socket.io", "uuid", "zod", "yup",
	"next", "vite", "jest", "mocha", "chai", "prettier", "minimist", "semver",
}

var popularPyPI = []string{
	"requests", "urllib3", "numpy", "pandas", "flask", "django", "fastapi",
	"pydantic", "cryptography", "pillow", "boto3", "botocore", "pytest",
	"sqlalchemy", "scipy", "scikit-learn", "tensorflow", "torch", "pyyaml",
	"certifi", "setuptools", "wheel", "jinja2", "werkzeug", "aiohttp",
	"beautifulsoup4", "matplotlib", "celery", "redis", "psycopg2", "httpx",
	"paramiko", "pyjwt", "passlib", "click", "uvicorn", "gunicorn",
}

var knownMalicious = map[string]string{
	"npm:event-stream@3.3.6":        "Compromised release injecting flatmap-stream cryptocurrency stealer",
	"npm:colors@1.4.44-liberty-2":   "Sabotaged package release causing infinite loops",
	"npm:faker@6.6.6":               "Sabotaged package release breaking dependents",
	"pypi:ctx@0.2.2":                "Compromised PyPI release exfiltrating environment variables",
	"pypi:colorama@0.4.6-malicious": "Known malicious counterfeit package",
	"pypi:colourama@0.1.6":          "Typosquatting package imitating colorama",
}

// ScanManifests checks package.json and requirements.txt manifests for typosquatted
// or known-malicious dependency names.
func ScanManifests(repoPath string, manifests []string) []SupplyChainAlert {
	var alerts []SupplyChainAlert
	for _, rel := range manifests {
		base := strings.ToLower(filepath.Base(rel))
		full := filepath.Join(repoPath, filepath.FromSlash(rel))
		switch base {
		case "package.json":
			alerts = append(alerts, scanPackageJSON(full, rel)...)
		case "requirements.txt":
			alerts = append(alerts, scanRequirementsTXT(full, rel)...)
		}
	}
	return alerts
}

func scanPackageJSON(fullPath, rel string) []SupplyChainAlert {
	data, err := os.ReadFile(fullPath)
	if err != nil {
		return nil
	}
	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil
	}
	var alerts []SupplyChainAlert
	check := func(name, ver string) {
		ver = strings.TrimLeft(strings.TrimSpace(ver), "^~>=<")
		if a := checkDependency("npm", name, ver, rel, 1, popularNPM); a != nil {
			alerts = append(alerts, *a)
		}
	}
	for name, ver := range pkg.Dependencies {
		check(name, ver)
	}
	for name, ver := range pkg.DevDependencies {
		check(name, ver)
	}
	return alerts
}

func scanRequirementsTXT(fullPath, rel string) []SupplyChainAlert {
	f, err := os.Open(fullPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var alerts []SupplyChainAlert
	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		name, ver := parseRequirement(line)
		if name == "" {
			continue
		}
		if a := checkDependency("PyPI", name, ver, rel, lineNum, popularPyPI); a != nil {
			alerts = append(alerts, *a)
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "intel: error scanning %s: %v\n", rel, err)
	}
	return alerts
}

func parseRequirement(line string) (name, version string) {
	for _, sep := range []string{"==", ">=", "<=", "~=", "!="} {
		if idx := strings.Index(line, sep); idx >= 0 {
			name = strings.TrimSpace(line[:idx])
			version = strings.TrimSpace(strings.Split(line[idx+len(sep):], ",")[0])
			break
		}
	}
	if name == "" {
		name = strings.TrimSpace(line)
	}
	if idx := strings.Index(name, "["); idx >= 0 {
		name = name[:idx]
	}
	return strings.ToLower(name), version
}

func checkDependency(eco, name, ver, rel string, line int, popular []string) *SupplyChainAlert {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return nil
	}
	key := strings.ToLower(eco) + ":" + low + "@" + ver
	if reason, bad := knownMalicious[key]; bad {
		return &SupplyChainAlert{
			Ecosystem: eco,
			Package:   name,
			Version:   ver,
			File:      rel,
			Line:      line,
			Kind:      "known-malicious",
			Message:   "Known malicious package " + name + "@" + ver + ": " + reason,
		}
	}
	// Typosquat check: ignore scoped packages and very short names (<5 chars).
	if len(low) < 5 || strings.HasPrefix(low, "@") {
		return nil
	}
	for _, p := range popular {
		if low == p {
			return nil
		}
		d := levenshtein(low, p)
		maxDist := 1
		if len(p) >= 8 {
			maxDist = 2
		}
		if d > 0 && d <= maxDist {
			return &SupplyChainAlert{
				Ecosystem: eco,
				Package:   name,
				Version:   ver,
				File:      rel,
				Line:      line,
				Kind:      "typosquat",
				SimilarTo: p,
				Message:   "Potential " + eco + " typosquatting package '" + name + "' (edit distance from popular package '" + p + "')",
			}
		}
	}
	return nil
}

func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := prev[j] + 1
			ins := curr[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			curr[j] = m
		}
		copy(prev, curr)
	}
	return prev[len(rb)]
}
