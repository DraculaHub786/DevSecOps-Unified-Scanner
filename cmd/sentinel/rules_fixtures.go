package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// runFixtureTests runs every rules/tests/test_rules.* fixture against the real rule
// files. "semgrep --test rules/" does not do this: it pairs a rule file with a fixture of
// the same name in the same folder, so these fixtures were never executed.
//
// Semgrep pairs the merged file test_rules.yml with test_rules.<ext>. A YAML fixture
// must be named *.test.yaml so that it is not read as a rule file.
func runFixtureTests(ctx context.Context, semgrepPath string, ruleFiles map[string][]byte, fixtureDir string) error {
	tmp, err := os.MkdirTemp("", "sentinel-fixtures-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	names := make([]string, 0, len(ruleFiles))
	for name := range ruleFiles {
		names = append(names, name)
	}
	sort.Strings(names)
	var merged []any
	for _, name := range names {
		var doc struct {
			Rules []any `yaml:"rules"`
		}
		if err := yaml.Unmarshal(ruleFiles[name], &doc); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		merged = append(merged, doc.Rules...)
	}
	out, err := yaml.Marshal(map[string]any{"rules": merged})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "test_rules.yml"), out, 0o600); err != nil {
		return err
	}

	fixtures, _ := filepath.Glob(filepath.Join(fixtureDir, "test_rules.*"))
	copied := 0
	for _, f := range fixtures {
		base := filepath.Base(f)
		if base == "test_rules.yml" {
			base = "test_rules.test.yaml"
		}
		data, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(tmp, base), data, 0o600); err != nil {
			return err
		}
		copied++
	}
	if copied == 0 {
		return fmt.Errorf("no fixtures found in %s", fixtureDir)
	}

	cmd := exec.CommandContext(ctx, semgrepPath, "scan", "--test", "--metrics=off", "--disable-version-check", tmp)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("fixture tests failed: %v\n%s", err, summarizeSemgrepTest(buf.String()))
	}
	if strings.Contains(buf.String(), "No unit tests found") {
		return fmt.Errorf("semgrep found no tests to run; the fixtures are not paired with the rules")
	}
	return nil
}

// summarizeSemgrepTest keeps only the failure lines of semgrep's table output.
func summarizeSemgrepTest(s string) string {
	var keep []string
	for _, line := range strings.Split(s, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "✖") || strings.Contains(l, "missed lines") || strings.Contains(l, "mismatch") || strings.HasPrefix(l, "Failing") {
			keep = append(keep, "  "+l)
		}
	}
	if len(keep) == 0 {
		return strings.TrimSpace(s)
	}
	return strings.Join(keep, "\n")
}
