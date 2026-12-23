package rules

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// Floors for the labelled corpus in rules/corpus. Raise them as rules improve; a drop
// means a rule regressed. Each folder is named after a rule and holds vuln.<ext>, which
// the rule must flag, and safe.<ext>, the fixed version, which no rule may flag.
const (
	minRecall    = 0.90
	minPrecision = 0.95

	holdoutMinRecall    = 0.90
	holdoutMinPrecision = 0.95
)

type corpusFile struct {
	rule, path string
	vulnerable bool
}

func loadCorpus(t *testing.T, folder string) []corpusFile {
	t.Helper()
	var files []corpusFile
	dirs, err := os.ReadDir(filepath.Join("testdata", folder))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		entries, _ := os.ReadDir(filepath.Join("testdata", folder, d.Name()))
		for _, e := range entries {
			kind := strings.SplitN(e.Name(), ".", 2)[0]
			if kind != "vuln" && kind != "safe" {
				t.Fatalf("testdata/%s/%s/%s must be named vuln.<ext> or safe.<ext>", folder, d.Name(), e.Name())
			}
			files = append(files, corpusFile{d.Name(), filepath.Join("testdata", folder, d.Name(), e.Name()), kind == "vuln"})
		}
	}
	return files
}

func mergedRules(t *testing.T) string {
	t.Helper()
	paths, _ := filepath.Glob("*.yml")
	var all []any
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Rules []any `yaml:"rules"`
		}
		if err := yaml.Unmarshal(data, &doc); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		all = append(all, doc.Rules...)
	}
	out, err := yaml.Marshal(map[string]any{"rules": all})
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "all-rules.yml")
	if err := os.WriteFile(f, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func scoreCorpus(t *testing.T, folder string, minRecall, minPrecision float64) {
	semgrep, err := exec.LookPath("semgrep")
	if err != nil {
		t.Skip("semgrep not installed")
	}
	files := loadCorpus(t, folder)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, semgrep, "scan", "--metrics=off", "--disable-version-check",
		"--config", mergedRules(t), "--json", "-q", filepath.Join("testdata", folder))
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		t.Fatalf("semgrep failed: %v", err)
	}
	var res struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
		} `json:"results"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatal(err)
	}
	hits := map[string]map[string]bool{} // path -> rule ids
	for _, r := range res.Results {
		id := r.CheckID[strings.LastIndex(r.CheckID, ".")+1:]
		if strings.Contains(id, "rate-limit") {
			continue // resilience advice, not a vulnerability in the sample
		}
		if hits[r.Path] == nil {
			hits[r.Path] = map[string]bool{}
		}
		hits[r.Path][id] = true
	}

	tp, fn, fp, tn := 0, 0, 0, 0
	var missed, noisy []string
	for _, f := range files {
		got := hits[f.path]
		switch {
		case f.vulnerable && got[f.rule]:
			tp++
		case f.vulnerable:
			fn++
			missed = append(missed, f.rule)
		case len(got) > 0:
			fp++
			var ids []string
			for id := range got {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			noisy = append(noisy, fmt.Sprintf("%s -> %s", f.path, strings.Join(ids, ",")))
		default:
			tn++
		}
	}
	sort.Strings(missed)
	recall := float64(tp) / float64(tp+fn)
	precision := 1.0
	if tp+fp > 0 {
		precision = float64(tp) / float64(tp+fp)
	}
	for _, m := range missed {
		t.Logf("MISSED         %s", m)
	}
	for _, n := range noisy {
		t.Logf("FALSE POSITIVE %s", n)
	}
	t.Logf("files=%d  recall=%.2f (%d/%d)  precision=%.2f (fp=%d, clean=%d)", len(files), recall, tp, tp+fn, precision, fp, tn)
	if recall < minRecall {
		t.Errorf("recall %.2f is below the floor %.2f", recall, minRecall)
	}
	if precision < minPrecision {
		t.Errorf("precision %.2f is below the floor %.2f", precision, minPrecision)
	}
}

// TestSASTCorpus is the set the rules were written and tuned against.
func TestSASTCorpus(t *testing.T) { scoreCorpus(t, "corpus", minRecall, minPrecision) }

// TestSASTHoldout holds samples with different shapes that no rule was tuned on, so it is
// the honest estimate. Add new samples here first, measure, and only then fix the rule.
func TestSASTHoldout(t *testing.T) { scoreCorpus(t, "holdout", holdoutMinRecall, holdoutMinPrecision) }
