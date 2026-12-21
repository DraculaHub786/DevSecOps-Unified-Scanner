package astgrep

import (
	"testing"

	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/config"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/orchestrator"
)

func TestParseOutputConvertsLinesAndSeverity(t *testing.T) {
	raw := `[
	  {
	    "ruleId": "js-eval-dynamic",
	    "severity": "error",
	    "message": "eval() executes its argument as code",
	    "file": "/repo/src/app.js",
	    "lines": "eval(userInput)",
	    "range": {"start": {"line": 6, "column": 0}, "end": {"line": 6, "column": 18}}
	  },
	  {
	    "ruleId": "ts-reject-unauthorized",
	    "severity": "warning",
	    "message": "rejectUnauthorized: false disables TLS certificate validation",
	    "file": "/repo/src/http.js",
	    "lines": "rejectUnauthorized: false",
	    "range": {"start": {"line": 9, "column": 2}, "end": {"line": 9, "column": 27}}
	  }
	]`
	cfg := config.DefaultConfig()
	findings, err := ParseOutput([]byte(raw), "/repo", cfg)
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}

	// Sorted by file: app.js first.
	if findings[0].File != "src/app.js" {
		t.Errorf("expected repo-relative path src/app.js, got %q", findings[0].File)
	}
	// ast-grep line numbers are 0-based; Sentinel's are 1-based.
	if findings[0].LineStart != 7 {
		t.Errorf("expected line 7 (0-based 6 + 1), got %d", findings[0].LineStart)
	}
	if findings[0].Severity != orchestrator.SeverityHigh {
		t.Errorf("error severity should map to high, got %q", findings[0].Severity)
	}
	if findings[0].Source != "ast-grep" {
		t.Errorf("source should be ast-grep, got %q", findings[0].Source)
	}
	if findings[1].Severity != orchestrator.SeverityMedium {
		t.Errorf("warning severity should map to medium, got %q", findings[1].Severity)
	}
	if findings[0].ID == findings[1].ID {
		t.Error("findings must have distinct IDs")
	}
}

func TestParseOutputRejectsGarbage(t *testing.T) {
	if _, err := ParseOutput([]byte("not json at all"), ".", config.DefaultConfig()); err == nil {
		t.Fatal("expected an error for non-JSON output")
	}
}

func TestParseOutputEmptyIsNotAnError(t *testing.T) {
	findings, err := ParseOutput([]byte(""), ".", config.DefaultConfig())
	if err != nil {
		t.Fatalf("empty output should not error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings, got %d", len(findings))
	}
}

func TestParseOutputSkipsIgnoredPaths(t *testing.T) {
	raw := `[{"ruleId":"js-eval-dynamic","severity":"error","message":"m","file":"/repo/node_modules/x.js","lines":"eval(a)","range":{"start":{"line":0},"end":{"line":0}}}]`
	cfg := config.DefaultConfig()
	findings, err := ParseOutput([]byte(raw), "/repo", cfg)
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("node_modules must be ignored by default, got %d findings", len(findings))
	}
}

func TestSeverityFromLevel(t *testing.T) {
	cases := map[string]string{
		"error":   orchestrator.SeverityHigh,
		"warning": orchestrator.SeverityMedium,
		"info":    orchestrator.SeverityLow,
		"hint":    orchestrator.SeverityLow,
		"":        orchestrator.SeverityMedium,
	}
	for in, want := range cases {
		if got := severityFromLevel(in); got != want {
			t.Errorf("severityFromLevel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRuleYAMLDeclaresPatternCountRules(t *testing.T) {
	n := 0
	for _, line := range splitLines(rulesYAML) {
		if len(line) > 4 && line[:4] == "id: " {
			n++
		}
	}
	if n != PatternCount {
		t.Errorf("rulesYAML declares %d rules, PatternCount is %d", n, PatternCount)
	}
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}
