package rules

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestRulePackLoads is a regression guard for the worst failure mode this project hit
// twice: one malformed rule pattern makes the entire YAML file unparseable, Semgrep then
// loads zero rules, and a scan reports "0 findings" — which reads as "your code is clean"
// when in fact nothing was scanned.
//
// It shells out to `semgrep --validate` because the Go code embeds the file rather than
// parsing it, so a syntax error is invisible to every other test.
func TestRulePackLoads(t *testing.T) {
	semgrepBin, err := exec.LookPath("semgrep")
	if err != nil {
		t.Skip("semgrep not installed; skipping rule pack validation")
	}

	// "semgrep --validate" downloads Semgrep's own rule lints from semgrep.dev. Without
	// network access it retries for about 90 seconds and then fails, which is not a rule
	// problem, so skip instead of failing.
	conn, dialErr := net.DialTimeout("tcp", "semgrep.dev:443", 3*time.Second)
	if dialErr != nil {
		t.Skip("semgrep.dev is unreachable; skipping rule pack validation")
	}
	conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	out, _ := exec.CommandContext(ctx, semgrepBin, "--validate", "--config", "sast-rules.yml").CombinedOutput()
	output := string(out)

	// The success line reads "found 0 configuration error(s)", so a naive substring
	// check for "configuration error" wrongly fails on a perfectly valid pack.
	// Match the success line explicitly instead.
	if !strings.Contains(output, "Configuration is valid") {
		t.Fatalf("rule pack failed to validate, which makes every scan report a false 'clean':\n%s", output)
	}
	// A pack that loads but yields zero rules is equally dangerous.
	if strings.Contains(output, "and 0 rule(s)") {
		t.Fatalf("rule pack validated but contains zero rules:\n%s", output)
	}
}
