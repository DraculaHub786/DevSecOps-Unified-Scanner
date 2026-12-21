package gitleaks

import "testing"

// Fake tokens are split so that this file does not trigger the scanner.
func TestGeneratedRules(t *testing.T) {
	for want, line := range map[string]string{
		"gitlab-pat":       "t='glp" + "at-Zx9Kq2Lm7Pw4Rt8Vb3Nc'",
		"npm-access-token": "t='np" + "m_a8Kd93jfLq02MzXp5Rt7Vb1Nc4Hy6Gw8Se2Q'",
	} {
		found := false
		for _, h := range matchGenerated("a.js", line) {
			found = found || h.rule.ID == want
		}
		if !found {
			t.Errorf("rule %s did not match", want)
		}
	}
}
