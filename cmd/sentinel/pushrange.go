package main

import (
	"os/exec"
	"strings"
)

// pushRange returns the commits a push would add: everything after the upstream.
// Without an upstream it returns "", and the scanner falls back to recent history.
func pushRange(repo string) string {
	for _, upstream := range []string{"@{u}", "origin/HEAD"} {
		cmd := exec.Command("git", "rev-parse", "--verify", "--quiet", upstream)
		cmd.Dir = repo
		if out, err := cmd.Output(); err == nil && strings.TrimSpace(string(out)) != "" {
			return upstream + "..HEAD"
		}
	}
	return ""
}
