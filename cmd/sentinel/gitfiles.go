package main

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

// pushedCommit holds a commit SHA and the files introduced or modified in that commit.
type pushedCommit struct {
	SHA   string
	Files []string
}

// gitStagedFiles returns files staged for the next commit (added/copied/modified).
// Deletions are excluded: there is nothing left to scan.
func gitStagedFiles(repoPath string) []string {
	lines, _ := gitStagedFilesErr(repoPath)
	return lines
}

// gitStagedFilesErr returns staged files and fails if git itself fails, so a broken
// git call never masquerades as "no changes".
func gitStagedFilesErr(repoPath string) ([]string, error) {
	return gitLinesChecked(repoPath, "diff", "--cached", "--name-only", "--diff-filter=ACMR")
}

// gitPushedFiles returns files changed in the commits that would be pushed.
// Falls back to the staged set when no upstream is configured (first push).
func gitPushedFiles(repoPath string) []string {
	commits, err := gitPushedCommits(repoPath)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var files []string
	for _, c := range commits {
		for _, f := range c.Files {
			if !seen[f] {
				seen[f] = true
				files = append(files, f)
			}
		}
	}
	return files
}

// gitPushedCommits enumerates every unpushed commit reachable from HEAD (not on any
// remote tracking branch) along with the files changed in each commit. If the repo has
// no commits yet, it returns an empty slice and nil error.
func gitPushedCommits(repoPath string) ([]pushedCommit, error) {
	// Verify HEAD exists first (fresh repo with zero commits has no HEAD).
	if _, err := gitLinesChecked(repoPath, "rev-parse", "--verify", "HEAD"); err != nil {
		return nil, nil
	}

	shas, err := gitLinesChecked(repoPath, "rev-list", "HEAD", "--not", "--remotes")
	if err != nil {
		return nil, fmt.Errorf("git rev-list failed: %w", err)
	}

	var commits []pushedCommit
	for _, sha := range shas {
		files, err := gitLinesChecked(repoPath, "diff-tree", "--root", "-r", "-m", "--no-commit-id", "--name-only", "--diff-filter=ACMR", sha)
		if err != nil {
			return nil, fmt.Errorf("git diff-tree failed for %s: %w", sha, err)
		}
		scannable := filterScannable(files)
		if len(scannable) > 0 {
			commits = append(commits, pushedCommit{SHA: sha, Files: scannable})
		}
	}
	return commits, nil
}

// gitLines runs a git subcommand inside repoPath and returns non-empty trimmed lines.
func gitLines(repoPath string, args ...string) []string {
	lines, _ := gitLinesChecked(repoPath, args...)
	return lines
}

// gitLinesChecked runs a git subcommand inside repoPath and returns trimmed lines or an error.
func gitLinesChecked(repoPath string, args ...string) ([]string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = repoPath
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

// filterScannable drops only known binary formats. An allowlist skipped
// .env.local, .pem, .key and extensionless files.
func filterScannable(paths []string) []string {
	binary := map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
		".ico": true, ".pdf": true, ".zip": true, ".gz": true, ".woff": true, ".woff2": true,
		".ttf": true, ".mp4": true, ".exe": true, ".dll": true, ".so": true}
	var kept []string
	for _, p := range paths {
		if !binary[strings.ToLower(filepath.Ext(p))] {
			kept = append(kept, p)
		}
	}
	return kept
}
