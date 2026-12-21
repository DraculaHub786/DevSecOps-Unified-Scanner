package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/adapters/gitleaks"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/adapters/govulncheck"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/adapters/nuclei"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/adapters/osv"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/adapters/resilience"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/adapters/semgrep"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/adapters/trivy"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/baseline"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/config"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/orchestrator"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/report"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/threatmodel"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/ui"
)

func newScanCmd() *cobra.Command {
	var (
		onlyCategories  []string
		skipCategories  []string
		targetURL       string
		dastFlag        bool
		resilienceFlag  bool
		ciMode          bool
		allowLite       bool
		useBaseline     bool
		changedOnly     bool
		failOn          string
		formatStr       string
		outFile         string
		authorized      bool
		configPath      string
		repoPath        string
		sinceRef        string
		showCoverage    bool
		offline         bool
		noColor         bool
		trustRepoPolicy bool
		allFlag         bool
		quickFlag       bool
		simulateFlag    bool
	)

	cmd := &cobra.Command{
		Use:   "scan [path]",
		Short: "Scan repository or directory for security vulnerabilities",
		Args:  cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			if noColor {
				report.DisableColors()
			}
			if len(args) > 0 {
				repoPath = args[0]
			} else {
				repoPath = "."
			}

			if simulateFlag {
				ui.RunSimulationDemo(repoPath)
			}

			runScanInternal(
				repoPath,
				configPath,
				onlyCategories,
				skipCategories,
				changedOnly,
				nil,
				failOn,
				formatStr,
				outFile,
				ciMode,
				allowLite,
				useBaseline,
				targetURL,
				offline,
				authorized,
				sinceRef,
				trustRepoPolicy,
				allFlag,
				quickFlag,
			)
		},
	}

	cmd.Flags().StringVar(&configPath, "config", "", "Explicit path to .sentinel.yml policy file (e.g. from trusted base ref)")
	cmd.Flags().StringSliceVar(&onlyCategories, "only", nil, "Scan specific categories only (sast,sca,secrets,iac,dast,resilience)")
	cmd.Flags().StringSliceVar(&skipCategories, "skip", nil, "Skip specific categories")
	cmd.Flags().StringVar(&targetURL, "target", "", "Target URL for DAST scanning")
	cmd.Flags().BoolVar(&dastFlag, "dast", false, "Enable DAST runtime scanning")
	cmd.Flags().BoolVar(&authorized, "i-have-authorization", false, "Mandatory authorization flag for DAST scanning")
	cmd.Flags().BoolVar(&resilienceFlag, "resilience", false, "Enable resilience/DoS posture checks")
	cmd.Flags().BoolVar(&ciMode, "ci", false, "CI mode: fail build on threshold and halt if missing tools unless --allow-lite")
	cmd.Flags().BoolVar(&allowLite, "allow-lite", false, "Allow embedded fallback engines to run in --ci mode without failing")
	cmd.Flags().BoolVar(&noFail, "no-fail", false, "Report only: exit 0 even when findings reach the threshold")
	cmd.Flags().BoolVar(&useBaseline, "baseline", false, "Filter out accepted baseline findings from .sentinel/baseline.json")
	cmd.Flags().BoolVar(&changedOnly, "changed-only", false, "Scan only modified and uncommitted files in git workspace")
	cmd.Flags().StringVar(&sinceRef, "since", "", "Scan files changed since git ref or commit SHA (e.g. main, HEAD~1)")
	cmd.Flags().BoolVar(&showCoverage, "show-coverage", true, "Show category coverage summary in report output")
	cmd.Flags().StringVar(&failOn, "fail-on", "high", "Fail gating on severity: critical|high|medium|low")
	cmd.Flags().StringVar(&formatStr, "format", "terminal", "Output formats (terminal,sarif,json,markdown,html,junit)")
	cmd.Flags().StringVar(&outFile, "out", "", "File path to write primary report output")
	cmd.Flags().BoolVar(&offline, "offline", false, "Disable network requests")
	cmd.Flags().BoolVar(&noColor, "no-color", false, "Disable ANSI color output in terminal")
	cmd.Flags().BoolVar(&trustRepoPolicy, "trust-repo-policy", false, "In --ci, accept a .sentinel.yml found inside the scanned repository (default: refuse; use --config with a trusted policy)")
	cmd.Flags().BoolVar(&allFlag, "all", false, "Unified scan: all checks + container images, git history, SBOM, and threat model into a single combined report")
	cmd.Flags().BoolVar(&quickFlag, "quick", false, "Quick pre-commit scan: changed files only, secrets and SAST")
	cmd.Flags().BoolVar(&simulateFlag, "simulate", false, "Run rich dynamic cybersecurity scanning simulation HUD")

	return cmd
}

func runScanInternal(
	repoPath string,
	configPath string,
	onlyCategories []string,
	skipCategories []string,
	changedOnly bool,
	changedFiles []string,
	failOn string,
	formatStr string,
	outFile string,
	ciMode bool,
	allowLite bool,
	useBaseline bool,
	targetURL string,
	offline bool,
	authorized bool,
	sinceRef string,
	trustRepoPolicy bool,
	allFlag bool,
	quickFlag bool,
) {
	absRepo, err := filepath.Abs(repoPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error resolving path: %v\n", err)
		os.Exit(2)
	}

	// Policy that lives in the code under review is controlled by whoever wrote that
	// code, so a CI gate must not obey it unless the caller says so explicitly.
	if err := checkUntrustedPolicy(ciMode, configPath, trustRepoPolicy, absRepo); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v.\n", err)
		fmt.Fprintln(os.Stderr, "Pass --config <policy from the protected base branch>, or --trust-repo-policy to accept this file.")
		os.Exit(2)
	}

	var cfg *config.Config
	if configPath != "" {
		loaded, err := config.LoadFile(configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading policy from %s: %v\n", configPath, err)
			os.Exit(2)
		}
		cfg = loaded
		fmt.Printf("Policy: %s\n", configPath)
	} else {
		loaded, err := config.Load(absRepo)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: invalid .sentinel.yml: %v\n", err)
			os.Exit(2)
		}
		cfg = loaded
		if !ciMode && !trustRepoPolicy && restrictRepoPolicy(cfg) {
			fmt.Fprintln(os.Stderr, "Repo policy tried to weaken the scan; ignored. Use --trust-repo-policy to accept it.")
		}
	}

	if auditWarnings := config.Audit(cfg); len(auditWarnings) > 0 {
		for _, w := range auditWarnings {
			fmt.Fprintf(os.Stderr, "⚠️ Policy Audit: %s\n", w)
		}
	}

	cfg.TrustRepo = trustRepoPolicy

	if offline {
		cfg.Offline = true
	}

	if scanHistoryFlag {
		cfg.Scanners.Secrets.ScanHistory = true
	}

	if failOn != "" {
		cfg.Thresholds.FailOn = failOn
	}

	if targetURL != "" {
		cfg.Scanners.DAST.Enabled = true
		cfg.Scanners.DAST.Target = targetURL
	}

	// Scan profiles (Phase 3)
	if quickFlag {
		changedOnly = true
		if len(onlyCategories) == 0 {
			onlyCategories = []string{"secrets", "sast"}
		}
	}
	if allFlag {
		cfg.Scanners.Secrets.ScanHistory = true
		cfg.Scanners.Resilience.Enabled = true
		onlyCategories = nil
		skipCategories = nil
	}

	if sinceRef != "" {
		changedOnly = true
		changedFiles = detectGitChangedSince(absRepo, sinceRef)
	} else if changedOnly && len(changedFiles) == 0 {
		changedFiles = detectGitChangedFiles(absRepo)
	}

	scheduler := orchestrator.NewScheduler(
		gitleaks.New(),
		osv.New(),
		semgrep.New(),
		trivy.New(),
		nuclei.NewWithAuth(authorized),
		resilience.New(),
		govulncheck.New(),
	)

	opts := orchestrator.ScanOptions{
		RepoPath:       absRepo,
		OnlyCategories: onlyCategories,
		SkipCategories: skipCategories,
		TargetURL:      targetURL,
		Incremental:    changedOnly,
		ChangedFiles:   changedFiles,
		Timeout:        90 * time.Second,
		CI:             ciMode,
		AllowLite:      allowLite,
	}

	var liveHUD *ui.LiveHUD
	isInteractiveTerminal := ui.IsInteractive() && !ciMode && (formatStr == "" || strings.Contains(strings.ToLower(formatStr), "terminal"))
	if isInteractiveTerminal {
		liveHUD = ui.NewLiveHUD(absRepo)
		liveHUD.Start(context.Background())
		opts.OnProgress = func(stage string, detail string) {
			if liveHUD != nil {
				liveHUD.UpdateProgress(stage, detail)
			}
		}
	}

	result, err := scheduler.Execute(context.Background(), cfg, opts)
	if liveHUD != nil {
		if result != nil {
			liveHUD.SetFindings(result.Summary.Critical, result.Summary.High, result.Summary.Medium, result.Summary.Low)
		}
		liveHUD.Stop()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Scan execution failed: %v\n", err)
		os.Exit(2)
	}

	// Unified Scan Profile --all enhancements
	if allFlag {
		images := discoverContainerImages(absRepo)
		if len(images) > 0 {
			fmt.Printf("🐳 [Scan --all] Discovered %d container images: %s\n", len(images), strings.Join(images, ", "))
			for _, img := range images {
				imgFindings, err := trivy.ScanImage(context.Background(), img)
				if err == nil && len(imgFindings) > 0 {
					result.Findings = append(result.Findings, imgFindings...)
				}
			}
		}

		// Generate SBOM into .sentinel/reports/bom.cdx.json
		sbomPath := filepath.Join(absRepo, ".sentinel", "reports", "bom.cdx.json")
		_ = os.MkdirAll(filepath.Dir(sbomPath), 0755)
		if err := trivy.GenerateSBOM(context.Background(), absRepo, "cyclonedx", sbomPath); err == nil {
			fmt.Printf("📦 [Scan --all] SBOM saved to: %s\n", sbomPath)
		}

		// Generate Threat Model into .sentinel/reports/threat-model.md
		tmPath := filepath.Join(absRepo, ".sentinel", "reports", "threat-model.md")
		_ = os.MkdirAll(filepath.Dir(tmPath), 0755)
		if tmReport, err := threatmodel.GenerateThreatModel(absRepo, result.Findings); err == nil {
			_ = os.WriteFile(tmPath, []byte(tmReport.RenderMarkdown()), 0644)
			fmt.Printf("🗺️ [Scan --all] Threat Model saved to: %s\n", tmPath)
		}

		// Re-correlate and recalculate summary counts
		result.Findings = orchestrator.CorrelateAndDeduplicate(result.Findings)
		result.Summary = orchestrator.Summarize(result.Findings)
	}

	// Filter baseline if requested
	if useBaseline {
		if baselineSet, err := baseline.Load(absRepo); err == nil {
			origCount := len(result.Findings)
			result.Findings = baseline.FilterNewFindings(result.Findings, baselineSet)
			// Recount after filtering: the header total must match the list below it.
			result.Summary = orchestrator.Summarize(result.Findings)
			fmt.Printf("🛡️ Baseline filter applied: %d accepted findings ignored (%d new findings remain)\n",
				origCount-len(result.Findings), len(result.Findings))
		} else {
			fmt.Fprintf(os.Stderr, "Warning: failed to load baseline: %v\n", err)
		}
	}

	// Save to local SQLite history
	if store, err := report.NewSQLiteStore(absRepo); err == nil {
		_ = store.RecordScan(result, getGitCommit(absRepo))
	}

	// Save to .sentinel/last-scan.json cache for instant explain / fix commands (P-11)
	lastScanFile := filepath.Join(absRepo, ".sentinel", "last-scan.json")
	_ = os.MkdirAll(filepath.Dir(lastScanFile), 0755)
	// Carry first_seen forward from the previous scan so unchanged findings keep their
	// original detection time instead of reporting as brand new on every run (R-7).
	if prevData, err := os.ReadFile(lastScanFile); err == nil {
		var prev orchestrator.ScanResult
		if json.Unmarshal(prevData, &prev) == nil {
			orchestrator.CarryForwardFirstSeen(result.Findings, prev.Findings)
		}
	}
	if data, err := json.MarshalIndent(result, "", "  "); err == nil {
		_ = os.WriteFile(lastScanFile, data, 0644)
	}

	// Render requested formats
	formats := strings.Split(formatStr, ",")
	if len(formats) == 0 || (len(formats) == 1 && formats[0] == "") {
		formats = cfg.Output.Formats
	}

	for _, fmtType := range formats {
		fmtType = strings.TrimSpace(strings.ToLower(fmtType))
		switch fmtType {
		case "terminal":
			report.RenderTerminal(os.Stdout, result, cfg.Thresholds.FailOn)
		case "sarif":
			sarifData, err := report.GenerateSARIFWithCoverage(result.Findings, result.Coverage)
			if err == nil {
				if outFile != "" {
					_ = os.WriteFile(outFile, sarifData, 0644)
					fmt.Printf("SARIF report written to: %s\n", outFile)
				} else {
					defaultOut := filepath.Join(absRepo, ".sentinel", "reports", "results.sarif")
					_ = os.MkdirAll(filepath.Dir(defaultOut), 0755)
					_ = os.WriteFile(defaultOut, sarifData, 0644)
				}
			}
		case "json":
			jsonData, err := report.GenerateJSON(result)
			if err == nil {
				if outFile != "" {
					_ = os.WriteFile(outFile, jsonData, 0644)
					fmt.Printf("JSON report written to: %s\n", outFile)
				} else {
					defaultOut := filepath.Join(absRepo, ".sentinel", "reports", "results.json")
					_ = os.MkdirAll(filepath.Dir(defaultOut), 0755)
					_ = os.WriteFile(defaultOut, jsonData, 0644)
				}
			}
		case "markdown", "md":
			md := report.GenerateMarkdown(result, cfg.Thresholds.FailOn)
			if outFile != "" {
				_ = os.WriteFile(outFile, []byte(md), 0644)
				fmt.Printf("Markdown report written to: %s\n", outFile)
			} else {
				defaultOut := filepath.Join(absRepo, ".sentinel", "reports", "summary.md")
				_ = os.MkdirAll(filepath.Dir(defaultOut), 0755)
				_ = os.WriteFile(defaultOut, []byte(md), 0644)
			}
		case "html":
			htmlContent := report.GenerateHTML(result, cfg.Thresholds.FailOn)
			if outFile != "" {
				_ = os.WriteFile(outFile, []byte(htmlContent), 0644)
				fmt.Printf("HTML report written to: %s\n", outFile)
			} else {
				defaultOut := filepath.Join(absRepo, ".sentinel", "reports", "report.html")
				_ = os.MkdirAll(filepath.Dir(defaultOut), 0755)
				_ = os.WriteFile(defaultOut, []byte(htmlContent), 0644)
			}
		case "junit", "xml":
			junitData, err := report.GenerateJUnit(result, cfg.Thresholds.FailOn)
			if err == nil {
				if outFile != "" {
					_ = os.WriteFile(outFile, junitData, 0644)
					fmt.Printf("JUnit report written to: %s\n", outFile)
				} else {
					defaultOut := filepath.Join(absRepo, ".sentinel", "reports", "junit.xml")
					_ = os.MkdirAll(filepath.Dir(defaultOut), 0755)
					_ = os.WriteFile(defaultOut, junitData, 0644)
				}
			}
		}
	}

	// Gating check for CI mode exit code
	for _, c := range result.Coverage {
		if c.Status == "failed" || c.Status == "partial" {
			fmt.Fprintf(os.Stderr, "Scan incomplete: %s %s: %s\n", c.Category, c.Status, c.Detail)
			os.Exit(2)
		}
	}
	if !noFail && shouldFailGating(ciMode, cfg.Thresholds.FailOn, result.Findings) {
		os.Exit(1)
	}

	os.Exit(0)
}

// noFail is set by --no-fail for report-only runs.
var noFail bool

// scanHistoryFlag is set by `sentinel secrets --history`.
var scanHistoryFlag bool

func shouldFailGating(ciMode bool, failOn string, findings []orchestrator.Finding) bool {
	failRank := orchestrator.SeverityRank(failOn)
	for _, f := range findings {
		if orchestrator.SeverityRank(f.Severity) >= failRank {
			return true
		}
	}
	return false
}

func checkUntrustedPolicy(ciMode bool, configPath string, trustRepoPolicy bool, absRepo string) error {
	if ciMode && configPath == "" && !trustRepoPolicy {
		if _, statErr := os.Stat(filepath.Join(absRepo, ".sentinel.yml")); statErr == nil {
			return fmt.Errorf("--ci found .sentinel.yml inside the scanned repository. Policy from the code under review is untrusted")
		}
	}
	return nil
}

func detectGitChangedFiles(repoPath string) []string {
	cmd := exec.Command("git", "status", "--porcelain")
	cmd.Dir = repoPath
	out, err := cmd.Output()
	if err != nil {
		fmt.Fprintf(os.Stderr, "⚠️ Warning: not a git repository or git command unavailable; falling back to full scan\n")
		return nil
	}

	var changed []string
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if len(line) > 3 {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				changed = append(changed, parts[len(parts)-1])
			}
		}
	}
	return changed
}

func detectGitChangedSince(repoPath, ref string) []string {
	cmd := exec.Command("git", "diff", "--name-only", ref)
	cmd.Dir = repoPath
	out, err := cmd.Output()
	if err != nil {
		fmt.Fprintf(os.Stderr, "⚠️ Warning: git diff failed against ref %q; falling back to full scan\n", ref)
		return nil
	}

	var changed []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			changed = append(changed, line)
		}
	}

	// Also append untracked files
	untrackedCmd := exec.Command("git", "ls-files", "--others", "--exclude-standard")
	untrackedCmd.Dir = repoPath
	if unOut, err := untrackedCmd.Output(); err == nil {
		for _, line := range strings.Split(string(unOut), "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				changed = append(changed, line)
			}
		}
	}

	return changed
}

func discoverContainerImages(repoPath string) []string {
	var images []string
	seen := make(map[string]bool)

	_ = filepath.Walk(repoPath, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		base := strings.ToLower(info.Name())
		if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile") {
			content, err := os.ReadFile(path)
			if err == nil {
				lines := strings.Split(string(content), "\n")
				for _, line := range lines {
					line = strings.TrimSpace(line)
					if strings.HasPrefix(strings.ToUpper(line), "FROM ") {
						parts := strings.Fields(line)
						if len(parts) >= 2 {
							img := parts[1]
							if !strings.EqualFold(img, "scratch") && !strings.Contains(img, "$") && !seen[img] {
								seen[img] = true
								images = append(images, img)
							}
						}
					}
				}
			}
		}
		if base == "docker-compose.yml" || base == "docker-compose.yaml" || base == "compose.yml" || base == "compose.yaml" {
			content, err := os.ReadFile(path)
			if err == nil {
				lines := strings.Split(string(content), "\n")
				for _, line := range lines {
					line = strings.TrimSpace(line)
					if strings.HasPrefix(line, "image:") {
						parts := strings.Fields(line)
						if len(parts) >= 2 {
							img := strings.Trim(parts[1], `"'`)
							if img != "" && !seen[img] {
								seen[img] = true
								images = append(images, img)
							}
						}
					}
				}
			}
		}
		return nil
	})
	return images
}
