package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/adapters/trivy"
	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/intel"
	"github.com/spf13/cobra"
)

func newSBOMCmd() *cobra.Command {
	var (
		format string
		out    string
	)

	cmd := &cobra.Command{
		Use:   "sbom [path]",
		Short: "Generate Software Bill of Materials (SBOM) in CycloneDX or SPDX format",
		Args:  cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			repoPath := "."
			if len(args) > 0 {
				repoPath = args[0]
			}
			absRepo, err := filepath.Abs(repoPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error resolving path: %v\n", err)
				os.Exit(2)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
			defer cancel()

			if err := trivy.GenerateSBOM(ctx, absRepo, format, out); err != nil {
				fmt.Fprintf(os.Stderr, "Error generating SBOM: %v\n", err)
				os.Exit(2)
			}
		},
	}

	cmd.Flags().StringVar(&format, "format", "cyclonedx", "SBOM standard: cyclonedx or spdx")
	cmd.Flags().StringVar(&out, "out", "", "Output file path (e.g. bom.cdx.json)")
	cmd.AddCommand(newSBOMDiffCmd())

	return cmd
}

func newSBOMDiffCmd() *cobra.Command {
	var (
		asJSON      bool
		failOnAdded bool
	)

	cmd := &cobra.Command{
		Use:   "diff <old-sbom.json> <new-sbom.json>",
		Short: "Compare two CycloneDX or SPDX SBOM files for added, removed, or changed components",
		Args:  cobra.ExactArgs(2),
		Run: func(cmd *cobra.Command, args []string) {
			oldComps, err := intel.LoadSBOM(args[0])
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error reading old SBOM: %v\n", err)
				os.Exit(2)
			}
			newComps, err := intel.LoadSBOM(args[1])
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error reading new SBOM: %v\n", err)
				os.Exit(2)
			}
			diff := intel.DiffSBOMs(oldComps, newComps)
			if asJSON {
				data, _ := json.MarshalIndent(diff, "", "  ")
				fmt.Println(string(data))
			} else {
				fmt.Printf("SBOM Diff: +%d added, -%d removed, ~%d changed\n", len(diff.Added), len(diff.Removed), len(diff.Changed))
				for _, c := range diff.Added {
					fmt.Printf("  + %s@%s\n", c.Name, c.Version)
				}
				for _, c := range diff.Removed {
					fmt.Printf("  - %s@%s\n", c.Name, c.Version)
				}
				for _, c := range diff.Changed {
					fmt.Printf("  ~ %s: %s -> %s", c.Name, c.OldVersion, c.NewVersion)
					if c.OldLicense != c.NewLicense {
						fmt.Printf(" (license: %s -> %s)", c.OldLicense, c.NewLicense)
					}
					fmt.Println()
				}
			}
			if failOnAdded && len(diff.Added) > 0 {
				os.Exit(1)
			}
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "Output diff as JSON")
	cmd.Flags().BoolVar(&failOnAdded, "fail-on-added", false, "Exit 1 if new components were added")
	return cmd
}
