package main

import (
	"fmt"

	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/intel"
	"github.com/spf13/cobra"
)

func newIntelCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "intel", Short: "Manage local KEV and EPSS feeds"}
	cmd.AddCommand(&cobra.Command{
		Use:   "sync",
		Short: "Download the KEV and EPSS feeds (uses the network)",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			dir, err := intel.Dir()
			if err != nil {
				return err
			}
			if err := intel.Sync(c.Context(), dir, intel.KEVURL, intel.EPSSURL); err != nil {
				return err
			}
			fmt.Println("Feeds saved to", dir)
			return nil
		},
	})
	return cmd
}
