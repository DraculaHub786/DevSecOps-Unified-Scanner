package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"
)

// Semgrep registry packs are not version-addressable: the registry content changes
// without the Semgrep binary changing, so an implicit p/default fetch makes two scans
// of the same commit disagree. `sentinel rules sync` vendors a pack once, records its
// checksum, and the scan then runs against that local file - reproducible offline and
// as broad as the live pack was the day it was fetched.

type vendoredPack struct {
	Pack      string `json:"pack"`
	File      string `json:"file"`
	SHA256    string `json:"sha256"`
	Bytes     int    `json:"bytes"`
	FetchedAt string `json:"fetched_at"`
}

type vendorManifest struct {
	Version int            `json:"version"`
	Packs   []vendoredPack `json:"packs"`
}

const (
	vendoredRulesDir      = ".sentinel/rules"
	vendoredRulesManifest = "manifest.json"
	semgrepPackBaseURL    = "https://semgrep.dev/c/"
)

func newRulesSyncCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "sync <pack> [pack...]",
		Short: "Vendor Semgrep registry packs into .sentinel/rules for reproducible offline scans",
		Long: `Download one or more Semgrep registry packs (e.g. p/default, p/security-audit) into
.sentinel/rules/ and record their SHA-256 checksums in .sentinel/rules/manifest.json.

Point scanners.sast.packs at the vendored file in .sentinel.yml:

  scanners:
    sast:
      packs:
        - .sentinel/rules/default.json

A vendored pack is a local file, so scans no longer depend on what the registry serves
that day. Run "sentinel rules sync <pack>" again when you want to update it.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			outDir := vendoredRulesDir
			if err := os.MkdirAll(outDir, 0755); err != nil {
				return fmt.Errorf("creating %s: %w", outDir, err)
			}

			manifest := loadVendorManifest(filepath.Join(outDir, vendoredRulesManifest))
			client := &http.Client{Timeout: 90 * time.Second}

			for _, pack := range args {
				pack = strings.TrimSpace(pack)
				if pack == "" {
					continue
				}
				url := pack
				if !strings.HasPrefix(pack, "http://") && !strings.HasPrefix(pack, "https://") {
					url = semgrepPackBaseURL + strings.TrimPrefix(pack, "/")
				}

				fmt.Fprintf(out, "Fetching %s ...\n", url)
				data, err := httpFetch(client, url)
				if err != nil {
					return fmt.Errorf("fetching pack %s: %w", pack, err)
				}
				// Semgrep reads a local config with the platform's locale codec (cp1252 on
				// Windows), so a non-ASCII byte in the bundle crashes it with
				// UnicodeDecodeError. Escaping every non-ASCII rune as \uXXXX keeps the
				// JSON valid and pure ASCII.
				data = asciiJSON(data)
				if err := validatePackJSON(data); err != nil {
					return fmt.Errorf("pack %s is not a Semgrep rule bundle: %w", pack, err)
				}

				sum := sha256.Sum256(data)
				dest := filepath.Join(outDir, packFileName(pack))
				if err := os.WriteFile(dest, data, 0644); err != nil {
					return fmt.Errorf("writing %s: %w", dest, err)
				}

				entry := vendoredPack{
					Pack:      pack,
					File:      filepath.ToSlash(dest),
					SHA256:    hex.EncodeToString(sum[:]),
					Bytes:     len(data),
					FetchedAt: time.Now().UTC().Format(time.RFC3339),
				}
				manifest.Packs = upsertPack(manifest.Packs, entry)
				fmt.Fprintf(out, "  -> %s (%d bytes, sha256 %s...)\n", dest, entry.Bytes, entry.SHA256[:12])
			}

			manifest.Version = 1
			if err := writeVendorManifest(filepath.Join(outDir, vendoredRulesManifest), manifest); err != nil {
				return err
			}
			fmt.Fprintf(out,
				"\nVendored %d pack(s) into %s.\n"+
					"Reference them in .sentinel.yml:\n"+
					"  scanners:\n    sast:\n      packs:\n        - %s\n",
				len(manifest.Packs), outDir, manifest.Packs[len(manifest.Packs)-1].File)
			return nil
		},
	}
}

func packFileName(pack string) string {
	name := pack
	if i := strings.IndexAny(name, "?#"); i >= 0 {
		name = name[:i]
	}
	name = strings.TrimSuffix(name, "/")
	name = strings.TrimPrefix(name, "http://")
	name = strings.TrimPrefix(name, "https://")
	name = strings.TrimPrefix(name, "semgrep.dev/c/")
	name = strings.TrimPrefix(name, "p/")
	name = strings.NewReplacer("/", "-", ":", "-").Replace(name)
	if name == "" {
		name = "pack"
	}
	return name + ".json"
}

func httpFetch(client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "sentinel/"+version)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
}

// asciiJSON escapes every non-ASCII rune in a JSON document as \uXXXX. Non-ASCII bytes
// can only appear inside string literals in valid JSON, so a byte-level pass is safe.
func asciiJSON(data []byte) []byte {
	var b strings.Builder
	b.Grow(len(data) + 1024)
	for i := 0; i < len(data); {
		c := data[i]
		if c < 0x80 {
			b.WriteByte(c)
			i++
			continue
		}
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size == 1 {
			b.WriteString(`\ufffd`)
			i++
			continue
		}
		if r > 0xFFFF {
			v := r - 0x10000
			fmt.Fprintf(&b, `\u%04x\u%04x`, 0xD800+(v>>10), 0xDC00+(v&0x3FF))
		} else {
			fmt.Fprintf(&b, `\u%04x`, r)
		}
		i += size
	}
	return []byte(b.String())
}

// validatePackJSON checks the bundle is the rule-list object Semgrep expects.
// Semgrep accepts JSON rule files because YAML is a superset of JSON.
func validatePackJSON(data []byte) error {
	var bundle struct {
		Rules []json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(data, &bundle); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if len(bundle.Rules) == 0 {
		return fmt.Errorf("no rules in bundle")
	}
	return nil
}

func loadVendorManifest(path string) vendorManifest {
	var m vendorManifest
	data, err := os.ReadFile(path)
	if err != nil {
		return m
	}
	_ = json.Unmarshal(data, &m)
	return m
}

func writeVendorManifest(path string, m vendorManifest) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("writing manifest: %w", err)
	}
	return nil
}

func upsertPack(packs []vendoredPack, entry vendoredPack) []vendoredPack {
	for i := range packs {
		if packs[i].Pack == entry.Pack {
			packs[i] = entry
			return packs
		}
	}
	return append(packs, entry)
}
