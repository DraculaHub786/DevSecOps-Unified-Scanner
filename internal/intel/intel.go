// Package intel provides local-first vulnerability intelligence (CISA KEV, FIRST EPSS)
// and supply-chain heuristics (typosquatting / known-malicious packages) with zero
// required network egress.
package intel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// embeddedKEV holds a curated subset of widely exploited CISA KEV CVEs so offline
// scans immediately flag confirmed active-exploitation risks. Fresh full catalogs
// can be placed in <repo>/.sentinel/intel/kev.json.
var embeddedKEV = map[string]bool{
	"CVE-2021-44228": true, // Apache Log4j2 (Log4Shell)
	"CVE-2021-45046": true, // Apache Log4j2
	"CVE-2022-22965": true, // Spring Framework (Spring4Shell)
	"CVE-2022-0778":  true, // OpenSSL infinite loop
	"CVE-2023-22515": true, // Atlassian Confluence
	"CVE-2023-23397": true, // Microsoft Outlook
	"CVE-2023-34362": true, // MOVEit Transfer
	"CVE-2023-38545": true, // curl SOCKS5 heap buffer overflow
	"CVE-2023-44487": true, // HTTP/2 Rapid Reset
	"CVE-2023-4863":  true, // libwebp heap buffer overflow
	"CVE-2023-4966":  true, // Citrix Bleed
	"CVE-2024-21887": true, // Ivanti Connect Secure
	"CVE-2024-27198": true, // JetBrains TeamCity
	"CVE-2024-3094":  true, // XZ Utils backdoor
	"CVE-2024-3400":  true, // Palo Alto PAN-OS
	"CVE-2024-6387":  true, // OpenSSH regreSSHion
}

// Feed holds optional locally-synced KEV and EPSS data loaded from disk.
type Feed struct {
	kev  map[string]bool
	epss map[string]float64
}

// Load opens local feeds from <repoPath>/.sentinel/intel/ if present, layered over
// the embedded offline KEV catalog.
func Load(repoPath string) *Feed {
	f := &Feed{
		kev:  make(map[string]bool, len(embeddedKEV)),
		epss: make(map[string]float64),
	}
	for k, v := range embeddedKEV {
		f.kev[k] = v
	}
	if dir, err := Dir(); err == nil {
		f.merge(dir)
	}
	if repoPath != "" {
		f.merge(filepath.Join(repoPath, ".sentinel", "intel"))
	}
	return f
}

// Dir is the per-user feed directory written by "sentinel intel sync".
func Dir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "sentinel", "intel"), nil
}

func (f *Feed) merge(dir string) {
	kevPath := filepath.Join(dir, "kev.json")
	if data, err := os.ReadFile(kevPath); err == nil {
		// Support either CISA's {"vulnerabilities":[{"cveID":"..."}]} or a plain string slice.
		var cisa struct {
			Vulnerabilities []struct {
				CVEID string `json:"cveID"`
			} `json:"vulnerabilities"`
		}
		if json.Unmarshal(data, &cisa) == nil && len(cisa.Vulnerabilities) > 0 {
			for _, v := range cisa.Vulnerabilities {
				if id := strings.ToUpper(strings.TrimSpace(v.CVEID)); id != "" {
					f.kev[id] = true
				}
			}
		} else {
			var list []string
			if json.Unmarshal(data, &list) == nil {
				for _, id := range list {
					if id = strings.ToUpper(strings.TrimSpace(id)); id != "" {
						f.kev[id] = true
					}
				}
			}
		}
	}

	epssPath := filepath.Join(dir, "epss.json")
	if data, err := os.ReadFile(epssPath); err == nil {
		var scores map[string]float64
		if json.Unmarshal(data, &scores) == nil {
			for k, v := range scores {
				f.epss[strings.ToUpper(strings.TrimSpace(k))] = v
			}
		}
	}
}

// Lookup returns (isKEV, epssScore) for the given CVE identifier.
func (f *Feed) Lookup(cve string) (bool, float64) {
	if f == nil || cve == "" {
		return false, 0
	}
	id := strings.ToUpper(strings.TrimSpace(cve))
	return f.kev[id], f.epss[id]
}
