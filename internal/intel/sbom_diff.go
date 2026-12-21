package intel

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
)

// SBOMComponent is a normalized component extracted from a CycloneDX or SPDX SBOM.
type SBOMComponent struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl,omitempty"`
	License string `json:"license,omitempty"`
}

// SBOMChange captures a single modified component between two SBOMs.
type SBOMChange struct {
	Name       string `json:"name"`
	OldVersion string `json:"old_version,omitempty"`
	NewVersion string `json:"new_version,omitempty"`
	OldLicense string `json:"old_license,omitempty"`
	NewLicense string `json:"new_license,omitempty"`
}

// SBOMDiff summarizes supply-chain drift between two SBOM snapshots.
type SBOMDiff struct {
	Added   []SBOMComponent `json:"added,omitempty"`
	Removed []SBOMComponent `json:"removed,omitempty"`
	Changed []SBOMChange    `json:"changed,omitempty"`
}

// LoadSBOM parses a CycloneDX or SPDX JSON SBOM file into normalized components.
func LoadSBOM(path string) ([]SBOMComponent, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw struct {
		BOMFormat  string `json:"bomFormat"`
		Components []struct {
			Name     string `json:"name"`
			Version  string `json:"version"`
			PURL     string `json:"purl"`
			Licenses []struct {
				License struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"license"`
			} `json:"licenses"`
		} `json:"components"`
		Packages []struct {
			Name              string `json:"name"`
			VersionInfo       string `json:"versionInfo"`
			LicenseConcluded  string `json:"licenseConcluded"`
			LicenseDeclared   string `json:"licenseDeclared"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("failed to parse SBOM JSON %s: %w", path, err)
	}

	var out []SBOMComponent
	if len(raw.Components) > 0 || raw.BOMFormat == "CycloneDX" {
		for _, c := range raw.Components {
			lic := ""
			if len(c.Licenses) > 0 {
				lic = c.Licenses[0].License.ID
				if lic == "" {
					lic = c.Licenses[0].License.Name
				}
			}
			out = append(out, SBOMComponent{
				Name:    c.Name,
				Version: c.Version,
				PURL:    c.PURL,
				License: lic,
			})
		}
		return out, nil
	}
	for _, p := range raw.Packages {
		lic := p.LicenseConcluded
		if lic == "" || lic == "NOASSERTION" {
			lic = p.LicenseDeclared
		}
		if lic == "NOASSERTION" {
			lic = ""
		}
		out = append(out, SBOMComponent{
			Name:    p.Name,
			Version: p.VersionInfo,
			License: lic,
		})
	}
	return out, nil
}

// DiffSBOMs computes added, removed, and changed (version/license) components between old and new SBOMs.
func DiffSBOMs(oldComps, newComps []SBOMComponent) SBOMDiff {
	oldMap := make(map[string]SBOMComponent, len(oldComps))
	for _, c := range oldComps {
		oldMap[c.Name] = c
	}
	newMap := make(map[string]SBOMComponent, len(newComps))
	for _, c := range newComps {
		newMap[c.Name] = c
	}

	var diff SBOMDiff
	for name, nc := range newMap {
		oc, existed := oldMap[name]
		if !existed {
			diff.Added = append(diff.Added, nc)
			continue
		}
		if oc.Version != nc.Version || oc.License != nc.License {
			diff.Changed = append(diff.Changed, SBOMChange{
				Name:       name,
				OldVersion: oc.Version,
				NewVersion: nc.Version,
				OldLicense: oc.License,
				NewLicense: nc.License,
			})
		}
	}
	for name, oc := range oldMap {
		if _, exists := newMap[name]; !exists {
			diff.Removed = append(diff.Removed, oc)
		}
	}
	sort.Slice(diff.Added, func(i, j int) bool { return diff.Added[i].Name < diff.Added[j].Name })
	sort.Slice(diff.Removed, func(i, j int) bool { return diff.Removed[i].Name < diff.Removed[j].Name })
	sort.Slice(diff.Changed, func(i, j int) bool { return diff.Changed[i].Name < diff.Changed[j].Name })
	return diff
}
