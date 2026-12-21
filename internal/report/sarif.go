package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/DraculaHub786/DevSecOps-Unified-Scanner/internal/orchestrator"
)

// ToolVersion is stamped into SARIF tool.driver.version. main sets it from the shared
// build version so the report cannot drift from the binary.
var ToolVersion = "1.0.2"

// SARIF 2.1.0 JSON structures compatible with GitHub / GitLab Code Scanning.

type SARIFReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

type SARIFRun struct {
	Tool       SARIFTool              `json:"tool"`
	Results    []SARIFResult          `json:"results"`
	Properties map[string]interface{} `json:"properties,omitempty"`
}

type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

type SARIFDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []SARIFRule `json:"rules"`
}

type SARIFRule struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name"`
	ShortDescription     SARIFMessage      `json:"shortDescription"`
	FullDescription      SARIFMessage      `json:"fullDescription,omitempty"`
	DefaultConfiguration SARIFRuleConfig   `json:"defaultConfiguration"`
	Properties           map[string]string `json:"properties,omitempty"`
}

type SARIFRuleConfig struct {
	Level string `json:"level"` // error | warning | note | none
}

type SARIFMessage struct {
	Text string `json:"text"`
}

type SARIFResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             SARIFMessage      `json:"message"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]string `json:"properties,omitempty"`
	Locations           []SARIFLocation   `json:"locations,omitempty"`
}

type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           SARIFRegion           `json:"region"`
}

type SARIFArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type SARIFRegion struct {
	StartLine   int `json:"startLine"`
	EndLine     int `json:"endLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
}

// GenerateSARIF converts normalized Sentinel findings into valid SARIF 2.1.0 JSON.
func GenerateSARIF(findings []orchestrator.Finding) ([]byte, error) {
	return GenerateSARIFWithCoverage(findings, nil)
}

// GenerateSARIFWithCoverage converts normalized findings and coverage into valid SARIF 2.1.0 JSON (T-045, T-047).
func GenerateSARIFWithCoverage(findings []orchestrator.Finding, coverage []orchestrator.CoverageLine) ([]byte, error) {
	ruleMap := make(map[string]SARIFRule)
	var results []SARIFResult

	for _, f := range findings {
		ruleID := f.Rule
		if ruleID == "" {
			ruleID = f.ID
		}

		level := sarifLevel(f.Severity)

		if _, exists := ruleMap[ruleID]; !exists {
			ruleProps := map[string]string{
				"category": f.Category,
				"cwe":      f.CWE,
				"cve":      f.CVE,
				// GitHub Code Scanning reads "security-severity" (a CVSS-style number) to
				// colour a rule; without it every Sentinel result shows as "unknown".
				"security-severity": securitySeverity(f),
			}
			if f.OWASP != "" {
				ruleProps["owasp"] = f.OWASP
			}
			ruleMap[ruleID] = SARIFRule{
				ID:   ruleID,
				Name: f.Rule,
				ShortDescription: SARIFMessage{
					Text: f.Message,
				},
				DefaultConfiguration: SARIFRuleConfig{
					Level: level,
				},
				Properties: ruleProps,
			}
		}

		lineStart := f.LineStart
		if lineStart <= 0 {
			lineStart = 1
		}
		lineEnd := f.LineEnd
		if lineEnd < lineStart {
			lineEnd = lineStart
		}

		fp := f.Fingerprint
		if fp == "" {
			fp = f.ID
		}

		res := SARIFResult{
			RuleID: ruleID,
			Level:  level,
			Message: SARIFMessage{
				Text: f.Message,
			},
			// primaryLocationLineHash stays for GitHub's own dedupe; the explicit
			// sentinelFinding key carries the finding's stable identity so a finding that
			// shifts a few lines is still recognised as the same issue (5.4).
			PartialFingerprints: map[string]string{
				"primaryLocationLineHash": fp,
				"sentinelFinding/v1":      fp,
				"sentinelFindingId/v1":    f.ID,
			},

			Properties: map[string]string{
				"engine":    f.Engine,
				"riskScore": fmt.Sprintf("%.1f", f.RiskScore),
				"category":  f.Category,
			},
			Locations: []SARIFLocation{
				{
					PhysicalLocation: SARIFPhysicalLocation{
						ArtifactLocation: SARIFArtifactLocation{
							URI: f.File,
						},
						Region: SARIFRegion{
							StartLine:   lineStart,
							EndLine:     lineEnd,
							StartColumn: 1,
						},
					},
				},
			},
		}

		results = append(results, res)
	}

	// ruleMap is a Go map: sort by ID so two runs emit byte-identical SARIF (R-2).
	rules := make([]SARIFRule, 0, len(ruleMap))
	for _, r := range ruleMap {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	// Sort results too: a consumer that diffs two runs needs a stable order even when
	// the caller passed findings in a different slice order.
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].RuleID != results[j].RuleID {
			return results[i].RuleID < results[j].RuleID
		}
		li, lj := sarifStartLine(results[i]), sarifStartLine(results[j])
		if li != lj {
			return li < lj
		}
		return sarifURI(results[i]) < sarifURI(results[j])
	})

	runProps := make(map[string]interface{})
	if len(coverage) > 0 {
		runProps["coverage"] = coverage
	}

	report := SARIFReport{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFDriver{
						Name:           "Sentinel",
						Version:        ToolVersion,
						InformationURI: "https://github.com/DraculaHub786/DevSecOps-Unified-Scanner",
						Rules:          rules,
					},
				},
				Results:    results,
				Properties: runProps,
			},
		},
	}

	return json.MarshalIndent(report, "", "  ")
}

func sarifStartLine(r SARIFResult) int {
	if len(r.Locations) == 0 {
		return 0
	}
	return r.Locations[0].PhysicalLocation.Region.StartLine
}

func sarifURI(r SARIFResult) string {
	if len(r.Locations) == 0 {
		return ""
	}
	return r.Locations[0].PhysicalLocation.ArtifactLocation.URI
}

// securitySeverity maps a finding to the CVSS-style number GitHub Code Scanning expects
// in the rule property "security-severity". A real CVSS score wins; otherwise the
// severity bracket maps to the conventional GitHub buckets.
func securitySeverity(f orchestrator.Finding) string {
	if f.CVSS > 0 {
		return fmt.Sprintf("%.1f", f.CVSS)
	}
	switch strings.ToLower(f.Severity) {
	case orchestrator.SeverityCritical:
		return "9.0"
	case orchestrator.SeverityHigh:
		return "8.0"
	case orchestrator.SeverityMedium:
		return "5.5"
	case orchestrator.SeverityLow:
		return "3.0"
	default:
		return "0.0"
	}
}

func sarifLevel(sev string) string {
	switch strings.ToLower(sev) {
	case orchestrator.SeverityCritical, orchestrator.SeverityHigh:
		return "error"
	case orchestrator.SeverityMedium:
		return "warning"
	case orchestrator.SeverityLow, orchestrator.SeverityInfo:
		return "note"
	default:
		return "warning"
	}
}
