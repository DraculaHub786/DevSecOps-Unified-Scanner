package orchestrator

import (
	"math"
	"strings"
)

// SeverityFromCVSS maps a CVSS base score (0-10) to Sentinel's severity bracket.
// 0 or an unusable score returns "" so callers can keep whatever severity they had.
func SeverityFromCVSS(score float64) string {
	switch {
	case score >= 9.0:
		return SeverityCritical
	case score >= 7.0:
		return SeverityHigh
	case score >= 4.0:
		return SeverityMedium
	case score > 0:
		return SeverityLow
	default:
		return ""
	}
}

// ParseCVSSv3Base computes the CVSS v3.x base score from a vector string such as
// "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H". Returns 0 when the vector is not
// a well-formed v3 vector, so the caller falls back to its previous value.
func ParseCVSSv3Base(vector string) float64 {
	v := strings.TrimSpace(vector)
	if v == "" {
		return 0
	}
	// Accept the bare vector without the CVSS:3.x prefix too.
	if !strings.HasPrefix(v, "CVSS:3.0/") && !strings.HasPrefix(v, "CVSS:3.1/") && !strings.Contains(v, "/AV:") {
		return 0
	}

	metrics := make(map[string]string)
	for _, part := range strings.Split(v, "/") {
		kv := strings.SplitN(part, ":", 2)
		if len(kv) == 2 {
			metrics[strings.ToUpper(kv[0])] = strings.ToUpper(kv[1])
		}
	}

	av, okAV := cvssWeight(metrics["AV"], map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	ac, okAC := cvssWeight(metrics["AC"], map[string]float64{"L": 0.77, "H": 0.44})
	ui, okUI := cvssWeight(metrics["UI"], map[string]float64{"N": 0.85, "R": 0.62})
	if !okAV || !okAC || !okUI {
		return 0
	}

	scopeChanged := strings.EqualFold(metrics["S"], "C")
	var pr float64
	if scopeChanged {
		pr, okAV = cvssWeight(metrics["PR"], map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5})
	} else {
		pr, okAV = cvssWeight(metrics["PR"], map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27})
	}
	if !okAV {
		return 0
	}

	impactWeight := map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0}
	c, okC := cvssWeight(metrics["C"], impactWeight)
	i, okI := cvssWeight(metrics["I"], impactWeight)
	a, okA := cvssWeight(metrics["A"], impactWeight)
	if !okC || !okI || !okA {
		return 0
	}

	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0
	}

	exploitability := 8.22 * av * ac * pr * ui
	var raw float64
	if scopeChanged {
		raw = math.Min(1.08*(impact+exploitability), 10)
	} else {
		raw = math.Min(impact+exploitability, 10)
	}

	// CVSS v3 defined roundup: smallest one-decimal number >= raw.
	return math.Ceil(raw*10-1e-9) / 10
}

func cvssWeight(value string, table map[string]float64) (float64, bool) {
	w, ok := table[value]
	return w, ok
}

// NormalizeAdvisorySeverity converts a vendor severity label (GHSA/NVD style) into a
// Sentinel severity. Unknown labels return "".
func NormalizeAdvisorySeverity(label string) string {
	switch strings.ToUpper(strings.TrimSpace(label)) {
	case "CRITICAL":
		return SeverityCritical
	case "HIGH", "IMPORTANT":
		return SeverityHigh
	case "MODERATE", "MEDIUM":
		return SeverityMedium
	case "LOW":
		return SeverityLow
	default:
		return ""
	}
}
