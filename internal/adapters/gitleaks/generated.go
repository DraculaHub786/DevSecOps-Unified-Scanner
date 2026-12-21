package gitleaks

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
)

//go:embed rules_gen.json
var generatedJSON []byte

type allowlist struct {
	Regexes, Paths []*regexp.Regexp
	Stopwords      []string
	Target         string
}

type generatedRule struct {
	ID, Description string
	re, path        *regexp.Regexp
	keywords        []string
	entropy         float64
	group           int
	allow           []allowlist
}

type genHit struct {
	rule   *generatedRule
	secret string
}

var loadGenerated = sync.OnceValues(func() ([]generatedRule, string) {
	var raw []struct {
		ID, Description, Regex, Path string
		Keywords                     []string
		Entropy                      float64
		Group                        int
		Allow                        []struct {
			Regexes, Paths, Stopwords []string
			Target                    string
		}
	}
	if err := json.Unmarshal(generatedJSON, &raw); err != nil {
		panic("bad embedded secret rules: " + err.Error())
	}
	compile := func(in []string) (out []*regexp.Regexp) {
		for _, s := range in {
			out = append(out, regexp.MustCompile(s))
		}
		return out
	}
	rules := make([]generatedRule, 0, len(raw))
	for _, r := range raw {
		g := generatedRule{ID: r.ID, Description: r.Description, re: regexp.MustCompile(r.Regex),
			keywords: r.Keywords, entropy: r.Entropy, group: r.Group}
		if r.Path != "" {
			g.path = regexp.MustCompile(r.Path)
		}
		for _, a := range r.Allow {
			g.allow = append(g.allow, allowlist{compile(a.Regexes), compile(a.Paths), a.Stopwords, a.Target})
		}
		rules = append(rules, g)
	}
	sum := sha256.Sum256(generatedJSON)
	return rules, hex.EncodeToString(sum[:8])
})

func (r *generatedRule) allowed(path, line, match, secret string) bool {
	for _, a := range r.allow {
		for _, p := range a.Paths {
			if p.MatchString(path) {
				return true
			}
		}
		target := secret
		switch a.Target {
		case "line":
			target = line
		case "match":
			target = match
		}
		for _, re := range a.Regexes {
			if re.MatchString(target) {
				return true
			}
		}
		lower := strings.ToLower(secret)
		for _, w := range a.Stopwords {
			if strings.Contains(lower, strings.ToLower(w)) {
				return true
			}
		}
	}
	return false
}

// matchGenerated applies the gitleaks rule set to one line.
func matchGenerated(path, line string) (hits []genHit) {
	rules, _ := loadGenerated()
	lower := strings.ToLower(line)
	for i := range rules {
		r := &rules[i]
		if r.path != nil && !r.path.MatchString(path) {
			continue
		}
		found := len(r.keywords) == 0
		for _, k := range r.keywords {
			if strings.Contains(lower, k) {
				found = true
				break
			}
		}
		if !found {
			continue
		}
		for _, m := range r.re.FindAllStringSubmatch(line, -1) {
			secret := m[0]
			if r.group > 0 && r.group < len(m) {
				secret = m[r.group]
			} else if r.group == 0 {
				for _, g := range m[1:] {
					if g != "" {
						secret = g
						break
					}
				}
			}
			if secret == "" || (r.entropy > 0 && shannonEntropy(secret) <= r.entropy) || r.allowed(path, line, m[0], secret) {
				continue
			}
			hits = append(hits, genHit{r, secret})
		}
	}
	return hits
}
