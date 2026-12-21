package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestASCIIJSONEscapesNonASCII(t *testing.T) {
	in := []byte(`{"rules":[{"id":"a","message":"caf\u00e9 — ok","meta":"日本語"}]}`)
	out := asciiJSON(in)
	for i, b := range out {
		if b >= 0x80 {
			t.Fatalf("byte at %d is non-ASCII: %#x", i, b)
		}
	}
	var parsed struct {
		Rules []struct {
			Message string `json:"message"`
			Meta    string `json:"meta"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("asciiJSON output is not valid JSON: %v", err)
	}
	if len(parsed.Rules) != 1 || parsed.Rules[0].Meta != "日本語" {
		t.Fatalf("round-trip lost content: %+v", parsed)
	}
	if !strings.Contains(parsed.Rules[0].Message, "café") {
		t.Fatalf("round-trip lost accented text: %q", parsed.Rules[0].Message)
	}
}

func TestASCIIJSONPassesASCIIThrough(t *testing.T) {
	in := []byte(`{"rules":[{"id":"x"}]}`)
	if got := string(asciiJSON(in)); got != string(in) {
		t.Fatalf("ASCII input must be unchanged, got %q", got)
	}
}

func TestPackFileName(t *testing.T) {
	cases := map[string]string{
		"p/default":                          "default.json",
		"p/security-audit":                   "security-audit.json",
		"https://semgrep.dev/c/p/default":    "default.json",
		"https://semgrep.dev/c/p/python?x=1": "python.json",
	}
	for in, want := range cases {
		if got := packFileName(in); got != want {
			t.Errorf("packFileName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidatePackJSONRejectsNonBundle(t *testing.T) {
	if err := validatePackJSON([]byte(`{"hello":"world"}`)); err == nil {
		t.Fatal("expected error for object without rules")
	}
	if err := validatePackJSON([]byte(`not json`)); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	if err := validatePackJSON([]byte(`{"rules":[{"id":"x"}]}`)); err != nil {
		t.Fatalf("valid bundle rejected: %v", err)
	}
}

func TestUpsertPackReplacesSamePack(t *testing.T) {
	packs := upsertPack(nil, vendoredPack{Pack: "p/default", SHA256: "aaa"})
	packs = upsertPack(packs, vendoredPack{Pack: "p/default", SHA256: "bbb"})
	if len(packs) != 1 || packs[0].SHA256 != "bbb" {
		t.Fatalf("expected single updated entry, got %+v", packs)
	}
}
