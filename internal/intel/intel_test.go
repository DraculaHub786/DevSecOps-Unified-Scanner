package intel

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFeedLookupKEVAndEPSS(t *testing.T) {
	d := t.TempDir()
	intelDir := filepath.Join(d, ".sentinel", "intel")
	if err := os.MkdirAll(intelDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(intelDir, "kev.json"), []byte(`{"vulnerabilities":[{"cveID":"CVE-2099-0001"}]}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(intelDir, "epss.json"), []byte(`{"CVE-2099-0001":0.92}`), 0644); err != nil {
		t.Fatal(err)
	}

	feed := Load(d)
	if isKEV, _ := feed.Lookup("CVE-2021-44228"); !isKEV {
		t.Error("expected embedded Log4Shell CVE to be marked KEV")
	}
	if isKEV, epss := feed.Lookup("cve-2099-0001"); !isKEV || epss != 0.92 {
		t.Errorf("expected local feed KEV=true EPSS=0.92, got KEV=%v EPSS=%v", isKEV, epss)
	}
}

func TestScanManifestsTyposquatAndMalicious(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "package.json"), []byte(`{"dependencies":{"lodsh":"1.0.0","express":"4.18.2","event-stream":"3.3.6"}}`), 0644)
	os.WriteFile(filepath.Join(d, "requirements.txt"), []byte("reqeusts==2.31.0\nrequests==2.32.0\n"), 0644)

	alerts := ScanManifests(d, []string{"package.json", "requirements.txt"})
	kinds := map[string]string{}
	for _, a := range alerts {
		kinds[a.Package] = a.Kind
	}
	if kinds["lodsh"] != "typosquat" {
		t.Errorf("expected lodsh to be flagged as typosquat, got %q", kinds["lodsh"])
	}
	if kinds["event-stream"] != "known-malicious" {
		t.Errorf("expected event-stream@3.3.6 as known-malicious, got %q", kinds["event-stream"])
	}
	if kinds["reqeusts"] != "typosquat" {
		t.Errorf("expected reqeusts to be flagged as typosquat, got %q", kinds["reqeusts"])
	}
	if _, bad := kinds["express"]; bad {
		t.Error("legitimate package express should not be flagged")
	}
	if _, bad := kinds["requests"]; bad {
		t.Error("legitimate package requests should not be flagged")
	}
}

func TestDiffSBOMsCycloneDX(t *testing.T) {
	oldComps := []SBOMComponent{
		{Name: "axios", Version: "1.0.0", License: "MIT"},
		{Name: "oldlib", Version: "0.1.0"},
	}
	newComps := []SBOMComponent{
		{Name: "axios", Version: "1.6.0", License: "Apache-2.0"},
		{Name: "newlib", Version: "2.0.0"},
	}
	diff := DiffSBOMs(oldComps, newComps)
	if len(diff.Added) != 1 || diff.Added[0].Name != "newlib" {
		t.Errorf("unexpected added: %+v", diff.Added)
	}
	if len(diff.Removed) != 1 || diff.Removed[0].Name != "oldlib" {
		t.Errorf("unexpected removed: %+v", diff.Removed)
	}
	if len(diff.Changed) != 1 || diff.Changed[0].OldVersion != "1.0.0" || diff.Changed[0].NewLicense != "Apache-2.0" {
		t.Errorf("unexpected changed: %+v", diff.Changed)
	}
}
