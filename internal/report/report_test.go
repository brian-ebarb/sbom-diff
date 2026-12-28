package report

import (
	"strings"
	"testing"

	"github.com/brian-ebarb/sbom-diff/internal/diff"
	"github.com/brian-ebarb/sbom-diff/internal/sbom"
)

func testReport() *diff.Report {
	oldS := &sbom.SBOM{Format: "spdx", FormatVersion: "SPDX-2.3", Components: []sbom.Component{
		{Name: "old-only", Version: "1.0.0", Licenses: []string{"MIT"}},
		{Name: "shared", Version: "1.0.0", Licenses: []string{"MIT"}},
	}}
	newS := &sbom.SBOM{Format: "spdx", FormatVersion: "SPDX-2.3", Components: []sbom.Component{
		{Name: "shared", Version: "1.1.0", Licenses: []string{"Apache-2.0"}},
		{Name: "new-only", Version: "0.1.0", Licenses: []string{"MIT"}},
	}}
	return diff.Compare(oldS, newS)
}

func TestParseFormat(t *testing.T) {
	f, err := ParseFormat("")
	if err != nil || f != FormatText {
		t.Errorf("empty = %q, %v; want text", f, err)
	}
	f, err = ParseFormat("JSON")
	if err != nil || f != FormatJSON {
		t.Errorf("JSON = %q, %v; want json", f, err)
	}
	if _, err := ParseFormat("xml"); err == nil {
		t.Error("expected error for xml")
	}
}

func TestParsePolicy(t *testing.T) {
	p, err := ParsePolicy("")
	if err != nil || !p.None {
		t.Errorf("empty = %+v, %v; want none", p, err)
	}
	p, err = ParsePolicy("any")
	if err != nil || !p.Any {
		t.Errorf("any = %+v, %v", p, err)
	}
	p, err = ParsePolicy("added,license")
	if err != nil || !p.Added || !p.License || p.Removed {
		t.Errorf("added,license = %+v, %v", p, err)
	}
	if _, err := ParsePolicy("added,bogus"); err == nil {
		t.Error("expected error for bogus kind")
	}
}

func TestExitCodeForPolicy(t *testing.T) {
	r := testReport()
	anyP, _ := ParsePolicy("any")
	if ExitCodeForPolicy(r, anyP) != 1 {
		t.Error("any policy should fail with changes")
	}
	noneP, _ := ParsePolicy("none")
	if ExitCodeForPolicy(r, noneP) != 0 {
		t.Error("none policy should never fail")
	}
	addP, _ := ParsePolicy("added")
	if ExitCodeForPolicy(r, addP) != 1 {
		t.Error("added policy should fail (new-only added)")
	}
	licP, _ := ParsePolicy("license")
	if ExitCodeForPolicy(r, licP) != 1 {
		t.Error("license policy should fail (shared license changed)")
	}
	downP, _ := ParsePolicy("downgraded")
	if ExitCodeForPolicy(r, downP) != 0 {
		t.Error("downgraded policy should pass (no downgrade)")
	}
}

func TestTextRenderContainsSections(t *testing.T) {
	out := Text(testReport())
	for _, want := range []string{"Added:", "Removed:", "Version changes:", "License changes:", "Summary:"} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q:\n%s", want, out)
		}
	}
}

func TestJSONRenderSchema(t *testing.T) {
	out, err := JSON(testReport())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"old"`, `"new"`, `"summary"`, `"added"`, `"removed"`, `"changed"`, `"licenseChanges"`} {
		if !strings.Contains(out, key) {
			t.Errorf("json missing key %s", key)
		}
	}
}

func TestViolations(t *testing.T) {
	r := testReport()
	p, _ := ParsePolicy("added,removed")
	v := Violations(r, p)
	if len(v) != 2 {
		t.Errorf("violations = %v, want 2 entries", v)
	}
}
