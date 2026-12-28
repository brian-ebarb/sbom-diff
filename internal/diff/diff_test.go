package diff

import (
	"testing"

	"github.com/brian-ebarb/sbom-diff/internal/sbom"
)

func parse(t *testing.T, path string) *sbom.SBOM {
	t.Helper()
	s, err := sbom.ParseFile(path)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return s
}

func TestCompareAddedRemovedUpgradedLicense(t *testing.T) {
	oldS := parse(t, "testdata/old.json")
	newS := parse(t, "testdata/new.json")
	r := Compare(oldS, newS)

	if r.Summary.Added != 1 {
		t.Errorf("added = %d, want 1", r.Summary.Added)
	}
	if r.Summary.Removed != 1 {
		t.Errorf("removed = %d, want 1", r.Summary.Removed)
	}
	if r.Summary.Upgraded != 2 {
		t.Errorf("upgraded = %d, want 2 (lodash + tools)", r.Summary.Upgraded)
	}
	if r.Summary.Downgraded != 0 {
		t.Errorf("downgraded = %d, want 0", r.Summary.Downgraded)
	}
	if r.Summary.LicenseChanged != 1 {
		t.Errorf("licenseChanged = %d, want 1 (tools)", r.Summary.LicenseChanged)
	}
	if len(r.Added) != 1 || r.Added[0].Name != "brand-new" {
		t.Errorf("added = %+v, want [brand-new]", r.Added)
	}
	if len(r.Removed) != 1 || r.Removed[0].Name != "legacy-lib" {
		t.Errorf("removed = %+v, want [legacy-lib]", r.Removed)
	}
	// tools upgraded 1.2.0 -> 2.0.0 AND license changed.
	foundToolsUpgrade := false
	for _, vc := range r.Changed {
		if vc.Name == "tools" {
			foundToolsUpgrade = true
			if vc.Direction != "upgraded" {
				t.Errorf("tools direction = %q, want upgraded", vc.Direction)
			}
		}
	}
	if !foundToolsUpgrade {
		t.Errorf("tools version change missing from changed: %+v", r.Changed)
	}
	foundToolsLic := false
	for _, lc := range r.LicenseChanges {
		if lc.Name == "tools" {
			foundToolsLic = true
		}
	}
	if !foundToolsLic {
		t.Errorf("tools license change missing: %+v", r.LicenseChanges)
	}
}

func TestCompareDowngrade(t *testing.T) {
	oldS := parse(t, "testdata/downgrade-old.json")
	newS := parse(t, "testdata/downgrade-new.json")
	r := Compare(oldS, newS)

	if r.Summary.Downgraded != 1 {
		t.Fatalf("downgraded = %d, want 1", r.Summary.Downgraded)
	}
	if r.Changed[0].Direction != "downgraded" {
		t.Errorf("direction = %q, want downgraded", r.Changed[0].Direction)
	}
	if r.Changed[0].OldVersion != "2.5.0" || r.Changed[0].NewVersion != "2.4.9" {
		t.Errorf("versions = %s -> %s, want 2.5.0 -> 2.4.9", r.Changed[0].OldVersion, r.Changed[0].NewVersion)
	}
}

func TestCompareNoChange(t *testing.T) {
	oldS := parse(t, "testdata/same-old.json")
	newS := parse(t, "testdata/same-new.json")
	r := Compare(oldS, newS)

	total := r.Summary.Added + r.Summary.Removed + r.Summary.Upgraded +
		r.Summary.Downgraded + r.Summary.LicenseChanged
	if total != 0 {
		t.Errorf("expected no changes, got %+v", r.Summary)
	}
	if len(r.Added) != 0 || len(r.Removed) != 0 || len(r.Changed) != 0 || len(r.LicenseChanges) != 0 {
		t.Errorf("expected empty slices, got added=%v removed=%v changed=%v lic=%v",
			r.Added, r.Removed, r.Changed, r.LicenseChanges)
	}
}

func TestCompareDeterministicOrder(t *testing.T) {
	oldS := parse(t, "testdata/old.json")
	newS := parse(t, "testdata/new.json")
	r1 := Compare(oldS, newS)
	r2 := Compare(oldS, newS)
	if len(r1.Changed) != len(r2.Changed) {
		t.Fatal("non-deterministic changed length")
	}
	for i := range r1.Changed {
		if r1.Changed[i].Name != r2.Changed[i].Name {
			t.Fatalf("changed order differs at %d: %s vs %s", i, r1.Changed[i].Name, r2.Changed[i].Name)
		}
	}
}
