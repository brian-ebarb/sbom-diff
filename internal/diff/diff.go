// Package diff compares two SBOMs and produces a structured change report.
package diff

import (
	"sort"
	"strings"

	"github.com/brian-ebarb/sbom-diff/internal/sbom"
)

// Report is the full comparison result, JSON-serializable as-is.
type Report struct {
	Old            sbom.SBOM       `json:"old"`
	New            sbom.SBOM       `json:"new"`
	Summary        Summary         `json:"summary"`
	Added          []Entry         `json:"added"`
	Removed        []Entry         `json:"removed"`
	Changed        []VersionChange `json:"changed"`
	LicenseChanges []LicenseChange `json:"licenseChanges"`
}

// Summary holds counts per change kind.
type Summary struct {
	Added          int `json:"added"`
	Removed        int `json:"removed"`
	Upgraded       int `json:"upgraded"`
	Downgraded     int `json:"downgraded"`
	LicenseChanged int `json:"licenseChanged"`
}

// Entry is a component that appeared or disappeared.
type Entry struct {
	Name     string   `json:"name"`
	Version  string   `json:"version"`
	PURL     string   `json:"purl,omitempty"`
	Licenses []string `json:"licenses,omitempty"`
}

// VersionChange is a component whose version moved between releases.
type VersionChange struct {
	Name       string   `json:"name"`
	OldVersion string   `json:"oldVersion"`
	NewVersion string   `json:"newVersion"`
	PURL       string   `json:"purl,omitempty"`
	Licenses   []string `json:"licenses,omitempty"`
	Direction  string   `json:"direction"` // "upgraded", "downgraded", or "changed"
	// VersionUnparseable is true when the version comparison could not be
	// made mechanically (pure-alpha vs pure-numeric token, or one side had
	// no tokens); the caller treats the component as changed and the
	// direction is "changed" rather than upgraded/downgraded.
	VersionUnparseable bool `json:"versionUnparseable,omitempty"`
}

// LicenseChange is a component whose license set changed.
type LicenseChange struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	PURL        string   `json:"purl,omitempty"`
	OldLicenses []string `json:"oldLicenses,omitempty"`
	NewLicenses []string `json:"newLicenses,omitempty"`
}

// pair links an old component to a new one.
type pair struct {
	old sbom.Component
	new sbom.Component
}

// Compare diffs oldS against newS.
//
// Identity matching (per the spec):
//  1. When both sides have a PURL, match by PURL (case-insensitive).
//  2. Otherwise match by normalized name + version.
//  3. Otherwise match by name only, to detect a version change.
//
// Steps 1–2 produce exact identity pairs. Step 3 catches components whose
// PURL or version changed. After pairing, unpaired old components are
// "removed" and unpaired new components are "added".
func Compare(oldS, newS *sbom.SBOM) *Report {
	r := &Report{Old: *oldS, New: *newS}

	// Build lookup maps.
	oldByPURL := map[string]sbom.Component{}
	oldByNameVer := map[string]sbom.Component{}
	oldByName := map[string][]sbom.Component{}
	for _, c := range oldS.Components {
		if c.PURL != "" {
			oldByPURL[strings.ToLower(strings.TrimSpace(c.PURL))] = c
		}
		nv := normNameVer(c)
		oldByNameVer[nv] = c
		oldByName[normName(c)] = append(oldByName[normName(c)], c)
	}

	usedOld := map[int]bool{} // index into oldS.Components
	usedNew := map[int]bool{}

	var matched []pair

	// Pass 1: PURL match (strongest identity).
	for i, nc := range newS.Components {
		if nc.PURL == "" {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(nc.PURL))
		if oc, ok := oldByPURL[key]; ok {
			oi := findOldIndex(oldS.Components, oc)
			if oi >= 0 && !usedOld[oi] {
				usedOld[oi] = true
				usedNew[i] = true
				matched = append(matched, pair{oc, nc})
			}
		}
	}

	// Pass 2: name+version match (for components without PURL on either side).
	for i, nc := range newS.Components {
		if usedNew[i] {
			continue
		}
		key := normNameVer(nc)
		if oc, ok := oldByNameVer[key]; ok {
			oi := findOldIndex(oldS.Components, oc)
			if oi >= 0 && !usedOld[oi] {
				usedOld[oi] = true
				usedNew[i] = true
				matched = append(matched, pair{oc, nc})
			}
		}
	}

	// Pass 3: name-only match (detects version changes when PURL or version
	// changed). Only used when passes 1–2 didn't match.
	for i, nc := range newS.Components {
		if usedNew[i] {
			continue
		}
		name := normName(nc)
		candidates := oldByName[name]
		// Prefer a candidate that hasn't been used yet; if multiple, prefer
		// the one with the closest version (lexicographic for determinism).
		var bestOI = -1
		for _, oc := range candidates {
			oi := findOldIndex(oldS.Components, oc)
			if oi >= 0 && !usedOld[oi] {
				if bestOI < 0 {
					bestOI = oi
				}
			}
		}
		if bestOI >= 0 {
			usedOld[bestOI] = true
			usedNew[i] = true
			matched = append(matched, pair{oldS.Components[bestOI], nc})
		}
	}

	// Build the report from matched pairs and unpaired components.
	for _, p := range matched {
		// Version change.
		cmp := CompareVersion(p.old.Version, p.new.Version)
		if cmp != VersionEqual {
			vc := VersionChange{
				Name:               p.new.Name,
				OldVersion:         p.old.Version,
				NewVersion:         p.new.Version,
				PURL:               preferPURL(p.old.PURL, p.new.PURL),
				Licenses:           p.new.Licenses,
				VersionUnparseable: cmp == VersionUnknown,
			}
			// cmp is CompareVersion(old, new): VersionLess means old < new,
			// i.e. the version increased = upgraded. VersionGreater means old > new
			// = downgraded.
			switch cmp {
			case VersionLess:
				vc.Direction = "upgraded"
			case VersionGreater:
				vc.Direction = "downgraded"
			default:
				vc.Direction = "changed"
			}
			r.Changed = append(r.Changed, vc)
		}
		// License change.
		if !equalLicenses(p.old.Licenses, p.new.Licenses) {
			r.LicenseChanges = append(r.LicenseChanges, LicenseChange{
				Name:        p.new.Name,
				Version:     p.new.Version,
				PURL:        preferPURL(p.old.PURL, p.new.PURL),
				OldLicenses: p.old.Licenses,
				NewLicenses: p.new.Licenses,
			})
		}
	}

	// Removed: old components not matched.
	for i, c := range oldS.Components {
		if !usedOld[i] {
			r.Removed = append(r.Removed, entryOf(c))
		}
	}
	// Added: new components not matched.
	for i, c := range newS.Components {
		if !usedNew[i] {
			r.Added = append(r.Added, entryOf(c))
		}
	}

	// Sort deterministically.
	sort.Slice(r.Added, func(i, j int) bool { return r.Added[i].Name < r.Added[j].Name })
	sort.Slice(r.Removed, func(i, j int) bool { return r.Removed[i].Name < r.Removed[j].Name })
	sort.Slice(r.Changed, func(i, j int) bool {
		if r.Changed[i].Name != r.Changed[j].Name {
			return r.Changed[i].Name < r.Changed[j].Name
		}
		return r.Changed[i].OldVersion < r.Changed[j].OldVersion
	})
	sort.Slice(r.LicenseChanges, func(i, j int) bool { return r.LicenseChanges[i].Name < r.LicenseChanges[j].Name })

	r.Summary.Added = len(r.Added)
	r.Summary.Removed = len(r.Removed)
	for _, vc := range r.Changed {
		switch vc.Direction {
		case "upgraded":
			r.Summary.Upgraded++
		case "downgraded":
			r.Summary.Downgraded++
		}
	}
	r.Summary.LicenseChanged = len(r.LicenseChanges)

	return r
}

func normName(c sbom.Component) string {
	return strings.ToLower(strings.TrimSpace(c.Name))
}

func normNameVer(c sbom.Component) string {
	return normName(c) + "@" + strings.TrimSpace(c.Version)
}

func findOldIndex(comps []sbom.Component, target sbom.Component) int {
	for i, c := range comps {
		if c.Name == target.Name && c.Version == target.Version && c.PURL == target.PURL {
			return i
		}
	}
	return -1
}

func entryOf(c sbom.Component) Entry {
	return Entry{Name: c.Name, Version: c.Version, PURL: c.PURL, Licenses: c.Licenses}
}

func preferPURL(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func equalLicenses(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// SortEntries sorts a slice of Entry by name then version.
func SortEntries(es []Entry) {
	sort.Slice(es, func(i, j int) bool {
		if es[i].Name != es[j].Name {
			return es[i].Name < es[j].Name
		}
		return es[i].Version < es[j].Version
	})
}
