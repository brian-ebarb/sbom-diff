package sbom

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

func readFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return data, nil
}

// SPDX JSON (2.2 / 2.3) document.
type spdxDoc struct {
	SPDXVersion string        `json:"spdxVersion"`
	Packages    []spdxPackage `json:"packages"`
}

type spdxPackage struct {
	SPDXID           string            `json:"SPDXID"`
	Name             string            `json:"name"`
	VersionInfo      string            `json:"versionInfo"`
	LicenseConcluded string            `json:"licenseConcluded"`
	LicenseDeclared  string            `json:"licenseDeclared"`
	ExternalRefs     []spdxExternalRef `json:"externalRefs"`
}

type spdxExternalRef struct {
	Category string `json:"referenceCategory"`
	Type     string `json:"referenceType"`
	Locator  string `json:"referenceLocator"`
}

func parseSPDX(data []byte) (*SBOM, error) {
	var doc spdxDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid SPDX JSON: %w", err)
	}
	if !strings.HasPrefix(doc.SPDXVersion, "SPDX-") {
		return nil, fmt.Errorf("invalid SPDX version %q", doc.SPDXVersion)
	}
	sbom := &SBOM{Format: "spdx", FormatVersion: doc.SPDXVersion}
	for _, pkg := range doc.Packages {
		// Skip the top-level DOCUMENT package: it is metadata, not a dependency.
		if pkg.SPDXID == "SPDXRef-DOCUMENT" {
			continue
		}
		comp := Component{
			Name:     strings.TrimSpace(pkg.Name),
			Version:  strings.TrimSpace(pkg.VersionInfo),
			Licenses: NormalizeLicenses(pkg.LicenseConcluded, pkg.LicenseDeclared),
		}
		for _, ref := range pkg.ExternalRefs {
			if ref.Category == "PACKAGE-MANAGER" && ref.Type == "purl" {
				comp.PURL = strings.TrimSpace(ref.Locator)
				break
			}
		}
		if comp.Name == "" {
			continue
		}
		sbom.Components = append(sbom.Components, comp)
	}
	sortComponents(sbom.Components)
	return sbom, nil
}

// CycloneDX JSON (1.3–1.6) document.
type cycloneDXDoc struct {
	BOMFormat   string               `json:"bomFormat"`
	SpecVersion string               `json:"specVersion"`
	Metadata    *cycloneDXMetadata   `json:"metadata"`
	Components  []cycloneDXComponent `json:"components"`
}

type cycloneDXMetadata struct {
	Component *cycloneDXComponent `json:"component"`
}

type cycloneDXComponent struct {
	Type     string             `json:"type"`
	Name     string             `json:"name"`
	Version  string             `json:"version"`
	PURL     string             `json:"purl"`
	Licenses []cycloneDXLicense `json:"licenses"`
}

type cycloneDXLicense struct {
	License    *cycloneDXLicenseChoice `json:"license"`
	Expression string                  `json:"expression"`
}

type cycloneDXLicenseChoice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func parseCycloneDX(data []byte) (*SBOM, error) {
	var doc cycloneDXDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid CycloneDX JSON: %w", err)
	}
	if doc.BOMFormat != "CycloneDX" {
		return nil, errors.New("invalid CycloneDX document: bomFormat mismatch")
	}
	sbom := &SBOM{Format: "cyclonedx", FormatVersion: doc.SpecVersion}
	add := func(c *cycloneDXComponent) {
		if c == nil || strings.TrimSpace(c.Name) == "" {
			return
		}
		comp := Component{
			Name:    strings.TrimSpace(c.Name),
			Version: strings.TrimSpace(c.Version),
			PURL:    strings.TrimSpace(c.PURL),
		}
		var raw []string
		for _, lic := range c.Licenses {
			if lic.Expression != "" {
				raw = append(raw, lic.Expression)
			}
			if lic.License != nil {
				raw = append(raw, lic.License.ID, lic.License.Name)
			}
		}
		comp.Licenses = NormalizeLicenses(raw...)
		sbom.Components = append(sbom.Components, comp)
	}
	if doc.Metadata != nil {
		// Only include metadata.component when it is a library component.
		if doc.Metadata.Component != nil && doc.Metadata.Component.Type == "library" {
			add(doc.Metadata.Component)
		}
	}
	for i := range doc.Components {
		add(&doc.Components[i])
	}
	sortComponents(sbom.Components)
	return sbom, nil
}

func sortComponents(comps []Component) {
	// Deterministic order: name, then version, then purl.
	for i := 1; i < len(comps); i++ {
		for j := i; j > 0 && lessComponent(comps[j], comps[j-1]); j-- {
			comps[j], comps[j-1] = comps[j-1], comps[j]
		}
	}
}

func lessComponent(a, b Component) bool {
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	if a.Version != b.Version {
		return a.Version < b.Version
	}
	return a.PURL < b.PURL
}
