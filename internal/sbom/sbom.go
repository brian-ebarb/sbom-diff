// Package sbom parses software bills of materials (SPDX JSON and CycloneDX
// JSON) into a common component model.
package sbom

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// ErrUnknownFormat is returned when a file is neither SPDX JSON nor CycloneDX JSON.
var ErrUnknownFormat = errors.New("unrecognized SBOM format: file is neither SPDX JSON (spdxVersion) nor CycloneDX JSON (bomFormat: CycloneDX)")

// Component is one dependency entry, normalized across formats.
type Component struct {
	Name     string   `json:"name"`
	Version  string   `json:"version"`
	PURL     string   `json:"purl,omitempty"`
	Licenses []string `json:"licenses,omitempty"`
}

// SBOM is a parsed bill of materials.
type SBOM struct {
	Format        string      `json:"format"` // "spdx" or "cyclonedx"
	FormatVersion string      `json:"formatVersion"`
	Components    []Component `json:"components"`
}

// Parse sniffs the content of data and parses it as SPDX or CycloneDX JSON.
// It returns ErrUnknownFormat when the document matches neither schema.
func Parse(data []byte) (*SBOM, error) {
	var probe struct {
		SPDXVersion string `json:"spdxVersion"`
		BOMFormat   string `json:"bomFormat"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	switch {
	case probe.BOMFormat == "CycloneDX":
		return parseCycloneDX(data)
	case probe.SPDXVersion != "":
		return parseSPDX(data)
	default:
		return nil, ErrUnknownFormat
	}
}

// ParseFile is Parse with file reading folded in.
func ParseFile(path string) (*SBOM, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// NormalizeLicenses trims each SPDX-style license id, splits compound
// expressions on AND/OR, strips grouping parentheses, and drops the
// placeholders NOASSERTION and NONE (they mean "no usable license
// information"). The result is deduplicated and sorted.
func NormalizeLicenses(expressions ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, expr := range expressions {
		if expr == "" {
			continue
		}
		for _, part := range licenseSplitter.Split(expr, -1) {
			id := strings.TrimSpace(part)
			id = strings.Trim(id, "()")
			if id == "" {
				continue
			}
			upper := strings.ToUpper(id)
			if upper == "NOASSERTION" || upper == "NONE" {
				continue
			}
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	sort.Strings(out)
	return out
}

var licenseSplitter = regexp.MustCompile(`\s+(?:AND|OR)\s+`)
