package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/brian-ebarb/sbom-diff/internal/diff"
)

// Format identifies the output renderer.
type Format string

const (
	FormatText Format = "text"
	FormatJSON Format = "json"
)

// ParseFormat validates a format flag value.
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", string(FormatText):
		return FormatText, nil
	case string(FormatJSON):
		return FormatJSON, nil
	default:
		return "", fmt.Errorf("invalid format %q: want text or json", s)
	}
}

// Text renders the human-readable report.
func Text(r *diff.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "SBOM diff: %s (%s) -> %s (%s)\n",
		r.Old.Format, r.Old.FormatVersion, r.New.Format, r.New.FormatVersion)
	fmt.Fprintf(&b, "Components: %d old, %d new\n", len(r.Old.Components), len(r.New.Components))
	fmt.Fprintf(&b, "\nSummary: %d added, %d removed, %d upgraded, %d downgraded, %d license changed\n",
		r.Summary.Added, r.Summary.Removed, r.Summary.Upgraded, r.Summary.Downgraded, r.Summary.LicenseChanged)

	if len(r.Added) > 0 {
		b.WriteString("\nAdded:\n")
		for _, e := range r.Added {
			fmt.Fprintf(&b, "  + %s %s", e.Name, e.Version)
			if e.PURL != "" {
				fmt.Fprintf(&b, " (%s)", e.PURL)
			}
			if len(e.Licenses) > 0 {
				fmt.Fprintf(&b, " [%s]", strings.Join(e.Licenses, ", "))
			}
			b.WriteString("\n")
		}
	}
	if len(r.Removed) > 0 {
		b.WriteString("\nRemoved:\n")
		for _, e := range r.Removed {
			fmt.Fprintf(&b, "  - %s %s", e.Name, e.Version)
			if e.PURL != "" {
				fmt.Fprintf(&b, " (%s)", e.PURL)
			}
			if len(e.Licenses) > 0 {
				fmt.Fprintf(&b, " [%s]", strings.Join(e.Licenses, ", "))
			}
			b.WriteString("\n")
		}
	}
	if len(r.Changed) > 0 {
		b.WriteString("\nVersion changes:\n")
		for _, vc := range r.Changed {
			fmt.Fprintf(&b, "  %s: %s -> %s (%s)", vc.Name, vc.OldVersion, vc.NewVersion, vc.Direction)
			if vc.VersionUnparseable {
				b.WriteString(" [version not machine-comparable; string compare]")
			}
			if len(vc.Licenses) > 0 {
				fmt.Fprintf(&b, " [%s]", strings.Join(vc.Licenses, ", "))
			}
			b.WriteString("\n")
		}
	}
	if len(r.LicenseChanges) > 0 {
		b.WriteString("\nLicense changes:\n")
		for _, lc := range r.LicenseChanges {
			fmt.Fprintf(&b, "  %s %s: [%s] -> [%s]\n",
				lc.Name, lc.Version,
				strings.Join(lc.OldLicenses, ", "),
				strings.Join(lc.NewLicenses, ", "))
		}
	}
	return b.String()
}

// JSON renders the stable machine-readable schema.
func JSON(r *diff.Report) (string, error) {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data) + "\n", nil
}

// Render produces the report in the requested format.
func Render(r *diff.Report, f Format) (string, error) {
	switch f {
	case FormatJSON:
		return JSON(r)
	case FormatText:
		return Text(r), nil
	default:
		return "", fmt.Errorf("unknown format %q", f)
	}
}

// ExitCodeForPolicy returns 1 if the report violates the fail-on policy,
// otherwise 0. kinds is the parsed set of trigger kinds (see cli policy).
func ExitCodeForPolicy(r *diff.Report, policy Policy) int {
	if policy.Any {
		if r.Summary.Added+r.Summary.Removed+r.Summary.Upgraded+r.Summary.Downgraded+r.Summary.LicenseChanged > 0 {
			return 1
		}
		return 0
	}
	if policy.None {
		return 0
	}
	if policy.Added && r.Summary.Added > 0 {
		return 1
	}
	if policy.Removed && r.Summary.Removed > 0 {
		return 1
	}
	if policy.Upgraded && r.Summary.Upgraded > 0 {
		return 1
	}
	if policy.Downgraded && r.Summary.Downgraded > 0 {
		return 1
	}
	if policy.License && r.Summary.LicenseChanged > 0 {
		return 1
	}
	return 0
}

// Policy is the parsed --fail-on value.
type Policy struct {
	None       bool
	Any        bool
	Added      bool
	Removed    bool
	Upgraded   bool
	Downgraded bool
	License    bool
}

// ParsePolicy parses a comma-separated fail-on value.
func ParsePolicy(s string) (Policy, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	p := Policy{}
	if s == "" || s == "none" {
		p.None = true
		return p, nil
	}
	if s == "any" {
		p.Any = true
		return p, nil
	}
	seen := map[string]bool{}
	for _, k := range strings.Split(s, ",") {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if seen[k] {
			continue
		}
		seen[k] = true
		switch k {
		case "added":
			p.Added = true
		case "removed":
			p.Removed = true
		case "upgraded":
			p.Upgraded = true
		case "downgraded":
			p.Downgraded = true
		case "license":
			p.License = true
		default:
			return Policy{}, fmt.Errorf("invalid fail-on kind %q: want added,removed,upgraded,downgraded,license,any,none", k)
		}
	}
	return p, nil
}

// Violations lists the kinds that tripped the policy, for messaging.
func Violations(r *diff.Report, p Policy) []string {
	var out []string
	if p.Any {
		if r.Summary.Added > 0 {
			out = append(out, fmt.Sprintf("added(%d)", r.Summary.Added))
		}
		if r.Summary.Removed > 0 {
			out = append(out, fmt.Sprintf("removed(%d)", r.Summary.Removed))
		}
		if r.Summary.Upgraded > 0 {
			out = append(out, fmt.Sprintf("upgraded(%d)", r.Summary.Upgraded))
		}
		if r.Summary.Downgraded > 0 {
			out = append(out, fmt.Sprintf("downgraded(%d)", r.Summary.Downgraded))
		}
		if r.Summary.LicenseChanged > 0 {
			out = append(out, fmt.Sprintf("licenseChanged(%d)", r.Summary.LicenseChanged))
		}
		return out
	}
	if p.Added && r.Summary.Added > 0 {
		out = append(out, fmt.Sprintf("added(%d)", r.Summary.Added))
	}
	if p.Removed && r.Summary.Removed > 0 {
		out = append(out, fmt.Sprintf("removed(%d)", r.Summary.Removed))
	}
	if p.Upgraded && r.Summary.Upgraded > 0 {
		out = append(out, fmt.Sprintf("upgraded(%d)", r.Summary.Upgraded))
	}
	if p.Downgraded && r.Summary.Downgraded > 0 {
		out = append(out, fmt.Sprintf("downgraded(%d)", r.Summary.Downgraded))
	}
	if p.License && r.Summary.LicenseChanged > 0 {
		out = append(out, fmt.Sprintf("licenseChanged(%d)", r.Summary.LicenseChanged))
	}
	sort.Strings(out)
	return out
}
