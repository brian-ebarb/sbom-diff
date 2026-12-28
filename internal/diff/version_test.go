package diff

import "testing"

func TestCompareVersion(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want VersionCompare
	}{
		{"equal exact", "1.0.0", "1.0.0", VersionEqual},
		{"patch upgrade", "1.0.0", "1.0.1", VersionLess},
		{"minor upgrade", "1.2.0", "1.10.0", VersionLess}, // numeric compare, not lexicographic
		{"major downgrade", "2.0.0", "1.9.9", VersionGreater},
		{"leading zeros", "1.02", "1.2", VersionEqual},
		{"alpha suffix vs release is unknown", "1.0.0-alpha", "1.0.0", VersionUnknown}, // alpha token vs 0 at same position
		{"v prefix stripped as separator", "v1.2.3", "1.2.4", VersionLess},
		{"longer is greater when prefix equal", "1.0", "1.0.1", VersionLess},
		{"letters compare lexically", "1.0.0a", "1.0.0b", VersionLess},
		{"rc ordering", "1.0.0-rc1", "1.0.0-rc2", VersionLess},
		{"numeric vs pure alpha unknown", "1a", "1.0", VersionGreater}, // string fallback "1a" > "1"
		{"both empty equal", "", "", VersionEqual},
		{"unparseable one side", "abc!!", "1.0.0", VersionUnknown},
		{"unparseable other side", "1.0.0", "@#$%", VersionUnknown},
		{"odd versions fall back to string compare", "weird-one", "weird-two", VersionLess}, // "one" < "two"
		{"odd versions identical equal", "weird-one", "weird-one", VersionEqual},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := CompareVersion(tc.a, tc.b)
			if got != tc.want {
				t.Errorf("CompareVersion(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func TestCompareVersionStringFallback(t *testing.T) {
	// Odd versions must never be silently equal: differing odd strings must
	// not compare equal (direction comes from string compare fallback).
	if CompareVersion("weird-one", "weird-two") == VersionEqual {
		t.Error("differing odd versions must not compare equal")
	}
	if CompareVersion("weird-one", "weird-one") != VersionEqual {
		t.Error("expected VersionEqual for identical odd versions")
	}
}

func TestVersionUnparseable(t *testing.T) {
	if !VersionUnparseable("...") {
		t.Error("pure punctuation should be unparseable")
	}
	if VersionUnparseable("1.0.0") {
		t.Error("1.0.0 should be parseable")
	}
}

func TestVersionCompareStringer(t *testing.T) {
	if VersionGreater.String() != "greater" || VersionLess.String() != "less" ||
		VersionEqual.String() != "equal" || VersionUnknown.String() != "unknown" {
		t.Error("unexpected String() values")
	}
}
