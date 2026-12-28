package sbom

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestParseSPDXFixture(t *testing.T) {
	s, err := ParseFile(filepath.Join("testdata", "spdx.json"))
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	if s.Format != "spdx" {
		t.Errorf("format = %q, want spdx", s.Format)
	}
	if len(s.Components) != 1 {
		t.Fatalf("components = %d, want 1", len(s.Components))
	}
	c := s.Components[0]
	if c.Name != "foo" || c.Version != "1.0.0" {
		t.Errorf("component = %+v, want foo@1.0.0", c)
	}
	if c.PURL != "pkg:generic/foo@1.0.0" {
		t.Errorf("purl = %q", c.PURL)
	}
	// NOASSERTION dropped; MIT OR Apache-2.0 split into two ids.
	want := []string{"Apache-2.0", "MIT"}
	if len(c.Licenses) != len(want) {
		t.Fatalf("licenses = %v, want %v", c.Licenses, want)
	}
	for i := range want {
		if c.Licenses[i] != want[i] {
			t.Fatalf("licenses = %v, want %v", c.Licenses, want)
		}
	}
}

func TestParseCycloneDXFixture(t *testing.T) {
	s, err := ParseFile(filepath.Join("testdata", "cyclonedx.json"))
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	if s.Format != "cyclonedx" {
		t.Errorf("format = %q, want cyclonedx", s.Format)
	}
	if len(s.Components) != 1 {
		t.Fatalf("components = %d, want 1", len(s.Components))
	}
	c := s.Components[0]
	if c.Name != "left-pad" || c.Version != "1.3.0" {
		t.Errorf("component = %+v", c)
	}
	if len(c.Licenses) != 1 || c.Licenses[0] != "MIT" {
		t.Errorf("licenses = %v, want [MIT]", c.Licenses)
	}
}

func TestParseUnknownFormat(t *testing.T) {
	_, err := Parse([]byte(`{"hello": "world"}`))
	if !errors.Is(err, ErrUnknownFormat) {
		t.Errorf("err = %v, want ErrUnknownFormat", err)
	}
}

func TestParseMalformedJSON(t *testing.T) {
	_, err := Parse([]byte(`{{{not json`))
	if err == nil {
		t.Fatal("expected error for malformed JSON")
	}
	if errors.Is(err, ErrUnknownFormat) {
		t.Error("malformed JSON should be an invalid-JSON error, not unknown format")
	}
}

func TestParseCycloneDXExpressionLicense(t *testing.T) {
	data := []byte(`{
	  "bomFormat": "CycloneDX",
	  "specVersion": "1.4",
	  "components": [
	    {"type": "library", "name": "expr-lib", "version": "1.0.0",
	     "licenses": [{"expression": "MIT AND (Apache-2.0 OR NOASSERTION)"}]}
	  ]
	}`)
	s, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	want := []string{"Apache-2.0", "MIT"}
	got := s.Components[0].Licenses
	if len(got) != len(want) {
		t.Fatalf("licenses = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("licenses = %v, want %v", got, want)
		}
	}
}

func TestParseMissingFile(t *testing.T) {
	_, err := ParseFile(filepath.Join("testdata", "does-not-exist.json"))
	if err == nil {
		t.Fatal("expected error for missing file")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("err = %v, want os.ErrNotExist", err)
	}
}

func TestNormalizeLicenses(t *testing.T) {
	got := NormalizeLicenses("MIT", "NOASSERTION", " Apache-2.0 OR MIT ", "NONE")
	want := []string{"Apache-2.0", "MIT"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}
