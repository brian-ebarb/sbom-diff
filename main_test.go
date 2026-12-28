package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

const spdxOld = `{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "packages": [
    {"SPDXID": "SPDXRef-Package-a", "name": "alpha", "versionInfo": "1.0.0", "licenseConcluded": "MIT", "licenseDeclared": "MIT"},
    {"SPDXID": "SPDXRef-Package-b", "name": "beta", "versionInfo": "0.5.0", "licenseConcluded": "BSD-3-Clause", "licenseDeclared": "BSD-3-Clause"}
  ]
}`

const spdxNew = `{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "packages": [
    {"SPDXID": "SPDXRef-Package-a", "name": "alpha", "versionInfo": "1.1.0", "licenseConcluded": "MIT", "licenseDeclared": "MIT"},
    {"SPDXID": "SPDXRef-Package-g", "name": "gamma", "versionInfo": "0.1.0", "licenseConcluded": "MIT", "licenseDeclared": "MIT"}
  ]
}`

func runCaptured(args ...string) (code int, stdout, stderr string) {
	var out, errB bytes.Buffer
	code = run(&out, &errB, args)
	return code, out.String(), errB.String()
}

func TestRunExitCodes(t *testing.T) {
	oldPath := writeTemp(t, "old.json", spdxOld)
	newPath := writeTemp(t, "new.json", spdxNew)
	malformed := writeTemp(t, "bad.json", "{{{ nope")

	tests := []struct {
		name     string
		args     []string
		wantCode int
		wantOut  string // substring expected on stdout (empty = don't check)
	}{
		{
			name:     "no args is usage error",
			args:     nil,
			wantCode: 2,
		},
		{
			name:     "one arg is usage error",
			args:     []string{oldPath},
			wantCode: 2,
		},
		{
			name:     "three args is usage error",
			args:     []string{oldPath, newPath, oldPath},
			wantCode: 2,
		},
		{
			name:     "missing file is IO error",
			args:     []string{"/nonexistent/nope.json", newPath},
			wantCode: 2,
		},
		{
			name:     "malformed file is parse error",
			args:     []string{malformed, newPath},
			wantCode: 2,
		},
		{
			name:     "unknown format is usage error",
			args:     []string{writeTemp(t, "unk.json", `{"foo":1}`), newPath},
			wantCode: 2,
		},
		{
			name:     "bad format flag",
			args:     []string{"--format", "yaml", oldPath, newPath},
			wantCode: 2,
		},
		{
			name:     "bad fail-on kind",
			args:     []string{"--fail-on", "bogus", oldPath, newPath},
			wantCode: 2,
		},
		{
			name:     "success within default policy",
			args:     []string{oldPath, newPath},
			wantCode: 0,
			wantOut:  "Summary:",
		},
		{
			name:     "json format succeeds",
			args:     []string{"--format", "json", oldPath, newPath},
			wantCode: 0,
			wantOut:  `"summary"`,
		},
		{
			name:     "fail-on none never fails",
			args:     []string{"--fail-on", "none", oldPath, newPath},
			wantCode: 0,
		},
		{
			name:     "fail-on added trips on gamma addition",
			args:     []string{"--fail-on", "added", oldPath, newPath},
			wantCode: 1,
		},
		{
			name:     "fail-on removed trips on beta removal",
			args:     []string{"--fail-on", "removed", oldPath, newPath},
			wantCode: 1,
		},
		{
			name:     "fail-on upgraded trips on alpha upgrade",
			args:     []string{"--fail-on", "upgraded", oldPath, newPath},
			wantCode: 1,
		},
		{
			name:     "fail-on license does not trip here",
			args:     []string{"--fail-on", "license", oldPath, newPath},
			wantCode: 0,
		},
		{
			name:     "fail-on downgraded does not trip",
			args:     []string{"--fail-on", "downgraded", oldPath, newPath},
			wantCode: 0,
		},
		{
			name:     "fail-on any trips",
			args:     []string{"--fail-on", "any", oldPath, newPath},
			wantCode: 1,
		},
		{
			name:     "version flag exits 0",
			args:     []string{"--version"},
			wantCode: 0,
			wantOut:  "sbom-diff",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, out, _ := runCaptured(tc.args...)
			if code != tc.wantCode {
				t.Errorf("exit code = %d, want %d", code, tc.wantCode)
			}
			if tc.wantOut != "" && !strings.Contains(out, tc.wantOut) {
				t.Errorf("stdout missing %q:\n%s", tc.wantOut, out)
			}
		})
	}
}

func TestRunOutputFile(t *testing.T) {
	oldPath := writeTemp(t, "old.json", spdxOld)
	newPath := writeTemp(t, "new.json", spdxNew)
	outFile := filepath.Join(t.TempDir(), "report.json")

	code, _, _ := runCaptured("--format", "json", "--output", outFile, oldPath, newPath)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read output file: %v", err)
	}
	if !strings.Contains(string(data), `"summary"`) {
		t.Error("output file does not contain JSON summary")
	}
}
