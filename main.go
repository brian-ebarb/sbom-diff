// Command sbom-diff compares two software bills of materials (SBOMs) and
// reports meaningful changes between releases.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/brian-ebarb/sbom-diff/internal/diff"
	"github.com/brian-ebarb/sbom-diff/internal/report"
	"github.com/brian-ebarb/sbom-diff/internal/sbom"
)

// version is set via -ldflags at build time; defaults to "dev".
var version = "dev"

const usage = `sbom-diff compares two software bills of materials (SBOMs).

Usage:
  sbom-diff [flags] OLD NEW

Flags:
  --format string     output format: text|json (default "text")
  --output FILE       write report to FILE instead of stdout
  --fail-on KINDS     exit 1 when any listed change kind is present:
                      added,removed,upgraded,downgraded,license
                      (comma-separated; or "any" for any change; "none" default)
  --version           print version and exit
  --help              show this help

Exit codes:
  0  success, within policy
  1  policy violation (--fail-on matched)
  2  usage, parse, or I/O error
`

// run is the testable entrypoint: parse args, diff, render, return exit code.
func run(stdout, stderr io.Writer, args []string) int {
	fs := flag.NewFlagSet("sbom-diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text|json")
	output := fs.String("output", "", "write report to FILE instead of stdout")
	failOn := fs.String("fail-on", "none", "change kinds that trigger exit 1")
	showVersion := fs.Bool("version", false, "print version and exit")
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "sbom-diff %s\n", version)
		return 0
	}
	if fs.NArg() != 2 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	oldPath, newPath := fs.Arg(0), fs.Arg(1)

	fmtVal, err := report.ParseFormat(*format)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	policy, err := report.ParsePolicy(*failOn)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}

	oldSBOM, err := sbom.ParseFile(oldPath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	newSBOM, err := sbom.ParseFile(newPath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}

	rep := diff.Compare(oldSBOM, newSBOM)
	out, err := report.Render(rep, fmtVal)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}

	if *output != "" && *output != "-" {
		if err := os.WriteFile(*output, []byte(out), 0o644); err != nil {
			fmt.Fprintf(stderr, "error: write %s: %v\n", *output, err)
			return 2
		}
	} else {
		fmt.Fprint(stdout, out)
	}

	if code := report.ExitCodeForPolicy(rep, policy); code != 0 {
		fmt.Fprintf(stderr, "policy violation (--fail-on %s): %s\n", *failOn, joinKinds(report.Violations(rep, policy)))
		return 1
	}
	return 0
}

func joinKinds(v []string) string {
	s := ""
	for i, k := range v {
		if i > 0 {
			s += ", "
		}
		s += k
	}
	return s
}

func main() {
	os.Exit(run(os.Stdout, os.Stderr, os.Args[1:]))
}
