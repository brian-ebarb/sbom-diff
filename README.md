# sbom-diff

Compare two software bills of materials (SBOMs) and report meaningful changes between releases.

## Install

```bash
go install github.com/brian-ebarb/sbom-diff@latest
```

Or download a release binary from the [releases page](https://github.com/brian-ebarb/sbom-diff/releases).

Or build with Docker:

```bash
docker build -t sbom-diff .
docker run --rm -v $(pwd):/data sbom-diff /data/old.json /data/new.json
```

## Usage

```bash
sbom-diff [flags] OLD NEW
```

Compare two SBOM files (SPDX JSON or CycloneDX JSON, auto-detected):

```bash
sbom-diff examples/old-spdx.json examples/new-spdx.json
```

Output:

```
SBOM diff: spdx (SPDX-2.3) -> spdx (SPDX-2.3)
Components: 2 old, 2 new

Summary: 1 added, 1 removed, 1 upgraded, 0 downgraded, 0 license changed

Added:
  + axios 1.6.8 (pkg:npm/axios@1.6.8) [MIT]

Removed:
  - request 2.88.2 (pkg:npm/request@2.88.2) [Apache-2.0]

Version changes:
  lodash: 4.17.20 -> 4.17.21 (upgraded) [MIT]
```

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--format` | `text` | Output format: `text` or `json` |
| `--output` | stdout | Write report to FILE instead of stdout |
| `--fail-on` | `none` | Exit 1 when any listed change kind is present |
| `--version` | | Print version and exit |
| `--help` | | Show help |

### `--fail-on` kinds

- `added` — new components appeared
- `removed` — components disappeared
- `upgraded` — version increased
- `downgraded` — version decreased
- `license` — license set changed
- `any` — any change at all
- `none` — never fail (default)

Comma-separated: `--fail-on added,license`

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success, within policy |
| 1 | Policy violation (--fail-on matched) |
| 2 | Usage, parse, or I/O error |

## JSON schema

```json
{
  "old": { "format": "spdx", "formatVersion": "SPDX-2.3", "components": [...] },
  "new": { "format": "spdx", "formatVersion": "SPDX-2.3", "components": [...] },
  "summary": {
    "added": 1,
    "removed": 1,
    "upgraded": 1,
    "downgraded": 0,
    "licenseChanged": 0
  },
  "added": [
    { "name": "axios", "version": "1.6.8", "purl": "...", "licenses": ["MIT"] }
  ],
  "removed": [
    { "name": "request", "version": "2.88.2", "purl": "...", "licenses": ["Apache-2.0"] }
  ],
  "changed": [
    {
      "name": "lodash",
      "oldVersion": "4.17.20",
      "newVersion": "4.17.21",
      "purl": "...",
      "licenses": ["MIT"],
      "direction": "upgraded"
    }
  ],
  "licenseChanges": [
    {
      "name": "tools",
      "version": "2.0.0",
      "oldLicenses": ["MIT"],
      "newLicenses": ["Apache-2.0"]
    }
  ]
}
```

## Supported formats

- **SPDX JSON** (2.2, 2.3) — `spdxVersion` field present
- **CycloneDX JSON** (1.3–1.6) — `bomFormat: "CycloneDX"` field present

Format is auto-detected per file by sniffing the JSON content.

### Limitations

- **JSON only** — no SPDX tag-value or CycloneDX XML support yet
- **No vulnerability data** — this tool diffs SBOMs, not CVE databases (use syft/grype for that)
- **Minimal PURL parsing** — PURLs are compared as-is (case-insensitive); no deep decomposition into namespace/name/version/qualifiers
- **License normalization** — SPDX expressions are split on AND/OR and placeholders (NOASSERTION, NONE) are dropped; complex licensing is not evaluated

## Version comparison

Versions are split into numeric and alpha tokens (separators like `.`, `-`, `_` are dropped). Numeric runs compare numerically (leading zeros ignored), so `1.10 > 1.9`. Alpha runs compare case-insensitively.

When a version comparison cannot be made mechanically (e.g., `1.0.0-alpha` vs `1.0.0` — alpha token vs numeric token at the same position), the result is `VersionUnknown`. The component is still reported as changed (never silently equal), but the direction is `"changed"` rather than `"upgraded"` or `"downgraded"`.

## Relationship to other tools

`sbom-diff` is adjacent to tools like [syft](https://github.com/anchore/syft) (SBOM generation) and [grype](https://github.com/anchore/grype) (vulnerability scanning). It does not replace them — it answers a different question: "what changed between these two SBOM releases?" Use syft to generate SBOMs, grype to scan for CVEs, and sbom-diff to track dependency drift across builds.

## License

MIT — see [LICENSE](LICENSE).
