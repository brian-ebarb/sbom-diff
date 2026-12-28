package diff

import (
	"strings"
	"unicode"
)

// VersionCompare is the result of comparing two version strings.
type VersionCompare int

const (
	// VersionEqual means the two versions are identical.
	VersionEqual VersionCompare = iota
	// VersionGreater means a > b.
	VersionGreater
	// VersionLess means a < b.
	VersionLess
	// VersionUnknown means the comparison could not be made mechanically:
	// a pure-alpha token met a pure numeric token at the same position, or
	// one side had no tokens at all. The caller must treat the component as
	// changed rather than silently equal, and must not claim an
	// upgrade/downgrade direction.
	VersionUnknown
)

// String returns "greater", "less", "equal", or "unknown".
func (v VersionCompare) String() string {
	switch v {
	case VersionGreater:
		return "greater"
	case VersionLess:
		return "less"
	case VersionEqual:
		return "equal"
	default:
		return "unknown"
	}
}

// CompareVersion compares version strings a and b.
//
// Approach: split each version into runs of digits and runs of letters,
// dropping separators ("." "-" "_" "+" etc.). A pure-digit run compares
// numerically with leading zeros stripped, so 1.10 > 1.9 and 1.02 == 1.2.
// Runs that mix letters and digits (like "rc1", "beta2") compare as
// case-insensitive strings. If a pure-letter run meets a pure-digit run at
// the same position — e.g. "1.0.0-alpha" vs "1.0.0" — the result is
// VersionUnknown: the caller flags the component as changed (string-compare
// fallback, direction "changed") instead of guessing a direction.
func CompareVersion(a, b string) VersionCompare {
	at := tokenize(a)
	bt := tokenize(b)
	if len(at) == 0 || len(bt) == 0 {
		// One side has no comparable tokens (empty or pure punctuation).
		if a == b {
			return VersionEqual
		}
		return VersionUnknown
	}
	n := len(at)
	if len(bt) > n {
		n = len(bt)
	}
	for i := 0; i < n; i++ {
		var ta, tb token
		switch {
		case i < len(at) && i < len(bt):
			ta, tb = at[i], bt[i]
		case i < len(at):
			ta, tb = at[i], token{isNum: true, num: 0, s: "0", hasDigit: true} // missing segment == 0
		default:
			ta, tb = token{isNum: true, num: 0, s: "0", hasDigit: true}, bt[i]
		}
		if c := compareToken(ta, tb); c != VersionEqual {
			return c
		}
	}
	return VersionEqual
}

// VersionUnparseable reports whether a version string has no digit/alpha
// tokens at all (empty or pure punctuation).
func VersionUnparseable(v string) bool {
	return len(tokenize(v)) == 0
}

type token struct {
	num      uint64 // value when isNum
	isNum    bool   // pure digit run
	big      bool   // digit run too long for uint64; compare via s
	s        string // lowercased token text
	hasDigit bool   // token text contains a digit (alpha runs like "rc1")
}

func tokenize(v string) []token {
	v = strings.TrimSpace(v)
	// Strip a leading "v" or "V" prefix (common in git tags: v1.2.3).
	if len(v) > 0 && (v[0] == 'v' || v[0] == 'V') {
		v = v[1:]
	}
	if v == "" {
		return nil
	}
	var toks []token
	var cur []rune
	flush := func() {
		if len(cur) == 0 {
			return
		}
		str := string(cur)
		low := strings.ToLower(str)
		digit := false
		for _, r := range low {
			if r >= '0' && r <= '9' {
				digit = true
				break
			}
		}
		switch {
		case !digit:
			toks = append(toks, token{s: low})
		case low[0] >= '0' && low[0] <= '9':
			// Pure digit run: strip leading zeros so "1.02" == "1.2".
			s := strings.TrimLeft(low, "0")
			if s == "" {
				s = "0"
			}
			if len(s) > 19 {
				// Oversized: compare by (length, digits) — exact for
				// positive integers.
				toks = append(toks, token{isNum: true, big: true, s: s, hasDigit: true})
			} else {
				var n uint64
				for _, r := range s {
					n = n*10 + uint64(r-'0')
				}
				toks = append(toks, token{isNum: true, num: n, s: s, hasDigit: true})
			}
		default:
			// Mixed run like "rc1" or "v2": compare as string.
			toks = append(toks, token{s: low, hasDigit: true})
		}
		cur = cur[:0]
	}
	for _, r := range v {
		if unicode.IsDigit(r) || unicode.IsLetter(r) {
			cur = append(cur, r)
		} else {
			flush() // separator
		}
	}
	flush()
	return toks
}

func compareToken(a, b token) VersionCompare {
	if a.isNum && b.isNum {
		if a.big || b.big {
			if len(a.s) != len(b.s) {
				if len(a.s) < len(b.s) {
					return VersionLess
				}
				return VersionGreater
			}
			return compareStr(a.s, b.s)
		}
		switch {
		case a.num < b.num:
			return VersionLess
		case a.num > b.num:
			return VersionGreater
		default:
			return VersionEqual
		}
	}
	// At least one side is non-numeric.
	aPureAlpha := !a.isNum && !a.hasDigit
	bPureAlpha := !b.isNum && !b.hasDigit
	if (a.isNum && bPureAlpha) || (b.isNum && aPureAlpha) {
		// Pure number vs pure letters at the same position: not mechanically
		// comparable (e.g. "1.0.0-alpha" vs "1.0.0").
		return VersionUnknown
	}
	// Everything else (alpha vs alpha, mixed vs mixed, mixed vs number):
	// fall back to lowercase string comparison. The caller still treats any
	// non-equal result as a change — never silently equal.
	return compareStr(a.s, b.s)
}

func compareStr(a, b string) VersionCompare {
	switch {
	case a < b:
		return VersionLess
	case a > b:
		return VersionGreater
	default:
		return VersionEqual
	}
}
