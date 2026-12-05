// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package sbpl

import (
	"fmt"
	"strings"
)

// Preamble is the mandatory SBPL header prepended by [Compose]: version 1 and
// default denial.
const Preamble = "(version 1)\n(deny default)\n"

// Compose assembles a complete SBPL policy from a loader fragment followed by
// zero or more additional fragments, prepending [Preamble].
//
// The loader fragment is always placed immediately after the preamble, followed
// by fragments in the order supplied. Because SBPL evaluates rules
// last-match-wins, callers should order exclusions after grants.
//
// Each non-empty fragment (including loader) is validated for NUL bytes,
// balanced S-expressions, closed string/regex literals, and the absence of
// forbidden top-level directives (`(version ...)`, `(deny default)`,
// `(allow default)`), and normalized to end with a newline so trailing comments
// cannot swallow the next fragment.
func Compose(loader string, fragments ...string) (string, error) {
	var out strings.Builder
	out.WriteString(Preamble)
	if err := appendFragment(&out, "loader", loader); err != nil {
		return "", err
	}
	for i, frag := range fragments {
		if err := appendFragment(&out, fmt.Sprintf("fragment[%d]", i), frag); err != nil {
			return "", err
		}
	}
	return out.String(), nil
}

func appendFragment(out *strings.Builder, label, frag string) error {
	if err := ValidateFragment(frag); err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	trimmed := strings.TrimRight(frag, "\r\n")
	if strings.TrimSpace(trimmed) == "" {
		return nil
	}
	out.WriteString(trimmed)
	out.WriteByte('\n')
	return nil
}

// ValidateFragment verifies that fragment is safe to splice into a composed
// SBPL policy: it contains no NUL bytes, has balanced S-expressions and closed
// string literals, and contains no top-level `(version ...)`, `(deny default)`,
// or `(allow default)` directives.
func ValidateFragment(fragment string) error {
	if strings.IndexByte(fragment, 0) >= 0 {
		return fmt.Errorf("%w: fragment contains a NUL byte", ErrInvalidFragment)
	}
	heads, err := scanSBPL(fragment)
	if err != nil {
		return err
	}
	for _, h := range heads {
		switch {
		case h[0] == "version":
			return fmt.Errorf("%w: fragment must not contain (version ...)", ErrInvalidFragment)
		case h[0] == "deny" && h[1] == "default":
			return fmt.Errorf("%w: fragment must not contain (deny default)", ErrInvalidFragment)
		case h[0] == "allow" && h[1] == "default":
			return fmt.Errorf("%w: fragment must not contain (allow default)", ErrInvalidFragment)
		}
	}
	return nil
}

// scanSBPL verifies balanced parentheses and string/regex literals across
// fragment (ignoring ; line comments) and returns the first two bare atoms of
// each top-level S-expression.
func scanSBPL(s string) ([][2]string, error) {
	sc := sbplScanner{s: s}
	for sc.i < len(s) {
		if err := sc.step(); err != nil {
			return nil, err
		}
	}
	if sc.depth != 0 {
		return nil, fmt.Errorf("%w: unclosed '('", ErrInvalidFragment)
	}
	return sc.heads, nil
}

type sbplScanner struct {
	s         string
	i         int
	depth     int
	heads     [][2]string
	cur       [2]string
	atomCount int
}

func (sc *sbplScanner) step() error {
	c := sc.s[sc.i]
	switch {
	case c == ';':
		sc.i = skipComment(sc.s, sc.i)
	case isSBPLSpace(c):
		sc.i++
	case c == '"' || (c == '#' && sc.i+1 < len(sc.s) && sc.s[sc.i+1] == '"'):
		return sc.scanLiteral(c == '#')
	case c == '(':
		sc.openParen()
	case c == ')':
		return sc.closeParen()
	default:
		next := skipAtom(sc.s, sc.i)
		sc.recordAtom(sc.s[sc.i:next])
		sc.i = next
	}
	return nil
}

func (sc *sbplScanner) scanLiteral(regex bool) error {
	start := sc.i
	if regex {
		start++
	}
	next, ok := skipQuoted(sc.s, start)
	if !ok {
		return fmt.Errorf("%w: unclosed string literal", ErrInvalidFragment)
	}
	sc.recordAtom("")
	sc.i = next
	return nil
}

func (sc *sbplScanner) openParen() {
	sc.depth++
	switch sc.depth {
	case 1:
		sc.cur = [2]string{}
		sc.atomCount = 0
	case 2:
		sc.recordAtom("")
	}
	sc.i++
}

func (sc *sbplScanner) closeParen() error {
	if sc.depth == 0 {
		return fmt.Errorf("%w: unexpected ')'", ErrInvalidFragment)
	}
	if sc.depth == 1 && sc.cur[0] != "" {
		sc.heads = append(sc.heads, sc.cur)
	}
	sc.depth--
	sc.i++
	return nil
}

func (sc *sbplScanner) recordAtom(atom string) {
	if sc.depth == 1 && sc.atomCount < 2 {
		sc.cur[sc.atomCount] = atom
		sc.atomCount++
	}
}

func skipComment(s string, i int) int {
	if nl := strings.IndexByte(s[i:], '\n'); nl >= 0 {
		return i + nl + 1
	}
	return len(s)
}

func skipQuoted(s string, openQuote int) (int, bool) {
	escaped := false
	for i := openQuote + 1; i < len(s); i++ {
		if escaped {
			escaped = false
			continue
		}
		if s[i] == '\\' {
			escaped = true
			continue
		}
		if s[i] == '"' {
			return i + 1, true
		}
	}
	return len(s), false
}

func skipAtom(s string, i int) int {
	for i < len(s) && !isSBPLSpace(s[i]) && s[i] != '(' && s[i] != ')' && s[i] != '"' && s[i] != ';' {
		i++
	}
	return i
}

func isSBPLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}
