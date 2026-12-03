// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package seatbelt_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cloudeng.io/macos/machutils/seatbelt"
)

// TestPathControlCharsRejected checks every ASCII control byte, DEL, quote,
// and backslash in both Allow and Deny path sets.
func TestPathControlCharsRejected(t *testing.T) {
	t.Parallel()
	var bad []byte
	for b := byte(0); b < 0x20; b++ {
		bad = append(bad, b)
	}
	bad = append(bad, 0x7f, '"', '\\')

	for _, b := range bad {
		p := "/tmp/dir" + string(b) + "name"
		for _, tc := range []struct {
			name string
			prof seatbelt.Profile
		}{
			{"read allow literal", seatbelt.Profile{Read: allowFiles(p)}},
			{"read allow subtree", seatbelt.Profile{Read: allow(p)}},
			{"read deny", seatbelt.Profile{Read: seatbelt.Access{Deny: seatbelt.Literal(p)}}},
			{"write deny", seatbelt.Profile{Write: seatbelt.Access{Deny: seatbelt.Subtree(p)}}},
			{"exec allow", seatbelt.Profile{Exec: allowFiles(p)}},
		} {
			if _, err := tc.prof.SBPL(); !errors.Is(err, seatbelt.ErrPathNotRepresentable) {
				t.Errorf("%s (byte 0x%02x): got %v, want %v", tc.name, b, err, seatbelt.ErrPathNotRepresentable)
			}
		}
	}
}

// TestMachControlCharsRejected checks spaces, control bytes, quotes, and
// backslashes in Mach service names.
func TestMachControlCharsRejected(t *testing.T) {
	t.Parallel()
	bad := []byte{' ', '\t', '\n', '\r', 0x00, 0x1f, 0x7f, '"', '\\'}
	for _, b := range bad {
		name := "com.example" + string(b) + "svc"
		m := seatbelt.MachSet{Names: []string{name}}
		if err := m.Validate(); !errors.Is(err, seatbelt.ErrInvalidMachName) {
			t.Errorf("Validate(0x%02x): got %v, want %v", b, err, seatbelt.ErrInvalidMachName)
		}
		if _, err := (seatbelt.Profile{MachLookup: m}).SBPL(); !errors.Is(err, seatbelt.ErrInvalidMachName) {
			t.Errorf("SBPL(0x%02x): got %v, want %v", b, err, seatbelt.ErrInvalidMachName)
		}
	}
	// When All is true, SBPL ignores Names, while Validate still inspects Names.
	m := seatbelt.MachSet{All: true, Names: []string{"bad name"}}
	if err := m.Validate(); !errors.Is(err, seatbelt.ErrInvalidMachName) {
		t.Errorf("Validate with All: got %v, want %v", err, seatbelt.ErrInvalidMachName)
	}
	if got, err := (seatbelt.Profile{MachLookup: m}).SBPL(); err != nil || !strings.Contains(got, "(allow mach-lookup)\n") {
		t.Errorf("SBPL with All: got (%q, %v)", got, err)
	}
}

// TestPathPrefixBoundaries ensures sibling directories sharing a string prefix
// do not subsume or cover one another, and literals never cover children.
func TestPathPrefixBoundaries(t *testing.T) {
	t.Parallel()
	set, err := seatbelt.Subtree("/usr").Normalize()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/usr", true},
		{"/usr/bin", true},
		{"/usr/", true},
		{"/usr2", false},
		{"/usr2/bin", false},
		{"/", false},
	} {
		got, err := set.Covers(tc.path)
		if err != nil {
			t.Fatalf("Covers(%q): %v", tc.path, err)
		}
		if got != tc.want {
			t.Errorf("Subtree(/usr).Covers(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}

	lit, err := seatbelt.Literal("/usr").Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := lit.Covers("/usr/bin"); err != nil || ok {
		t.Errorf("Literal(/usr).Covers(/usr/bin) = (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := lit.Covers("/usr"); err != nil || !ok {
		t.Errorf("Literal(/usr).Covers(/usr) = (%v, %v), want (true, nil)", ok, err)
	}
}

// TestPathResolveEdgeCases covers symlink loops, file-as-directory errors,
// non-existent deep subtrees under a symlink, and root path handling.
func TestPathResolveEdgeCases(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	realResolved, err := filepath.EvalSymlinks(realDir)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}

	// Non-existent nested path under an existing symlink.
	deep := filepath.Join(link, "missing1", "missing2")
	got := sbpl(t, seatbelt.Profile{Write: allow(deep)})
	wantResolved := filepath.Join(realResolved, "missing1", "missing2")
	if !strings.Contains(got, `(subpath "`+wantResolved+`")`) {
		t.Errorf("got\n%s\nwant subpath %q", got, wantResolved)
	}
	if !strings.Contains(got, `(path-ancestors "`+deep+`")`) {
		t.Errorf("got\n%s\nwant path-ancestors %q", got, deep)
	}

	// Symlink cycle fails cleanly instead of looping.
	loopA := filepath.Join(dir, "loopA")
	loopB := filepath.Join(dir, "loopB")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}
	if _, err := seatbelt.Literal(loopA).Normalize(); err == nil {
		t.Error("expected error for symlink loop, got nil")
	}

	// Regular file treated as a directory fails cleanly.
	filePath := filepath.Join(dir, "regular")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := seatbelt.Literal(filepath.Join(filePath, "child")).Normalize(); err == nil {
		t.Error("expected error for path under a regular file, got nil")
	}

	// Root never emits (path-ancestors "/").
	rootSBPL := sbpl(t, seatbelt.Profile{Read: allow("/")})
	if strings.Contains(rootSBPL, `(path-ancestors "/")`) {
		t.Errorf("root should not emit path-ancestors:\n%s", rootSBPL)
	}
}

// TestEndpointValidationEdgeCases covers loopback address variants and invalid
// hosts/ports.
func TestEndpointValidationEdgeCases(t *testing.T) {
	t.Parallel()
	for _, valid := range []seatbelt.Endpoint{
		{Host: "localhost", Port: 1},
		{Host: "127.0.0.1", Port: 65535},
		{Host: "127.255.255.254", Port: 80},
		{Host: "::1", Port: 443},
	} {
		if err := valid.Validate(); err != nil {
			t.Errorf("Validate(%v) unexpected error: %v", valid, err)
		}
	}
	for _, tc := range []struct {
		ep   seatbelt.Endpoint
		want error
	}{
		{seatbelt.Endpoint{Host: "localhost", Port: -1}, seatbelt.ErrInvalidPort},
		{seatbelt.Endpoint{Host: "localhost", Port: 0}, seatbelt.ErrInvalidPort},
		{seatbelt.Endpoint{Host: "localhost", Port: 65536}, seatbelt.ErrInvalidPort},
		{seatbelt.Endpoint{Host: "0.0.0.0", Port: 8080}, seatbelt.ErrUnsupportedEndpoint},
		{seatbelt.Endpoint{Host: "::", Port: 8080}, seatbelt.ErrUnsupportedEndpoint},
		{seatbelt.Endpoint{Host: "169.254.1.1", Port: 8080}, seatbelt.ErrUnsupportedEndpoint},
		{seatbelt.Endpoint{Host: "127.0.0.1:8080", Port: 8080}, seatbelt.ErrUnsupportedEndpoint},
		{seatbelt.Endpoint{Host: "localhost.", Port: 8080}, seatbelt.ErrUnsupportedEndpoint},
	} {
		if err := tc.ep.Validate(); !errors.Is(err, tc.want) {
			t.Errorf("Validate(%v): got %v, want %v", tc.ep, err, tc.want)
		}
	}
}

// TestSignalsLattice checks widening and clamping across all Signals pairs.
func TestSignalsLattice(t *testing.T) {
	t.Parallel()
	vals := []seatbelt.Signals{seatbelt.NoSignals, seatbelt.GroupSignals, seatbelt.AllSignals}
	for _, a := range vals {
		for _, b := range vals {
			widened := compose(t, seatbelt.Composition{
				Grants: []seatbelt.Profile{{Signal: a}, {Signal: b}},
			})
			if got, want := widened.Signal, max(a, b); got != want {
				t.Errorf("widen(%v, %v) = %v, want %v", a, b, got, want)
			}
			clamped := compose(t, seatbelt.Composition{
				Grants: []seatbelt.Profile{{Signal: a}},
				Bounds: []seatbelt.Profile{{Signal: b}},
			})
			if got, want := clamped.Signal, min(a, b); got != want {
				t.Errorf("clamp(%v, %v) = %v, want %v", a, b, got, want)
			}
		}
	}
}

// TestComposeIntersectionAndDenyInvariants verifies subtree/literal
// intersection and that Deny entries survive any Bound, even disjoint ones.
func TestComposeIntersectionAndDenyInvariants(t *testing.T) {
	t.Parallel()
	// Subtree ∩ Literal = Literal; Literal ∩ Subtree = Literal.
	p1 := compose(t, seatbelt.Composition{
		Grants: []seatbelt.Profile{{Read: allow("/usr")}},
		Bounds: []seatbelt.Profile{{Read: allowFiles("/usr/bin/env")}},
	})
	if len(p1.Read.Allow) != 1 || p1.Read.Allow[0].Path != "/usr/bin/env" || p1.Read.Allow[0].Subtree {
		t.Errorf("Subtree ∩ Literal: got %+v", p1.Read.Allow)
	}
	p2 := compose(t, seatbelt.Composition{
		Grants: []seatbelt.Profile{{Read: allowFiles("/usr/bin/env")}},
		Bounds: []seatbelt.Profile{{Read: allow("/usr")}},
	})
	if len(p2.Read.Allow) != 1 || p2.Read.Allow[0].Path != "/usr/bin/env" || p2.Read.Allow[0].Subtree {
		t.Errorf("Literal ∩ Subtree: got %+v", p2.Read.Allow)
	}

	// Deny survives even when Bound allows nothing.
	p3 := compose(t, seatbelt.Composition{
		Grants: []seatbelt.Profile{{Read: seatbelt.Access{Allow: seatbelt.Subtree("/usr"), Deny: seatbelt.Literal("/usr/secret")}}},
		Bounds: []seatbelt.Profile{{}},
	})
	if len(p3.Read.Allow) != 0 || len(p3.Read.Deny) != 1 || p3.Read.Deny[0].Path != "/usr/secret" {
		t.Errorf("Deny under empty bound: got %+v", p3.Read)
	}
}

// FuzzProfileSBPLInvariant fuzzes arbitrary path strings in Read/Write/Exec
// Allow/Deny and verifies SBPL structural and security invariants.
func FuzzProfileSBPLInvariant(f *testing.F) {
	f.Add("/usr/lib", "/usr/lib/secret", "/private/tmp/out", "/bin/sh", "com.apple.a", 8080)
	f.Add(`/tmp/a"b`, `/tmp/c\d`, "/tmp/../tmp/x", "/usr/bin", "bad name", 0)
	f.Add("/tmp/a\nb", "/tmp/a\x00b", "/", "/usr/bin/true", "com.apple.b", 65535)
	f.Add("relative", "", "/var/tmp", "/bin/echo", "", 65536)

	f.Fuzz(func(t *testing.T, readAllow, readDeny, writeAllow, execAllow, mach string, port int) {
		p := seatbelt.Profile{
			Read: seatbelt.Access{
				Allow: seatbelt.Subtree(readAllow),
				Deny:  seatbelt.Literal(readDeny),
			},
			Write:      seatbelt.Access{Allow: seatbelt.Subtree(writeAllow)},
			Exec:       seatbelt.Access{Allow: seatbelt.Literal(execAllow)},
			MachLookup: seatbelt.MachSet{Names: []string{mach}},
			Outbound:   seatbelt.Loopback(port),
		}
		sbpl1, err := p.SBPL()
		if err != nil {
			return
		}
		sbpl2, err := p.SBPL()
		if err != nil {
			t.Fatalf("second SBPL call failed: %v", err)
		}
		if sbpl1 != sbpl2 {
			t.Fatalf("non-deterministic SBPL:\n%s\nvs\n%s", sbpl1, sbpl2)
		}
		lines := strings.Split(strings.TrimSuffix(sbpl1, "\n"), "\n")
		if len(lines) < 2 || lines[0] != "(version 1)" || lines[1] != "(deny default)" {
			t.Fatalf("missing version/deny-default header:\n%s", sbpl1)
		}
		seenDenyRule := false
		for _, line := range lines[2:] {
			if strings.HasPrefix(line, "(deny ") {
				seenDenyRule = true
			} else if seenDenyRule {
				t.Fatalf("allow rule emitted after deny exclusion:\n%s", sbpl1)
			}
			if !balancedParens(line) {
				t.Fatalf("unbalanced S-expression in line %q:\n%s", line, sbpl1)
			}
		}
	})
}

// FuzzPathSetCovers fuzzes PathSet.Covers against arbitrary path inputs.
func FuzzPathSetCovers(f *testing.F) {
	f.Add("/usr", "/usr/bin/env", true)
	f.Add("/usr", "/usr2", true)
	f.Add("/tmp/a/b", "/tmp/a/b/c", false)
	f.Add(`a"b`, "/tmp", true)

	f.Fuzz(func(t *testing.T, rulePath, queryPath string, subtree bool) {
		var set seatbelt.PathSet
		if subtree {
			set = seatbelt.Subtree(rulePath)
		} else {
			set = seatbelt.Literal(rulePath)
		}
		got, err := set.Covers(queryPath)
		norm, normErr := set.Normalize()
		if normErr != nil {
			// If queryPath itself was valid, Covers must fail when set is invalid.
			if _, qErr := seatbelt.Literal(queryPath).Normalize(); qErr == nil && err == nil {
				t.Fatalf("Covers(%q) succeeded on invalid set %q", queryPath, rulePath)
			}
			return
		}
		gotNorm, errNorm := norm.Covers(queryPath)
		if (err == nil) != (errNorm == nil) || got != gotNorm {
			t.Fatalf("unnormalized vs normalized Covers mismatch: (%v, %v) vs (%v, %v)", got, err, gotNorm, errNorm)
		}
	})
}

func balancedParens(s string) bool {
	depth := 0
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuote {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inQuote = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0 && !inQuote && !escaped
}
