// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package seatbelt_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cloudeng.io/macos/machutils/seatbelt"
)

// allow and allowFiles are shorthand for the common case of access that
// withholds nothing: a subtree and an exact path respectively.
func allow(paths ...string) seatbelt.Access {
	return seatbelt.Access{Allow: seatbelt.Subtree(paths...)}
}

func allowFiles(paths ...string) seatbelt.Access {
	return seatbelt.Access{Allow: seatbelt.Literal(paths...)}
}

// sbpl renders p, failing the test if it cannot be rendered.
func sbpl(t *testing.T, p seatbelt.Profile) string {
	t.Helper()
	out, err := p.SBPL()
	if err != nil {
		t.Fatalf("rendering the profile: %v", err)
	}
	return out
}

// compose composes c, failing the test if it cannot be composed.
func compose(t *testing.T, c seatbelt.Composition) seatbelt.Profile {
	t.Helper()
	p, err := c.Profile()
	if err != nil {
		t.Fatalf("composing the profile: %v", err)
	}
	return p
}

// TestSBPL verifies the rendered policy in full, since a rule that is subtly
// not what was meant is the failure mode of a profile: the kernel accepts it
// and denies things nobody intended.
func TestSBPL(t *testing.T) {
	p := seatbelt.Profile{
		Read:       allow("/usr/lib"),
		Write:      allow("/private/tmp/out"),
		Exec:       allowFiles("/bin/sh"),
		MachLookup: seatbelt.MachSet{Names: []string{"com.apple.b", "com.apple.a", "com.apple.a"}},
		Outbound:   seatbelt.Loopback(8080, 1024, 8080),
		Fork:       true,
		SysctlRead: true,
	}
	want := strings.Join([]string{
		`(version 1)`,
		`(deny default)`,
		`(allow process-fork)`,
		`(allow sysctl-read)`,
		`(allow mach-lookup (global-name "com.apple.a") (global-name "com.apple.b"))`,
		`(allow file-read-metadata (path-ancestors "/bin/sh") (path-ancestors "/private/tmp/out") (path-ancestors "/usr/lib"))`,
		`(allow file-read* file-map-executable (subpath "/usr/lib"))`,
		`(allow file-read* (literal "/"))`,
		`(allow file-write* (subpath "/private/tmp/out"))`,
		`(allow process-exec (literal "/bin/sh"))`,
		`(allow network-outbound (remote tcp "localhost:1024"))`,
		`(allow network-outbound (remote tcp "localhost:8080"))`,
		"",
	}, "\n")
	if got := sbpl(t, p); got != want {
		t.Errorf("got\n%v\nwant\n%v", got, want)
	}
}

// TestSBPLWithheld verifies that withheld paths render after every grant, which
// is what makes them withheld at all: SBPL is last-match-wins, so a rule
// emitted before a grant would be overridden by it and withhold nothing.
func TestSBPLWithheld(t *testing.T) {
	p := seatbelt.Profile{
		Read:     seatbelt.Access{Allow: seatbelt.Subtree("/usr"), Deny: seatbelt.Subtree("/usr/lib/secret")},
		Write:    seatbelt.Access{Allow: seatbelt.Subtree("/private/tmp"), Deny: seatbelt.Literal("/private/tmp/keep")},
		Exec:     seatbelt.Access{Allow: seatbelt.Subtree("/usr/bin"), Deny: seatbelt.Literal("/usr/bin/sudo")},
		Outbound: seatbelt.Loopback(8080),
	}
	want := strings.Join([]string{
		`(version 1)`,
		`(deny default)`,
		`(allow file-read-metadata (path-ancestors "/private/tmp") (path-ancestors "/usr/bin"))`,
		`(allow file-read* file-map-executable (subpath "/usr"))`,
		`(allow file-read* (literal "/"))`,
		`(allow file-write* (subpath "/private/tmp"))`,
		`(allow process-exec (subpath "/usr/bin"))`,
		`(allow network-outbound (remote tcp "localhost:8080"))`,
		`(deny file-read* file-map-executable (subpath "/usr/lib/secret"))`,
		`(deny file-write* (literal "/private/tmp/keep"))`,
		`(deny process-exec (literal "/usr/bin/sudo"))`,
		"",
	}, "\n")
	if got := sbpl(t, p); got != want {
		t.Errorf("got\n%v\nwant\n%v", got, want)
	}

	t.Run("naming every spelling of the withheld path", func(t *testing.T) {
		// A grant needs only the resolved path, but a denial that fails to
		// match leaves the path granted and says nothing, so it names the
		// spelling the caller used as well.
		resolved, err := filepath.EvalSymlinks("/tmp")
		if err != nil || resolved == "/tmp" {
			t.Skip("/tmp is not a symbolic link on this platform")
		}
		got := sbpl(t, seatbelt.Profile{
			Read: seatbelt.Access{Allow: seatbelt.Subtree("/tmp"), Deny: seatbelt.Subtree("/tmp/secret")},
		})
		want := fmt.Sprintf(`(deny file-read* file-map-executable (subpath "%v/secret") (subpath "/tmp/secret"))`, resolved)
		if !strings.Contains(got, want) {
			t.Errorf("got\n%v\nwant it to contain %v", got, want)
		}
	})
}

// TestWithheldAccumulates verifies the one part of the model that is not
// symmetric with the grants: composing widens what is granted but can never
// cancel a restriction, whether the restriction arrived in the base, in a
// grant or in a bound.
//
// The case that matters is the commonest composition there is. Loader
// withholds nothing, so a restriction that adding a profile could cancel would
// be cancelled by every profile built on it, which is every profile that execs
// a command.
func TestWithheldAccumulates(t *testing.T) {
	a := seatbelt.Profile{
		Read: seatbelt.Access{Allow: seatbelt.Subtree("/usr"), Deny: seatbelt.Subtree("/usr/lib")},
	}
	b := seatbelt.Profile{
		Read: seatbelt.Access{Allow: seatbelt.Subtree("/usr"), Deny: seatbelt.Subtree("/usr/share")},
	}
	want := `(deny file-read* file-map-executable (subpath "/usr/lib") (subpath "/usr/share"))`

	for _, tc := range []struct {
		name string
		c    seatbelt.Composition
	}{
		{"both as grants", seatbelt.Composition{Grants: []seatbelt.Profile{a, b}}},
		{"one as a bound", seatbelt.Composition{Grants: []seatbelt.Profile{a}, Bounds: []seatbelt.Profile{b}}},
		{"one as the base", seatbelt.Composition{Base: a, Grants: []seatbelt.Profile{b}}},
	} {
		if got := sbpl(t, compose(t, tc.c)); !strings.Contains(got, want) {
			t.Errorf("%v: got\n%v\nwant it to contain %v", tc.name, got, want)
		}
	}

	t.Run("a base that withholds nothing", func(t *testing.T) {
		got := sbpl(t, compose(t, seatbelt.Composition{
			Base:   seatbelt.Profile{SysctlRead: true},
			Grants: []seatbelt.Profile{a},
		}))
		if want := `(deny file-read* file-map-executable (subpath "/usr/lib"))`; !strings.Contains(got, want) {
			t.Errorf("got\n%v\nwant it to contain %v. A path that a composition "+
				"with Loader hands back is a path that is never withheld", got, want)
		}
	})
}

// TestSBPLDeniesByDefault verifies that the zero profile grants nothing, so
// that a field left unset is a denial rather than an omission.
func TestSBPLDeniesByDefault(t *testing.T) {
	const want = "(version 1)\n(deny default)\n"
	if got := sbpl(t, seatbelt.Profile{}); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	// So is the zero composition, which is the same statement about the thing
	// that builds profiles rather than about one profile.
	if got := sbpl(t, compose(t, seatbelt.Composition{})); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestSBPLResolvesPaths verifies that paths are resolved, which is what makes
// a rule match, and that the unresolved spelling is kept so that the links
// leading to the file can be traversed. A rule naming /tmp matches nothing at
// all, including an access through /tmp.
func TestSBPLResolvesPaths(t *testing.T) {
	// /tmp is a link to /private/tmp on macOS and a directory elsewhere, so
	// what it resolves to is established rather than assumed.
	resolved, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		t.Skipf("/tmp cannot be resolved on this platform: %v", err)
	}
	got := sbpl(t, seatbelt.Profile{Read: allow("/tmp/./x/..")})
	want := []string{
		fmt.Sprintf("(subpath %q)", resolved),
		fmt.Sprintf("(path-ancestors %q)", resolved),
	}
	if resolved != "/tmp" {
		// The spelling the caller used has to be traversable too, which is a
		// separate grant from the rule that matches the file.
		want = append(want, `(path-ancestors "/tmp")`)
	}
	for _, want := range want {
		if !strings.Contains(got, want) {
			t.Errorf("got\n%v\nwant it to contain %v", got, want)
		}
	}
}

// TestInvalidProfiles verifies that a profile which cannot be rendered
// faithfully is refused rather than rendered as something else. A path
// containing a quote would otherwise end the string it appears in and the rest
// of it would be read as policy.
func TestInvalidProfiles(t *testing.T) {
	for _, tc := range []struct {
		name    string
		profile seatbelt.Profile
		want    error
	}{
		{"a relative path", seatbelt.Profile{Read: allow("usr/lib")}, seatbelt.ErrPathNotAbsolute},
		{"a relative withheld path",
			seatbelt.Profile{Read: seatbelt.Access{Deny: seatbelt.Subtree("usr/lib")}}, seatbelt.ErrPathNotAbsolute},
		{"a quoted path", seatbelt.Profile{Write: allow(`/tmp/a"b`)}, seatbelt.ErrPathNotRepresentable},
		{"an escaped path", seatbelt.Profile{Exec: allowFiles(`/tmp/a\b`)}, seatbelt.ErrPathNotRepresentable},
		{"a path with carriage return", seatbelt.Profile{Read: allowFiles("/tmp/a\rb")}, seatbelt.ErrPathNotRepresentable},
		{"a path with NUL byte", seatbelt.Profile{Read: allowFiles("/tmp/a\x00b")}, seatbelt.ErrPathNotRepresentable},
		{"a port of zero", seatbelt.Profile{Outbound: seatbelt.Loopback(0)}, seatbelt.ErrInvalidPort},
		{"a port out of range", seatbelt.Profile{Outbound: seatbelt.Loopback(65536)}, seatbelt.ErrInvalidPort},
		{"an endpoint with no host",
			seatbelt.Profile{Outbound: []seatbelt.Endpoint{{Port: 8080}}}, seatbelt.ErrUnsupportedEndpoint},
		{"an endpoint somewhere else",
			seatbelt.Profile{Outbound: []seatbelt.Endpoint{{Host: "10.0.0.1", Port: 443}}}, seatbelt.ErrUnsupportedEndpoint},
		{"an endpoint named rather than addressed",
			seatbelt.Profile{Outbound: []seatbelt.Endpoint{{Host: "api.example.com", Port: 443}}}, seatbelt.ErrUnsupportedEndpoint},
		{"a mach name with a space", seatbelt.Profile{MachLookup: seatbelt.MachSet{Names: []string{"a b"}}}, seatbelt.ErrInvalidMachName},
		{"a mach name with a tab", seatbelt.Profile{MachLookup: seatbelt.MachSet{Names: []string{"a\tb"}}}, seatbelt.ErrInvalidMachName},
		{"a mach name with a NUL byte", seatbelt.Profile{MachLookup: seatbelt.MachSet{Names: []string{"a\x00b"}}}, seatbelt.ErrInvalidMachName},
		{"an empty mach name", seatbelt.Profile{MachLookup: seatbelt.MachSet{Names: []string{""}}}, seatbelt.ErrInvalidMachName},
	} {
		_, err := tc.profile.SBPL()
		if !errors.Is(err, tc.want) {
			t.Errorf("%v: got %v, want %v", tc.name, err, tc.want)
		}
	}
}

// TestLoopbackSpellings verifies that every spelling of the loopback interface
// renders as the one form measured to work, so that a profile does not depend
// on which of them a configuration happened to use.
func TestLoopbackSpellings(t *testing.T) {
	for _, host := range []string{"localhost", "LOCALHOST", "127.0.0.1", "127.0.0.53", "::1"} {
		p := seatbelt.Profile{Outbound: []seatbelt.Endpoint{{Host: host, Port: 8080}}}
		want := `(allow network-outbound (remote tcp "localhost:8080"))`
		if got := sbpl(t, p); !strings.Contains(got, want) {
			t.Errorf("%v: got\n%v\nwant it to contain %v", host, got, want)
		}
	}
}

// TestCompositionNamesTheFailingInput verifies that an input which cannot be
// prepared is reported along with where it came from. A composition takes
// several profiles and the one that is wrong is the only useful part of the
// answer.
func TestCompositionNamesTheFailingInput(t *testing.T) {
	bad := seatbelt.Profile{Read: allow("usr/lib")}
	for _, tc := range []struct {
		c    seatbelt.Composition
		want string
	}{
		{seatbelt.Composition{Base: bad}, "base"},
		{seatbelt.Composition{Grants: []seatbelt.Profile{{}, bad}}, "grant[1]"},
		{seatbelt.Composition{Bounds: []seatbelt.Profile{bad}}, "bound[0]"},
	} {
		_, err := tc.c.Profile()
		if !errors.Is(err, seatbelt.ErrPathNotAbsolute) {
			t.Errorf("got %v, want %v", err, seatbelt.ErrPathNotAbsolute)
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("got %v, want it to name %v", err, tc.want)
		}
	}
}

// TestComposeGrants verifies that grants are added up: the result grants
// everything any of them granted. It is how a profile is assembled from a
// base and what a command needs.
func TestComposeGrants(t *testing.T) {
	a := seatbelt.Profile{
		Read:       allow("/usr/lib"),
		Write:      allow("/private/tmp/a"),
		MachLookup: seatbelt.MachSet{Names: []string{"com.apple.a"}},
		Outbound:   seatbelt.Loopback(1024),
		Fork:       true,
	}
	b := seatbelt.Profile{
		Read:       allow("/usr/share"),
		Write:      allow("/private/tmp/b"),
		MachLookup: seatbelt.MachSet{Names: []string{"com.apple.b"}},
		Outbound:   seatbelt.Loopback(2048),
		Stdio:      true,
	}
	got := sbpl(t, compose(t, seatbelt.Composition{Grants: []seatbelt.Profile{a, b}}))
	for _, want := range []string{
		`(subpath "/usr/lib") (subpath "/usr/share")`,
		`(subpath "/private/tmp/a") (subpath "/private/tmp/b")`,
		`(global-name "com.apple.a") (global-name "com.apple.b")`,
		`localhost:1024`,
		`localhost:2048`,
		`(allow process-fork)`,
		`/dev/null`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("got\n%v\nwant it to contain %v", got, want)
		}
	}
}

// TestComposeSubsumes verifies that a grant of a subtree and a grant of a path
// inside it keep only the subtree, so that a composed profile does not
// accumulate rules that say the same thing.
func TestComposeSubsumes(t *testing.T) {
	got := sbpl(t, compose(t, seatbelt.Composition{
		Base:   seatbelt.Profile{Read: allow("/usr")},
		Grants: []seatbelt.Profile{{Read: allow("/usr/lib")}},
	}))
	if want := `(allow file-read* file-map-executable (subpath "/usr"))`; !strings.Contains(got, want) {
		t.Errorf("got\n%v\nwant it to contain %v", got, want)
	}
	if notWant := `/usr/lib`; strings.Contains(got, notWant) {
		t.Errorf("got\n%v\nwant it not to mention %v, which /usr already covers", got, notWant)
	}
}

// TestComposeBounds verifies that a bound cannot be widened by anything,
// which is what makes it the part of a policy that does not depend on the
// grants being right.
func TestComposeBounds(t *testing.T) {
	bound := seatbelt.Profile{
		Read:       allow("/usr"),
		Write:      allow("/private/tmp/project"),
		Exec:       allowFiles("/bin/sh", "/bin/cat"),
		MachLookup: seatbelt.MachSet{Names: []string{"com.apple.a", "com.apple.b"}},
		Outbound:   seatbelt.Loopback(1024),
		Fork:       true,
		Stdio:      true,
	}
	// Everything here is wider than the bound, or outside it entirely.
	grant := seatbelt.Profile{
		Read:       seatbelt.Everything(),
		Write:      allow("/private/tmp"),
		Exec:       allowFiles("/bin/sh", "/bin/rm"),
		MachLookup: seatbelt.MachSet{All: true},
		Outbound:   seatbelt.Loopback(1024, 2048),
		Fork:       true,
		Signal:     seatbelt.AllSignals,
	}
	got := sbpl(t, compose(t, seatbelt.Composition{
		Grants: []seatbelt.Profile{grant},
		Bounds: []seatbelt.Profile{bound},
	}))
	for _, want := range []string{
		// The narrower of each pair survives.
		`(allow file-read* file-map-executable (subpath "/usr"))`,
		`(allow file-write* (subpath "/private/tmp/project"))`,
		`(allow process-exec (literal "/bin/sh"))`,
		`(allow mach-lookup (global-name "com.apple.a") (global-name "com.apple.b"))`,
		`localhost:1024`,
		`(allow process-fork)`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("got\n%v\nwant it to contain %v", got, want)
		}
	}
	for _, notWant := range []string{
		"/bin/rm", // not permitted by the bound
		"localhost:2048",
		"(allow signal)", // granted by the grant alone
		"(allow mach-lookup)\n",
		"/dev/null", // granted by the bound alone
	} {
		if strings.Contains(got, notWant) {
			t.Errorf("got\n%v\nwant it not to contain %v", got, notWant)
		}
	}
}

// TestComposeBoundsLast verifies the property the order exists for: a grant
// added after a bound was named is still bounded by it. Nothing a caller can
// pass to a Composition is applied after the bounds.
func TestComposeBoundsLast(t *testing.T) {
	bound := seatbelt.Profile{
		Read:  seatbelt.Everything(),
		Write: allow("/private/tmp/project"),
		Exec:  allowFiles("/bin/sh"),
	}
	got := sbpl(t, compose(t, seatbelt.Composition{
		Base:   seatbelt.Profile{SysctlRead: true},
		Grants: []seatbelt.Profile{{Write: allow("/")}, {Exec: allow("/")}},
		Bounds: []seatbelt.Profile{bound},
	}))
	if want := `(allow file-write* (subpath "/private/tmp/project"))`; !strings.Contains(got, want) {
		t.Errorf("got\n%v\nwant it to contain %v", got, want)
	}
	if want := `(allow process-exec (literal "/bin/sh"))`; !strings.Contains(got, want) {
		t.Errorf("got\n%v\nwant it to contain %v", got, want)
	}
	if notWant := `(allow file-write* (subpath "/"))`; strings.Contains(got, notWant) {
		t.Errorf("got\n%v\nwant it not to contain %v", got, notWant)
	}
}

// TestComposeBoundsCompound verifies that several bounds each narrow the
// result, rather than the last one deciding.
func TestComposeBoundsCompound(t *testing.T) {
	got := sbpl(t, compose(t, seatbelt.Composition{
		Grants: []seatbelt.Profile{{Read: seatbelt.Everything()}},
		Bounds: []seatbelt.Profile{
			{Read: allow("/usr", "/bin")},
			{Read: allow("/usr")},
		},
	}))
	if want := `(allow file-read* file-map-executable (subpath "/usr"))`; !strings.Contains(got, want) {
		t.Errorf("got\n%v\nwant it to contain %v", got, want)
	}
	if notWant := "/bin"; strings.Contains(got, notWant) {
		t.Errorf("got\n%v\nwant it not to contain %v", got, notWant)
	}
}

// TestComposeBoundsDisjoint verifies that bounding with something disjoint
// grants nothing, rather than falling back to either side.
func TestComposeBoundsDisjoint(t *testing.T) {
	got := sbpl(t, compose(t, seatbelt.Composition{
		Grants: []seatbelt.Profile{{Write: allow("/private/tmp/a")}},
		Bounds: []seatbelt.Profile{{Write: allow("/private/tmp/b")}},
	}))
	if strings.Contains(got, "file-write") {
		t.Errorf("got\n%v\nwant no write rule at all", got)
	}
}

// TestMachSetAllIsThePermissiveSide verifies that a set permitting every
// lookup narrows nothing when it bounds another, and that names alongside All
// add nothing. It is the same shape as the trap that withheld paths fall into,
// and worth pinning for the same reason.
func TestMachSetAllIsThePermissiveSide(t *testing.T) {
	named := seatbelt.Profile{MachLookup: seatbelt.MachSet{Names: []string{"com.apple.a"}}}
	all := seatbelt.Profile{MachLookup: seatbelt.MachSet{All: true, Names: []string{"com.apple.b"}}}

	got := sbpl(t, compose(t, seatbelt.Composition{
		Grants: []seatbelt.Profile{named},
		Bounds: []seatbelt.Profile{all},
	}))
	if want := `(allow mach-lookup (global-name "com.apple.a"))`; !strings.Contains(got, want) {
		t.Errorf("got\n%v\nwant it to contain %v", got, want)
	}
	// The name listed beside All was dropped rather than granted.
	if notWant := "com.apple.b"; strings.Contains(got, notWant) {
		t.Errorf("got\n%v\nwant it not to contain %v", got, notWant)
	}
	// The other way round, adding All to a grant permits every lookup.
	got = sbpl(t, compose(t, seatbelt.Composition{Grants: []seatbelt.Profile{named, all}}))
	if want := "(allow mach-lookup)\n"; !strings.Contains(got, want) {
		t.Errorf("got\n%v\nwant it to contain %v", got, want)
	}
}

// TestLoaderIsDeterministic verifies that the same profile always renders
// identically, so that a rendered profile can be recorded as the statement of
// what a command was allowed to do.
func TestLoaderIsDeterministic(t *testing.T) {
	first, second := sbpl(t, seatbelt.Profile{SysctlRead: true}), sbpl(t, seatbelt.Profile{SysctlRead: true})
	if first != second {
		t.Errorf("got\n%v\nand\n%v", first, second)
	}
}

// TestLoaderGrantsOneThing pins what Loader is: the sysctl read a Go binary
// needs before main, and nothing else. It is a golden test on purpose. Every
// line that could be added here is a grant every command would inherit, so a
// change should have to be made deliberately and read in a diff.
func TestLoaderGrantsOneThing(t *testing.T) {
	want := "(version 1)\n(deny default)\n(allow sysctl-read)\n"
	if got := sbpl(t, seatbelt.Profile{SysctlRead: true}); got != want {
		t.Errorf("got\n%v\nwant\n%v", got, want)
	}
}

// TestSymlinkAncestorsPreserved verifies that unresolved symlink spellings
// remain in path-ancestors even when the resolved entry is subsumed, composed
// with, or bounded by another spelling of the same path.
func TestSymlinkAncestorsPreserved(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	subDir := filepath.Join(realDir, "sub")
	if err := os.MkdirAll(subDir, 0700); err != nil {
		t.Fatal(err)
	}
	linkA := filepath.Join(dir, "linkA")
	linkB := filepath.Join(dir, "linkB")
	if err := os.Symlink(realDir, linkA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, linkB); err != nil {
		t.Fatal(err)
	}

	// Subsumed symlinked subpath keeps its unresolved ancestor filter.
	p := seatbelt.Profile{
		Write: allow(realDir, filepath.Join(linkA, "sub")),
	}
	got := sbpl(t, p)
	if want := fmt.Sprintf("(path-ancestors %q)", filepath.Join(linkA, "sub")); !strings.Contains(got, want) {
		t.Errorf("subsumed symlink:\n%v\nwant it to contain %v", got, want)
	}

	// Duplicate resolved paths reached via two symlinks preserve both in a
	// deterministic order regardless of input ordering.
	ab := sbpl(t, seatbelt.Profile{Read: allowFiles(filepath.Join(linkA, "sub"), filepath.Join(linkB, "sub"))})
	ba := sbpl(t, seatbelt.Profile{Read: allowFiles(filepath.Join(linkB, "sub"), filepath.Join(linkA, "sub"))})
	if ab != ba {
		t.Errorf("order changed SBPL:\n%v\nvs\n%v", ab, ba)
	}
	for _, link := range []string{linkA, linkB} {
		if want := fmt.Sprintf("(path-ancestors %q)", filepath.Join(link, "sub")); !strings.Contains(ab, want) {
			t.Errorf("dual symlinks:\n%v\nwant it to contain %v", ab, want)
		}
	}

	// Bounding an already-resolved path with a symlinked spelling keeps the
	// symlink traversal grant.
	bounded := compose(t, seatbelt.Composition{
		Grants: []seatbelt.Profile{{Write: allow(realDir)}},
		Bounds: []seatbelt.Profile{{Write: allow(linkA)}},
	})
	if want := fmt.Sprintf("(path-ancestors %q)", linkA); !strings.Contains(sbpl(t, bounded), want) {
		t.Errorf("bounded symlink:\n%v\nwant it to contain %v", sbpl(t, bounded), want)
	}
}

// TestSymlinkTargetValidation verifies that a symlink pointing to a path with
// invalid SBPL characters is rejected after symlink resolution.
func TestSymlinkTargetValidation(t *testing.T) {
	dir := t.TempDir()
	badTarget := filepath.Join(dir, `bad"target`)
	if err := os.WriteFile(badTarget, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "clean-link")
	if err := os.Symlink(badTarget, link); err != nil {
		t.Fatal(err)
	}
	_, err := (seatbelt.Profile{Read: allowFiles(link)}).SBPL()
	if !errors.Is(err, seatbelt.ErrPathNotRepresentable) {
		t.Errorf("got %v, want %v", err, seatbelt.ErrPathNotRepresentable)
	}
}

// TestStdioAncestors verifies that enabling Stdio emits path-ancestors for
// stdio devices even when Read does not cover /dev.
func TestStdioAncestors(t *testing.T) {
	got := sbpl(t, seatbelt.Profile{Stdio: true})
	if want := `(path-ancestors "/dev/null")`; !strings.Contains(got, want) {
		t.Errorf("got\n%v\nwant it to contain %v", got, want)
	}
}

// TestPathSetCoversUnnormalized verifies that Covers resolves an unnormalized
// receiver rather than silently returning false for symlinked or trailing-slash
// entries, and surfaces invalid entries as errors.
func TestPathSetCoversUnnormalized(t *testing.T) {
	ok, err := seatbelt.Subtree("/usr/").Covers("/usr")
	if err != nil || !ok {
		t.Errorf("Subtree(/usr/).Covers(/usr): got (%v, %v), want (true, nil)", ok, err)
	}
	if _, err := seatbelt.Subtree("relative/path").Covers("/usr"); !errors.Is(err, seatbelt.ErrPathNotAbsolute) {
		t.Errorf("relative receiver: got %v, want %v", err, seatbelt.ErrPathNotAbsolute)
	}
	if resolved, err := filepath.EvalSymlinks("/tmp"); err == nil && resolved != "/tmp" {
		ok, err := seatbelt.Subtree("/tmp/project").Covers("/tmp/project/file")
		if err != nil || !ok {
			t.Errorf("unnormalized symlink receiver: got (%v, %v), want (true, nil)", ok, err)
		}
	}
}
