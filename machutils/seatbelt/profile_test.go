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

// sbpl renders p, failing the test if it cannot be rendered.
func sbpl(t *testing.T, p seatbelt.Profile) string {
	t.Helper()
	out, err := p.SBPL()
	if err != nil {
		t.Fatalf("rendering the profile: %v", err)
	}
	return out
}

// TestSBPL verifies the rendered policy in full, since a rule that is subtly
// not what was meant is the failure mode of a profile: the kernel accepts it
// and denies things nobody intended.
func TestSBPL(t *testing.T) {
	p := seatbelt.Profile{
		Read:        seatbelt.Subtree("/usr/lib"),
		Write:       seatbelt.Subtree("/private/tmp/out"),
		Exec:        seatbelt.Literal("/bin/sh"),
		MachLookup:  seatbelt.MachSet{Names: []string{"com.apple.b", "com.apple.a", "com.apple.a"}},
		LoopbackTCP: []int{8080, 1024, 8080},
		Fork:        true,
		SysctlRead:  true,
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

// TestSBPLExclusions verifies that exclusions render after every grant, which
// is what makes them exclusions: SBPL is last-match-wins, so a rule emitted
// before a grant would be overridden by it and withhold nothing.
func TestSBPLExclusions(t *testing.T) {
	p := seatbelt.Profile{
		Read:  seatbelt.Subtree("/usr"),
		Write: seatbelt.Subtree("/private/tmp"),
		Exec:  seatbelt.Subtree("/usr/bin"),
		Deny: seatbelt.Exclusions{
			Read:  seatbelt.Subtree("/usr/lib/secret"),
			Write: seatbelt.Literal("/private/tmp/keep"),
			Exec:  seatbelt.Literal("/usr/bin/sudo"),
		},
		LoopbackTCP: []int{8080},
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
			Read: seatbelt.Subtree("/tmp"),
			Deny: seatbelt.Exclusions{Read: seatbelt.Subtree("/tmp/secret")},
		})
		for _, want := range []string{
			fmt.Sprintf(`(deny file-read* file-map-executable (subpath "%v/secret") (subpath "/tmp/secret"))`, resolved),
		} {
			if !strings.Contains(got, want) {
				t.Errorf("got\n%v\nwant it to contain %v", got, want)
			}
		}
	})
}

// TestExclusionsCompose verifies that exclusions accumulate in both
// directions, which is the one part of the model that is not symmetric with
// the grants: merging widens what is granted but cannot cancel a restriction.
//
// The case that matters is the commonest composition there is. Baseline reads
// the whole filesystem and withholds nothing, so an exclusion that merging
// could cancel would be cancelled by every profile built on it, which is
// every profile that execs a command.
func TestExclusionsCompose(t *testing.T) {
	a := seatbelt.Profile{
		Read: seatbelt.Subtree("/usr"),
		Deny: seatbelt.Exclusions{Read: seatbelt.Subtree("/usr/lib")},
	}
	b := seatbelt.Profile{
		Read: seatbelt.Subtree("/usr"),
		Deny: seatbelt.Exclusions{Read: seatbelt.Subtree("/usr/share")},
	}
	want := `(deny file-read* file-map-executable (subpath "/usr/lib") (subpath "/usr/share"))`

	merged, err := a.Merge(b)
	if err != nil {
		t.Fatal(err)
	}
	if got := sbpl(t, merged); !strings.Contains(got, want) {
		t.Errorf("merged: got\n%v\nwant it to contain %v", got, want)
	}

	bounded, err := a.Intersect(b)
	if err != nil {
		t.Fatal(err)
	}
	if got := sbpl(t, bounded); !strings.Contains(got, want) {
		t.Errorf("intersected: got\n%v\nwant it to contain %v", got, want)
	}

	t.Run("merging with a profile that withholds nothing", func(t *testing.T) {
		merged, err := seatbelt.Baseline().Merge(a)
		if err != nil {
			t.Fatal(err)
		}
		got := sbpl(t, merged)
		if want := `(deny file-read* file-map-executable (subpath "/usr/lib"))`; !strings.Contains(got, want) {
			t.Errorf("got\n%v\nwant it to contain %v. An exclusion that a merge "+
				"with Baseline can cancel is an exclusion that never survives", got, want)
		}
	})
}

// TestSBPLDeniesByDefault verifies that the zero profile grants nothing, so
// that a field left unset is a denial rather than an omission.
func TestSBPLDeniesByDefault(t *testing.T) {
	got := sbpl(t, seatbelt.Profile{})
	if want := "(version 1)\n(deny default)\n"; got != want {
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
	got := sbpl(t, seatbelt.Profile{Read: seatbelt.Subtree("/tmp/./x/..")})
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
		{"a relative path", seatbelt.Profile{Read: seatbelt.Subtree("usr/lib")}, seatbelt.ErrPathNotAbsolute},
		{"a quoted path", seatbelt.Profile{Write: seatbelt.Subtree(`/tmp/a"b`)}, seatbelt.ErrPathNotRepresentable},
		{"an escaped path", seatbelt.Profile{Exec: seatbelt.Literal(`/tmp/a\b`)}, seatbelt.ErrPathNotRepresentable},
		{"a path with carriage return", seatbelt.Profile{Read: seatbelt.Literal("/tmp/a\rb")}, seatbelt.ErrPathNotRepresentable},
		{"a path with NUL byte", seatbelt.Profile{Read: seatbelt.Literal("/tmp/a\x00b")}, seatbelt.ErrPathNotRepresentable},
		{"a port of zero", seatbelt.Profile{LoopbackTCP: []int{0}}, seatbelt.ErrInvalidPort},
		{"a port out of range", seatbelt.Profile{LoopbackTCP: []int{65536}}, seatbelt.ErrInvalidPort},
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

// TestMerge verifies that merging widens: the result grants everything either
// input granted. It is how a profile is assembled from a baseline and what a
// command needs.
func TestMerge(t *testing.T) {
	a := seatbelt.Profile{
		Read:        seatbelt.Subtree("/usr/lib"),
		Write:       seatbelt.Subtree("/private/tmp/a"),
		MachLookup:  seatbelt.MachSet{Names: []string{"com.apple.a"}},
		LoopbackTCP: []int{1024},
		Fork:        true,
	}
	b := seatbelt.Profile{
		Read:        seatbelt.Subtree("/usr/share"),
		Write:       seatbelt.Subtree("/private/tmp/b"),
		MachLookup:  seatbelt.MachSet{Names: []string{"com.apple.b"}},
		LoopbackTCP: []int{2048},
		Stdio:       true,
	}
	merged, err := a.Merge(b)
	if err != nil {
		t.Fatal(err)
	}
	got := sbpl(t, merged)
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

// TestMergeSubsumes verifies that merging a subtree with a path inside it
// keeps only the subtree, so that a merged profile does not accumulate rules
// that say the same thing.
func TestMergeSubsumes(t *testing.T) {
	outer := seatbelt.Profile{Read: seatbelt.Subtree("/usr")}
	inner := seatbelt.Profile{Read: seatbelt.Subtree("/usr/lib")}
	merged, err := outer.Merge(inner)
	if err != nil {
		t.Fatal(err)
	}
	got := sbpl(t, merged)
	if want := `(allow file-read* file-map-executable (subpath "/usr"))`; !strings.Contains(got, want) {
		t.Errorf("got\n%v\nwant it to contain %v", got, want)
	}
	if notWant := `/usr/lib`; strings.Contains(got, notWant) {
		t.Errorf("got\n%v\nwant it not to mention %v, which /usr already covers", got, notWant)
	}
}

// TestIntersect verifies that intersecting narrows and cannot widen, which is
// what makes it usable as an outer bound on whatever a per-command policy
// asks for.
func TestIntersect(t *testing.T) {
	bound := seatbelt.Profile{
		Read:        seatbelt.Subtree("/usr"),
		Write:       seatbelt.Subtree("/private/tmp/project"),
		Exec:        seatbelt.Literal("/bin/sh", "/bin/cat"),
		MachLookup:  seatbelt.MachSet{Names: []string{"com.apple.a", "com.apple.b"}},
		LoopbackTCP: []int{1024},
		Fork:        true,
		Stdio:       true,
	}
	policy := seatbelt.Profile{
		// Everything here is wider than the bound, or outside it entirely.
		Read:        seatbelt.Everything(),
		Write:       seatbelt.Subtree("/private/tmp"),
		Exec:        seatbelt.Literal("/bin/sh", "/bin/rm"),
		MachLookup:  seatbelt.MachSet{All: true},
		LoopbackTCP: []int{1024, 2048},
		Fork:        true,
		Signal:      true,
	}
	bounded, err := bound.Intersect(policy)
	if err != nil {
		t.Fatal(err)
	}
	got := sbpl(t, bounded)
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
		"(allow signal)", // granted by the policy alone
		"(allow mach-lookup)\n",
	} {
		if strings.Contains(got, notWant) {
			t.Errorf("got\n%v\nwant it not to contain %v", got, notWant)
		}
	}
	// Stdio is granted by the bound alone, so the intersection drops it.
	if strings.Contains(got, "/dev/null") {
		t.Errorf("got\n%v\nwant it not to grant the stdio devices", got)
	}
}

// TestIntersectDisjoint verifies that intersecting disjoint path sets grants
// nothing, rather than falling back to either side.
func TestIntersectDisjoint(t *testing.T) {
	a := seatbelt.Profile{Write: seatbelt.Subtree("/private/tmp/a")}
	b := seatbelt.Profile{Write: seatbelt.Subtree("/private/tmp/b")}
	bounded, err := a.Intersect(b)
	if err != nil {
		t.Fatal(err)
	}
	if got := sbpl(t, bounded); strings.Contains(got, "file-write") {
		t.Errorf("got\n%v\nwant no write rule at all", got)
	}
}

// TestBaselineIsDeterministic verifies that the same profile always renders
// identically, so that a rendered profile can be recorded as the statement of
// what a command was allowed to do.
func TestBaselineIsDeterministic(t *testing.T) {
	first, second := sbpl(t, seatbelt.Baseline()), sbpl(t, seatbelt.Baseline())
	if first != second {
		t.Errorf("got\n%v\nand\n%v", first, second)
	}
	// Reading everything is expressed as a subtree of the root, which covers
	// the root itself, so the rule that scoped profiles need is redundant
	// here rather than absent.
	if want := `(subpath "/")`; !strings.Contains(first, want) {
		t.Errorf("got\n%v\nwant it to contain %v", first, want)
	}
}

// TestSymlinkAncestorsPreserved verifies that unresolved symlink spellings
// remain in path-ancestors even when the resolved entry is subsumed, merged,
// or intersected with another spelling of the same path.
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
		Write: seatbelt.Subtree(realDir, filepath.Join(linkA, "sub")),
	}
	got := sbpl(t, p)
	if want := fmt.Sprintf("(path-ancestors %q)", filepath.Join(linkA, "sub")); !strings.Contains(got, want) {
		t.Errorf("subsumed symlink:\n%v\nwant it to contain %v", got, want)
	}

	// Duplicate resolved paths reached via two symlinks preserve both in a
	// deterministic order regardless of input ordering.
	ab := sbpl(t, seatbelt.Profile{Read: seatbelt.Literal(filepath.Join(linkA, "sub"), filepath.Join(linkB, "sub"))})
	ba := sbpl(t, seatbelt.Profile{Read: seatbelt.Literal(filepath.Join(linkB, "sub"), filepath.Join(linkA, "sub"))})
	if ab != ba {
		t.Errorf("order changed SBPL:\n%v\nvs\n%v", ab, ba)
	}
	for _, link := range []string{linkA, linkB} {
		if want := fmt.Sprintf("(path-ancestors %q)", filepath.Join(link, "sub")); !strings.Contains(ab, want) {
			t.Errorf("dual symlinks:\n%v\nwant it to contain %v", ab, want)
		}
	}

	// Intersecting an already-resolved path with a symlinked spelling keeps the
	// symlink traversal grant.
	resolvedOnly := seatbelt.Profile{Write: seatbelt.Subtree(realDir)}
	viaLink := seatbelt.Profile{Write: seatbelt.Subtree(linkA)}
	bounded, err := resolvedOnly.Intersect(viaLink)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("(path-ancestors %q)", linkA); !strings.Contains(sbpl(t, bounded), want) {
		t.Errorf("intersected symlink:\n%v\nwant it to contain %v", sbpl(t, bounded), want)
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
	_, err := (seatbelt.Profile{Read: seatbelt.Literal(link)}).SBPL()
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
