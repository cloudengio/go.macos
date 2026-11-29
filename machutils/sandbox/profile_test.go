// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package sandbox_test

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"cloudeng.io/macos/machutils/sandbox"
)

// sbpl renders p, failing the test if it cannot be rendered.
func sbpl(t *testing.T, p sandbox.Profile) string {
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
	p := sandbox.Profile{
		Read:        sandbox.Subtree("/usr/lib"),
		Write:       sandbox.Subtree("/private/tmp/out"),
		Exec:        sandbox.Literal("/bin/sh"),
		MachLookup:  sandbox.MachSet{Names: []string{"com.apple.b", "com.apple.a", "com.apple.a"}},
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

// TestSBPLDeniesByDefault verifies that the zero profile grants nothing, so
// that a field left unset is a denial rather than an omission.
func TestSBPLDeniesByDefault(t *testing.T) {
	got := sbpl(t, sandbox.Profile{})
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
	got := sbpl(t, sandbox.Profile{Read: sandbox.Subtree("/tmp/./x/..")})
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
		profile sandbox.Profile
		want    error
	}{
		{"a relative path", sandbox.Profile{Read: sandbox.Subtree("usr/lib")}, sandbox.ErrPathNotAbsolute},
		{"a quoted path", sandbox.Profile{Write: sandbox.Subtree(`/tmp/a"b`)}, sandbox.ErrPathNotRepresentable},
		{"an escaped path", sandbox.Profile{Exec: sandbox.Literal(`/tmp/a\b`)}, sandbox.ErrPathNotRepresentable},
		{"a port of zero", sandbox.Profile{LoopbackTCP: []int{0}}, sandbox.ErrInvalidPort},
		{"a port out of range", sandbox.Profile{LoopbackTCP: []int{65536}}, sandbox.ErrInvalidPort},
		{"a mach name with a space", sandbox.Profile{MachLookup: sandbox.MachSet{Names: []string{"a b"}}}, sandbox.ErrInvalidMachName},
		{"an empty mach name", sandbox.Profile{MachLookup: sandbox.MachSet{Names: []string{""}}}, sandbox.ErrInvalidMachName},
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
	a := sandbox.Profile{
		Read:        sandbox.Subtree("/usr/lib"),
		Write:       sandbox.Subtree("/private/tmp/a"),
		MachLookup:  sandbox.MachSet{Names: []string{"com.apple.a"}},
		LoopbackTCP: []int{1024},
		Fork:        true,
	}
	b := sandbox.Profile{
		Read:        sandbox.Subtree("/usr/share"),
		Write:       sandbox.Subtree("/private/tmp/b"),
		MachLookup:  sandbox.MachSet{Names: []string{"com.apple.b"}},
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
	outer := sandbox.Profile{Read: sandbox.Subtree("/usr")}
	inner := sandbox.Profile{Read: sandbox.Subtree("/usr/lib")}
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
	bound := sandbox.Profile{
		Read:        sandbox.Subtree("/usr"),
		Write:       sandbox.Subtree("/private/tmp/project"),
		Exec:        sandbox.Literal("/bin/sh", "/bin/cat"),
		MachLookup:  sandbox.MachSet{Names: []string{"com.apple.a", "com.apple.b"}},
		LoopbackTCP: []int{1024},
		Fork:        true,
		Stdio:       true,
	}
	policy := sandbox.Profile{
		// Everything here is wider than the bound, or outside it entirely.
		Read:        sandbox.Everything(),
		Write:       sandbox.Subtree("/private/tmp"),
		Exec:        sandbox.Literal("/bin/sh", "/bin/rm"),
		MachLookup:  sandbox.MachSet{All: true},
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
	a := sandbox.Profile{Write: sandbox.Subtree("/private/tmp/a")}
	b := sandbox.Profile{Write: sandbox.Subtree("/private/tmp/b")}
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
	first, second := sbpl(t, sandbox.Baseline()), sbpl(t, sandbox.Baseline())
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
