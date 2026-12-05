// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package sbpl_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"cloudeng.io/macos/machutils/seatbelt/sbpl"
)

func TestSignals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		targets []sbpl.SignalTarget
		want    string
	}{
		{"none-args", nil, ""},
		{"SignalNone", []sbpl.SignalTarget{sbpl.SignalNone}, ""},
		{"SignalSelf", []sbpl.SignalTarget{sbpl.SignalSelf}, "(allow signal (target self))\n"},
		{"SignalChildren", []sbpl.SignalTarget{sbpl.SignalChildren}, "(allow signal (target children))\n"},
		{"SignalProcessGroup", []sbpl.SignalTarget{sbpl.SignalProcessGroup}, "(allow signal (target pgrp))\n"},
		{"SignalSameSandbox", []sbpl.SignalTarget{sbpl.SignalSameSandbox}, "(allow signal (target same-sandbox))\n"},
		{"SignalAll", []sbpl.SignalTarget{sbpl.SignalAll}, "(allow signal)\n"},
		{"SignalAll subsumes others", []sbpl.SignalTarget{sbpl.SignalProcessGroup, sbpl.SignalAll}, "(allow signal)\n"},
		{"deterministic multi-target", []sbpl.SignalTarget{sbpl.SignalProcessGroup, sbpl.SignalChildren, sbpl.SignalProcessGroup}, "(allow signal (target children))\n(allow signal (target pgrp))\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := sbpl.Signals(tc.targets...)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
			if err := sbpl.ValidateFragment(got); err != nil {
				t.Errorf("invalid fragment: %v", err)
			}
		})
	}

	if _, err := sbpl.Signals(sbpl.SignalTarget(99)); !errors.Is(err, sbpl.ErrInvalidSignalTarget) {
		t.Errorf("unknown target: got %v, want %v", err, sbpl.ErrInvalidSignalTarget)
	}
	for _, tc := range []struct {
		target sbpl.SignalTarget
		want   string
	}{
		{sbpl.SignalNone, "none"},
		{sbpl.SignalSelf, "self"},
		{sbpl.SignalChildren, "children"},
		{sbpl.SignalProcessGroup, "process-group"},
		{sbpl.SignalSameSandbox, "same-sandbox"},
		{sbpl.SignalAll, "all"},
		{sbpl.SignalTarget(99), "SignalTarget(99)"},
	} {
		if got := tc.target.String(); got != tc.want {
			t.Errorf("SignalTarget(%d).String() = %q, want %q", tc.target, got, tc.want)
		}
	}
}

func TestInvocations(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	realBin := filepath.Join(dir, "real")
	if err := os.WriteFile(realBin, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(realBin)
	if err != nil {
		t.Fatal(err)
	}
	linkBin := filepath.Join(dir, "link")
	if err := os.Symlink(realBin, linkBin); err != nil {
		t.Fatal(err)
	}

	t.Run("fork only", func(t *testing.T) {
		got, err := sbpl.Invocations(true)
		if err != nil {
			t.Fatal(err)
		}
		if got != "(allow process-fork)\n" {
			t.Errorf("got %q", got)
		}
	})

	t.Run("fork and symlinked binary", func(t *testing.T) {
		got, err := sbpl.Invocations(true, linkBin)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			"(allow process-fork)",
			`(path-ancestors "` + resolved + `")`,
			`(path-ancestors "` + filepath.Clean(linkBin) + `")`,
			`(allow process-exec (literal "` + resolved + `"))`,
		} {
			if !strings.Contains(got, want) {
				t.Errorf("missing %q in:\n%s", want, got)
			}
		}
	})

	t.Run("empty invocation refused", func(t *testing.T) {
		if _, err := sbpl.Invocations(false); !errors.Is(err, sbpl.ErrEmptyInvocation) {
			t.Errorf("got %v, want %v", err, sbpl.ErrEmptyInvocation)
		}
	})

	t.Run("invalid exec path refused", func(t *testing.T) {
		if _, err := sbpl.Invocations(true, "relative/bin"); !errors.Is(err, sbpl.ErrPathNotAbsolute) {
			t.Errorf("got %v, want %v", err, sbpl.ErrPathNotAbsolute)
		}
	})
}

func setupSymlinkedDir(t *testing.T) (resolvedDir, linkDir string) {
	t.Helper()
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var err error
	resolvedDir, err = filepath.EvalSymlinks(realDir)
	if err != nil {
		t.Fatal(err)
	}
	linkDir = filepath.Join(dir, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	return resolvedDir, linkDir
}

func TestAllowFilesystemFragments(t *testing.T) {
	t.Parallel()
	resolvedDir, linkDir := setupSymlinkedDir(t)

	readFrag, err := sbpl.AllowRead(sbpl.Subtree(filepath.Join(linkDir, "future"))...)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readFrag, `(subpath "`+filepath.Join(resolvedDir, "future")+`")`) {
		t.Errorf("AllowRead did not resolve symlinked future path:\n%s", readFrag)
	}

	writeFrag, err := sbpl.AllowWrite(sbpl.Literal(filepath.Join(resolvedDir, "out.txt"))...)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(writeFrag, `(allow file-write* (literal "`+filepath.Join(resolvedDir, "out.txt")+`"))`) {
		t.Errorf("AllowWrite mismatch:\n%s", writeFrag)
	}

	// Root "/" never emits (path-ancestors "/"); mixed subtree/literal on same path sorts deterministically.
	rootFrag, err := sbpl.AllowRead(slices.Concat(sbpl.Literal("/"), sbpl.Subtree("/"), sbpl.Subtree("/usr"), sbpl.Literal("/bin"))...)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rootFrag, `(path-ancestors "/")`) {
		t.Errorf("root emitted path-ancestors:\n%s", rootFrag)
	}

	// Non-existent top-level path resolves lexically.
	noRoot, err := sbpl.AllowRead(sbpl.Literal("/nonexistent-sbpl-root-12345/a/b")...)
	if err != nil || !strings.Contains(noRoot, `(literal "/nonexistent-sbpl-root-12345/a/b")`) {
		t.Errorf("nonexistent root: got (%q, %v)", noRoot, err)
	}
}

func TestDenyFilesystemFragments(t *testing.T) {
	t.Parallel()
	resolvedDir, linkDir := setupSymlinkedDir(t)

	denyRead, err := sbpl.DenyRead(sbpl.Subtree(filepath.Join(linkDir, "secret"))...)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`(subpath "` + filepath.Join(resolvedDir, "secret") + `")`,
		`(subpath "` + filepath.Join(filepath.Clean(linkDir), "secret") + `")`,
	} {
		if !strings.Contains(denyRead, want) {
			t.Errorf("DenyRead missing %q:\n%s", want, denyRead)
		}
	}

	denyWrite, err := sbpl.DenyWrite(sbpl.Literal("/private/tmp/ro")...)
	if err != nil || !strings.Contains(denyWrite, `(deny file-write* (literal "/private/tmp/ro"))`) {
		t.Errorf("DenyWrite: got (%q, %v)", denyWrite, err)
	}

	denyExec, err := sbpl.DenyExec(sbpl.Literal("/bin/rm")...)
	if err != nil || !strings.Contains(denyExec, `(deny process-exec (literal "/bin/rm"))`) {
		t.Errorf("DenyExec: got (%q, %v)", denyExec, err)
	}
}

func TestFilesystemFragmentErrors(t *testing.T) {
	t.Parallel()
	_, linkDir := setupSymlinkedDir(t)

	for _, fn := range []func(...sbpl.Path) (string, error){
		sbpl.AllowRead, sbpl.AllowWrite, sbpl.DenyRead, sbpl.DenyWrite, sbpl.DenyExec,
	} {
		if _, err := fn(); !errors.Is(err, sbpl.ErrNoPaths) {
			t.Errorf("empty call: got %v, want %v", err, sbpl.ErrNoPaths)
		}
	}

	badTarget := filepath.Join(filepath.Dir(linkDir), `bad"target`)
	if err := os.WriteFile(badTarget, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	badLink := filepath.Join(filepath.Dir(linkDir), "bad-link")
	if err := os.Symlink(badTarget, badLink); err != nil {
		t.Fatal(err)
	}
	if _, err := sbpl.AllowRead(sbpl.Literal(badLink)...); !errors.Is(err, sbpl.ErrPathNotRepresentable) {
		t.Errorf("symlink to unrepresentable path: got %v, want %v", err, sbpl.ErrPathNotRepresentable)
	}

	loopA := filepath.Join(filepath.Dir(linkDir), "loopA")
	loopB := filepath.Join(filepath.Dir(linkDir), "loopB")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}
	if _, err := sbpl.AllowWrite(sbpl.Literal(loopA)...); err == nil {
		t.Error("expected error for symlink loop")
	}
}

func TestMachAndNetworkFragments(t *testing.T) {
	t.Parallel()
	mach, err := sbpl.MachLookup("com.apple.b", "com.apple.a", "com.apple.a")
	if err != nil {
		t.Fatal(err)
	}
	wantMach := `(allow mach-lookup (global-name "com.apple.a") (global-name "com.apple.b"))` + "\n"
	if mach != wantMach {
		t.Errorf("got %q, want %q", mach, wantMach)
	}
	for _, bad := range [][]string{nil, {""}, {"a b"}, {`a"b`}, {"a\nb"}} {
		if _, err := sbpl.MachLookup(bad...); !errors.Is(err, sbpl.ErrInvalidMachName) {
			t.Errorf("MachLookup(%v): got %v, want %v", bad, err, sbpl.ErrInvalidMachName)
		}
	}

	netFrag, err := sbpl.NetworkOutboundTCP("127.0.0.1:9050", "[::1]:8080", "LOCALHOST:9050")
	if err != nil {
		t.Fatal(err)
	}
	wantNet := "(allow network-outbound (remote tcp \"localhost:8080\"))\n(allow network-outbound (remote tcp \"localhost:9050\"))\n"
	if netFrag != wantNet {
		t.Errorf("got %q, want %q", netFrag, wantNet)
	}
	if _, err := sbpl.NetworkOutboundTCP(); !errors.Is(err, sbpl.ErrUnsupportedEndpoint) {
		t.Errorf("empty NetworkOutboundTCP: got %v, want %v", err, sbpl.ErrUnsupportedEndpoint)
	}
	for _, tc := range []struct {
		ep   string
		want error
	}{
		{"localhost:0", sbpl.ErrInvalidPort},
		{"localhost:65536", sbpl.ErrInvalidPort},
		{"localhost:abc", sbpl.ErrInvalidPort},
		{"10.0.0.1:443", sbpl.ErrUnsupportedEndpoint},
		{"example.com:443", sbpl.ErrUnsupportedEndpoint},
		{"localhost", sbpl.ErrUnsupportedEndpoint},
	} {
		if _, err := sbpl.NetworkOutboundTCP(tc.ep); !errors.Is(err, tc.want) {
			t.Errorf("NetworkOutboundTCP(%q): got %v, want %v", tc.ep, err, tc.want)
		}
	}
}

func TestRegexFileFragments(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		fn   func(...string) (string, error)
		args []string
		want string
	}{
		{
			name: "allow read single",
			fn:   sbpl.AllowReadRegex,
			args: []string{`^/private/var/log/[^/]*\.log$`},
			want: "(allow file-read-metadata (path-ancestors \"/private/var/log\"))\n" +
				`(allow file-read* file-map-executable (regex #"^/private/var/log/[^/]*\.log$"))` + "\n",
		},
		{
			name: "allow write sorted and deduped",
			fn:   sbpl.AllowWriteRegex,
			args: []string{`^/tmp/b$`, `^/tmp/a$`, `^/tmp/b$`},
			want: "(allow file-read-metadata (path-ancestors \"/private/tmp/a\") (path-ancestors \"/private/tmp/b\") (path-ancestors \"/tmp/a\") (path-ancestors \"/tmp/b\"))\n" +
				"(allow file-read-metadata (literal \"/tmp/a\") (literal \"/tmp/b\"))\n" +
				`(allow file-write* (regex #"^/private/tmp/a$") (regex #"^/private/tmp/b$") (regex #"^/tmp/a$") (regex #"^/tmp/b$"))` + "\n",
		},
		{
			name: "deny read with double quote",
			fn:   sbpl.DenyReadRegex,
			args: []string{`^/private/tmp/a"b\.txt$`},
			want: `(deny file-read* file-map-executable (regex "^/private/tmp/a\"b\\.txt$"))` + "\n",
		},
		{
			name: "deny write",
			fn:   sbpl.DenyWriteRegex,
			args: []string{`^/tmp/locked(/.*)?$`},
			want: `(deny file-write* (regex #"^/private/tmp/locked(/.*)?$") (regex #"^/tmp/locked(/.*)?$"))` + "\n",
		},
		{
			name: "allow exec",
			fn:   sbpl.AllowExecRegex,
			args: []string{`^/bin/echo$`},
			want: "(allow file-read-metadata (path-ancestors \"/bin/echo\"))\n" +
				`(allow process-exec (regex #"^/bin/echo$"))` + "\n",
		},
		{
			name: "deny exec",
			fn:   sbpl.DenyExecRegex,
			args: []string{`^/bin/rm$`},
			want: `(deny process-exec (regex #"^/bin/rm$"))` + "\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.fn(tc.args...)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
			if _, err := sbpl.Compose("", got); err != nil {
				t.Errorf("Compose rejected generated fragment %q: %v", got, err)
			}
		})
	}

	for _, fn := range []func(...string) (string, error){
		sbpl.AllowReadRegex, sbpl.AllowWriteRegex, sbpl.AllowExecRegex,
		sbpl.DenyReadRegex, sbpl.DenyWriteRegex, sbpl.DenyExecRegex,
	} {
		for _, bad := range [][]string{nil, {""}, {"["}, {"^/tmp/\n$"}, {"^/tmp/\x00$"}} {
			if _, err := fn(bad...); !errors.Is(err, sbpl.ErrInvalidRegex) {
				t.Errorf("fn(%q): got %v, want %v", bad, err, sbpl.ErrInvalidRegex)
			}
		}
	}

	got, err := sbpl.InvocationsRegex(true, `^/bin/echo$`)
	if err != nil {
		t.Fatalf("InvocationsRegex(true): %v", err)
	}
	want := "(allow process-fork)\n(allow file-read-metadata (path-ancestors \"/bin/echo\"))\n(allow process-exec (regex #\"^/bin/echo$\"))\n"
	if got != want {
		t.Errorf("InvocationsRegex: got %q, want %q", got, want)
	}
	if _, err := sbpl.InvocationsRegex(false); !errors.Is(err, sbpl.ErrEmptyInvocation) {
		t.Errorf("InvocationsRegex(false): got %v, want %v", err, sbpl.ErrEmptyInvocation)
	}
}
