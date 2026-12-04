// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin && cgo

package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"cloudeng.io/macos/machutils/seatbelt/sbpl"
	"cloudeng.io/os/executil"
)

var testBinary string

func TestMain(m *testing.M) {
	tmpDir, err := os.MkdirTemp("", "seatbelt-helper-test")
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	bin, err := executil.GoBuild(context.Background(), filepath.Join(tmpDir, "cloudeng-seatbelt-helper"), ".")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to build the helper: %v\n", err)
		os.RemoveAll(tmpDir)
		os.Exit(1)
	}
	testBinary = bin
	code := m.Run()
	os.RemoveAll(tmpDir)
	os.Exit(code)
}

// runHelper runs the helper with the profile on the descriptor it expects to
// find one on, and the rest as the command to run.
func runHelper(t *testing.T, policy string, args ...string) (string, string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "profile.sb")
	if err := os.WriteFile(path, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	profile, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer profile.Close()

	cmd := exec.Command(testBinary, args...)
	cmd.ExtraFiles = []*os.File{profile}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	return stdout.String(), stderr.String(), runErr
}

// compose builds a profile for execPath out of its loader fragment and the
// fragments supplied, which is the shape every profile the helper is given
// has: the loader first, because the image replacing the process has to reach
// its own first instruction, then what the invocation is allowed to do.
func compose(t *testing.T, execPath string, fragments ...string) string {
	t.Helper()
	loader, err := sbpl.Loader(execPath)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := sbpl.Compose(loader, fragments...)
	if err != nil {
		t.Fatal(err)
	}
	return profile
}

// TestHelper verifies the whole of what the helper is for: a command runs,
// confined by a policy it was given no say in.
func TestHelper(t *testing.T) {
	dir := t.TempDir()
	allowed := filepath.Join(dir, "allowed")
	if err := os.Mkdir(allowed, 0700); err != nil {
		t.Fatal(err)
	}

	// /bin/sh re-execs itself as /bin/bash, so both have to be permitted.
	invocations, err := sbpl.Invocations(true, "/bin/sh", "/bin/bash")
	if err != nil {
		t.Fatal(err)
	}
	write, err := sbpl.AllowWrite(sbpl.Subtree(allowed)...)
	if err != nil {
		t.Fatal(err)
	}
	profile := compose(t, "/bin/sh", invocations, write)

	script := fmt.Sprintf(`: > %v/w && echo wrote-inside; : > %v/w 2>/dev/null || echo blocked-outside`,
		allowed, dir)
	stdout, stderr, err := runHelper(t, profile, "/bin/sh", "-c", script)
	if err != nil {
		t.Fatalf("%v (stderr: %s)", err, stderr)
	}
	for _, want := range []string{"wrote-inside", "blocked-outside"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("got %q, want it to contain %q (stderr: %s)", stdout, want, stderr)
		}
	}
}

// TestHelperRefusals verifies that the helper fails rather than running
// anything when it cannot confine it. Running the command unconfined because
// the policy did not arrive is the one outcome that must not happen.
func TestHelperRefusals(t *testing.T) {
	// A profile that compiles and grants almost nothing, so that each case
	// below fails for the reason it names and not for want of a policy.
	runtime, err := sbpl.ProcessRuntime()
	if err != nil {
		t.Fatal(err)
	}
	valid, err := sbpl.Compose("", runtime)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		sbpl string
		args []string
		want string
	}{
		{"an empty profile", "", []string{"/bin/sh", "-c", "echo ran"}, "is empty"},
		{"an unparseable profile", "(this is not a profile", []string{"/bin/sh", "-c", "echo ran"}, "failed to apply"},
		{"no command", valid, nil, "usage:"},
		{"a command that is not an absolute path", valid, []string{"sh", "-c", "echo ran"}, "must be an absolute path"},
		{"a -path that is not absolute", valid, []string{"-path=sh", "sh", "-c", "echo ran"}, "must be an absolute path"},
		{"a negative profile descriptor", valid, []string{"-profile-fd=-1", "/bin/sh", "-c", "echo ran"}, "invalid profile descriptor"},
		{"an unopened profile descriptor", valid, []string{"-profile-fd=999999", "/bin/sh", "-c", "echo ran"}, "reading the profile"},
	} {
		stdout, stderr, err := runHelper(t, tc.sbpl, tc.args...)
		if err == nil {
			t.Errorf("%v: the helper succeeded, printing %q", tc.name, stdout)
			continue
		}
		if strings.Contains(stdout, "ran") {
			t.Errorf("%v: the command ran: %q", tc.name, stdout)
		}
		if !strings.Contains(stderr, tc.want) {
			t.Errorf("%v: got stderr %q, want it to contain %q", tc.name, stderr, tc.want)
		}
	}
}

// TestHelperProfileFD verifies that the descriptor the profile arrives on can
// be named, which is what lets a caller pass descriptors of its own. With it
// fixed at 3 the caller's first ExtraFiles entry was read as the profile.
func TestHelperProfileFD(t *testing.T) {
	// The loader fragment for /bin/echo already permits executing it, so
	// nothing else is needed here.
	policy := compose(t, "/bin/echo")
	path := filepath.Join(t.TempDir(), "profile.sb")
	if err := os.WriteFile(path, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	profile, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer profile.Close()

	// A descriptor of the caller's own first, so the profile lands on 4.
	theirs, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer theirs.Close()

	cmd := exec.Command(testBinary, "-profile-fd=4", "/bin/echo", "ran-on-fd-4")
	cmd.ExtraFiles = []*os.File{theirs, profile}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%v (stderr: %s)", err, stderr.String())
	}
	if got, want := strings.TrimSpace(stdout.String()), "ran-on-fd-4"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestHelperPreservesArgv0 verifies that -path lets the command keep the
// argv[0] its caller chose. os/exec sets it to the name as written rather
// than to the resolved path, so a helper that took the program from argv[0]
// would change what every command sees as its own name.
func TestHelperPreservesArgv0(t *testing.T) {
	// The loader fragment permits executing /bin/sh and nothing else, so the
	// re-exec as /bin/bash has to be named.
	invocations, err := sbpl.Invocations(false, "/bin/bash")
	if err != nil {
		t.Fatal(err)
	}
	profile := compose(t, "/bin/sh", invocations)
	stdout, stderr, runErr := runHelper(t, profile, "-path=/bin/sh", "--", "my-chosen-name", "-c", "echo $0")
	if runErr != nil {
		t.Fatalf("%v (stderr: %s)", runErr, stderr)
	}
	if got, want := strings.TrimSpace(stdout), "my-chosen-name"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestHelperWithoutAProfile verifies that the helper refuses to run anything
// when nothing was passed on the descriptor at all, rather than treating the
// absence of a policy as permission to proceed.
func TestHelperWithoutAProfile(t *testing.T) {
	cmd := exec.Command(testBinary, "/bin/sh", "-c", "echo ran")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Errorf("the helper succeeded with no profile, printing %q", stdout.String())
	}
	if got := stdout.String(); strings.Contains(got, "ran") {
		t.Errorf("the command ran: %q", got)
	}
	if got, want := stderr.String(), "fd 3"; !strings.Contains(got, want) {
		t.Errorf("got stderr %q, want it to name the descriptor it expected", got)
	}
}
