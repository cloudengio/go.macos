// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin && cgo

package seatbelt_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"cloudeng.io/macos/machutils/seatbelt"
	"cloudeng.io/os/executil"
)

// testBinary applies a profile to itself and attempts one operation. Every
// case needs a process of its own because a profile cannot be applied twice,
// so the tests here are all of its output.
var testBinary string

func TestMain(m *testing.M) {
	tmpDir, err := os.MkdirTemp("", "seatbelt-test")
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	bin, err := executil.GoBuild(context.Background(), filepath.Join(tmpDir, "seatbelt-test-bin"), "./testdata")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to build the test binary: %v\n", err)
		os.RemoveAll(tmpDir)
		os.Exit(1)
	}
	testBinary = bin
	code := m.Run()
	os.RemoveAll(tmpDir)
	os.Exit(code)
}

// profileFile renders p and writes it where the test binary can read it. The
// profile is written to a file rather than passed as an argument so that it
// does not appear in the process arguments of a confined process.
func profileFile(t *testing.T, p seatbelt.Profile) string {
	t.Helper()
	sbpl, err := p.SBPL()
	if err != nil {
		t.Fatalf("rendering the profile: %v", err)
	}
	path := filepath.Join(t.TempDir(), "profile.sb")
	if err := os.WriteFile(path, []byte(sbpl), 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("profile:\n%v", sbpl)
	return path
}

func run(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	cmd := exec.Command(testBinary, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return strings.TrimSpace(stdout.String()), stderr.String(), err
}

// outcome runs one operation under the profile and returns what the kernel
// made of it: "ok", or the name of the errno it failed with.
func outcome(t *testing.T, profile string, args ...string) string {
	t.Helper()
	stdout, stderr, err := run(t, append([]string{"-profile", profile}, args...)...)
	if err != nil {
		t.Fatalf("%v: %v (stderr: %s)", args, err, stderr)
	}
	return stdout
}

// inProcess returns a profile that a running process can apply to itself
// without disturbing what it is already doing. It is far more permissive than
// a profile for a command would be, so that each test narrows only the one
// dimension it is about; it is not a model to copy.
func inProcess() seatbelt.Profile {
	return seatbelt.Profile{
		Read:         seatbelt.Everything(),
		MachLookup:   seatbelt.MachSet{All: true},
		Fork:         true,
		Signal:       seatbelt.AllSignals,
		ProcessInfo:  true,
		SysctlRead:   true,
		POSIXShmRead: true,
		Stdio:        true,
	}
}

// unusedPort returns a port on the loopback interface that nothing is
// listening on, so that a connection to it reports ECONNREFUSED when the
// policy permits it and EPERM when it does not.
func unusedPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("expected *net.TCPAddr, got %T", listener.Addr())
	}
	port := tcpAddr.Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

// TestWriteConfinement verifies that writes are confined to the subtree the
// profile names, which is the whole point of a per-invocation policy: the
// command may write where it was asked to and nowhere else.
func TestWriteConfinement(t *testing.T) {
	dir := t.TempDir()
	allowed := filepath.Join(dir, "allowed")
	if err := os.Mkdir(allowed, 0700); err != nil {
		t.Fatal(err)
	}

	p := inProcess()
	p.Write.Allow = seatbelt.Subtree(allowed)
	profile := profileFile(t, p)

	for _, tc := range []struct {
		name string
		path string
		want string
	}{
		{"inside the writable subtree", filepath.Join(allowed, "f"), "ok"},
		{"in its parent", filepath.Join(dir, "f"), "EPERM"},
		{"somewhere else entirely", filepath.Join(t.TempDir(), "seatbelt-test-f"), "EPERM"},
	} {
		if got := outcome(t, profile, "-write", tc.path); got != tc.want {
			t.Errorf("%v: writing %v: got %v, want %v", tc.name, tc.path, got, tc.want)
		}
	}
}

// TestReadConfinement verifies the same for reads. A profile this tight can
// only be applied by a process that is already running: the loader of a new
// image needs more, which is why Baseline reads everything.
func TestReadConfinement(t *testing.T) {
	dir := t.TempDir()
	readable := filepath.Join(dir, "readable")
	if err := os.WriteFile(readable, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	unreadable := filepath.Join(dir, "unreadable")
	if err := os.WriteFile(unreadable, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}

	p := inProcess()
	p.Read.Allow = seatbelt.Literal(readable)
	profile := profileFile(t, p)

	for _, tc := range []struct {
		path string
		want string
	}{
		{readable, "ok"},
		{unreadable, "EPERM"},
		{"/etc/hosts", "EPERM"},
	} {
		if got := outcome(t, profile, "-read", tc.path); got != tc.want {
			t.Errorf("reading %v: got %v, want %v", tc.path, got, tc.want)
		}
	}
}

// TestExclusions verifies that a path withheld from a grant is in fact
// refused, and that the rest of the grant survives. This rests entirely on
// SBPL rules being last-match-wins, which is asserted nowhere else: if a
// release were to change it, every exclusion would silently become a grant,
// so this is the test that would catch it.
func TestExclusions(t *testing.T) {
	dir := t.TempDir()
	secrets := filepath.Join(dir, "secrets")
	if err := os.Mkdir(secrets, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(dir, "readable"),
		filepath.Join(dir, "credentials"),
		filepath.Join(secrets, "key"),
	} {
		if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	p := inProcess()
	p.Read = seatbelt.Access{
		Allow: seatbelt.Subtree(dir),
		Deny: append(
			seatbelt.Literal(filepath.Join(dir, "credentials")),
			seatbelt.Subtree(secrets)...),
	}
	p.Write = seatbelt.Access{
		Allow: seatbelt.Subtree(dir),
		Deny:  seatbelt.Subtree(secrets),
	}
	profile := profileFile(t, p)

	for _, tc := range []struct {
		name string
		op   string
		path string
		want string
	}{
		{"a readable path in the granted tree", "-read", filepath.Join(dir, "readable"), "ok"},
		{"a file withheld by a literal exclusion", "-read", filepath.Join(dir, "credentials"), "EPERM"},
		{"a file withheld by a subtree exclusion", "-read", filepath.Join(secrets, "key"), "EPERM"},
		{"a write in the granted tree", "-write", filepath.Join(dir, "new"), "ok"},
		{"a write withheld by an exclusion", "-write", filepath.Join(secrets, "new"), "EPERM"},
		// The exclusion names reads only, so the write is still granted. An
		// exclusion narrows the dimension it names and no other.
		{"a write to a path excluded only from reading", "-write", filepath.Join(dir, "credentials"), "ok"},
	} {
		if got := outcome(t, profile, tc.op, tc.path); got != tc.want {
			t.Errorf("%v: %v %v: got %v, want %v", tc.name, tc.op, tc.path, got, tc.want)
		}
	}
}

// TestLoopbackPort verifies that a profile can permit connections to one port
// on the loopback interface and no other, which is what confines a process to
// a proxy whose port is only known at launch time. ECONNREFUSED is the
// permitted outcome: the policy allowed the attempt and nothing was listening.
func TestLoopbackPort(t *testing.T) {
	allowed, denied := unusedPort(t), unusedPort(t)
	if allowed == denied {
		t.Fatalf("got the same port twice: %v", allowed)
	}

	p := inProcess()
	p.Outbound = seatbelt.Loopback(allowed)
	profile := profileFile(t, p)

	if got, want := outcome(t, profile, "-connect", fmt.Sprintf("127.0.0.1:%v", allowed)), "ECONNREFUSED"; got != want {
		t.Errorf("connecting to the permitted port: got %v, want %v", got, want)
	}
	if got, want := outcome(t, profile, "-connect", fmt.Sprintf("127.0.0.1:%v", denied)), "EPERM"; got != want {
		t.Errorf("connecting to any other port: got %v, want %v", got, want)
	}
}

// TestNameResolutionDenied records that a profile which denies the network
// denies name resolution with it, even though resolution is not itself a
// network operation the profile mentions. A process confined to a proxy
// cannot resolve the name it wants to reach and has to leave that to the
// proxy.
func TestNameResolutionDenied(t *testing.T) {
	p := inProcess()
	p.Outbound = seatbelt.Loopback(unusedPort(t))
	profile := profileFile(t, p)

	if got := outcome(t, profile, "-resolve", "example.com"); got == "ok" {
		t.Errorf("name resolution succeeded under a profile that denies the network")
	}
}

// TestApplyIsOneShot verifies that a process which has applied a profile
// cannot apply another. This is the property the whole design rests on: a
// policy cannot be tightened from inside the sandbox, so one has to be
// composed before the process starts.
func TestApplyIsOneShot(t *testing.T) {
	first := profileFile(t, inProcess())
	second := inProcess()
	second.Write.Allow = seatbelt.Subtree(t.TempDir())
	if got, want := outcome(t, first, "-apply-again", profileFile(t, second)), "EPERM"; got != want {
		t.Errorf("applying a second profile: got %v, want %v", got, want)
	}
}

// TestCheck verifies that the kernel can be asked whether an operation is
// permitted without attempting it, for the cases where its answer can be
// relied upon: reads, and operations that take no path.
func TestCheck(t *testing.T) {
	dir := t.TempDir()
	readable := filepath.Join(dir, "readable")
	if err := os.WriteFile(readable, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}

	p := inProcess()
	p.Read.Allow = seatbelt.Subtree(dir)
	profile := profileFile(t, p)

	for _, tc := range []struct {
		name  string
		check string
		want  string
	}{
		{"a readable path", "file-read-data:" + readable, "ok"},
		{"a path outside the readable subtree", "file-read-data:/etc/hosts", "ok-denied"},
		// The policy permits reads of the whole subtree, but the path does
		// not exist, and a check of one is answered as a denial regardless.
		{"a readable path that does not exist", "file-read-data:" + filepath.Join(dir, "new"), "ok-denied"},
	} {
		want := tc.want
		if want == "ok-denied" {
			want = "EPERM"
		}
		if got := outcome(t, profile, "-check", tc.check); got != want {
			t.Errorf("%v: %v: got %v, want %v", tc.name, tc.check, got, want)
		}
	}
}

// TestCheckIsUnreliable records the cases where Check cannot be trusted under
// a deny-default profile: a write to a path the policy does not cover, and an
// outbound connection, are both reported as permitted and then refused. The
// test exists so that the divergence is noticed if a release changes it, since
// the documentation on Check turns on this being so.
func TestCheckIsUnreliable(t *testing.T) {
	dir := t.TempDir()
	allowed := filepath.Join(dir, "allowed")
	if err := os.Mkdir(allowed, 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(dir, "outside")
	if err := os.WriteFile(outside, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}

	p := inProcess()
	p.Write.Allow = seatbelt.Subtree(allowed)
	profile := profileFile(t, p)

	if got, want := outcome(t, profile, "-write", outside), "EPERM"; got != want {
		t.Fatalf("writing outside the writable subtree: got %v, want %v", got, want)
	}
	if got, want := outcome(t, profile, "-check", "file-write-data:"+outside), "ok"; got != want {
		t.Errorf("checking the same write: got %v, want %v. Check may now be "+
			"reliable for writes, in which case its documentation and that of "+
			"this test are out of date", got, want)
	}

	// The profile grants no loopback port, so nothing outbound is permitted,
	// and a connection attempt confirms it.
	port := unusedPort(t)
	if got, want := outcome(t, profile, "-connect", fmt.Sprintf("127.0.0.1:%v", port)), "EPERM"; got != want {
		t.Fatalf("connecting under a profile granting no network: got %v, want %v", got, want)
	}
	if got, want := outcome(t, profile, "-check", "network-outbound:"), "ok"; got != want {
		t.Errorf("checking an outbound connection: got %v, want %v. See above", got, want)
	}
}

// TestExec runs a command under a profile, which is the case the whole package
// is for: the policy is applied by the process that is about to become the
// command, because afterwards it cannot be.
func TestExec(t *testing.T) {
	dir := t.TempDir()
	allowed := filepath.Join(dir, "allowed")
	if err := os.Mkdir(allowed, 0700); err != nil {
		t.Fatal(err)
	}
	// The shell writes with a redirection rather than by running touch, so
	// that what is tested is the write policy and not the exec policy.
	script := fmt.Sprintf(`: > %v/w && echo wrote-inside; : > %v/w 2>/dev/null || echo blocked-outside`,
		allowed, dir)

	grants := seatbelt.Profile{
		// /bin/sh re-execs itself as /bin/bash, so a set naming only the
		// command asked for is not enough. Nothing about the failure says so,
		// which is what the subtest below records.
		Exec:  allowFiles("/bin/sh", "/bin/bash"),
		Write: allow(allowed),
		Fork:  true,
		Stdio: true,
	}
	p, err := seatbelt.Composition{Base: seatbelt.Baseline(), Grants: []seatbelt.Profile{grants}}.Profile()
	if err != nil {
		t.Fatal(err)
	}

	stdout, stderr, err := run(t, "-profile", profileFile(t, p), "-exec", "/bin/sh", "-c", script)
	if err != nil {
		t.Fatalf("%v (stderr: %s)", err, stderr)
	}
	for _, want := range []string{"wrote-inside", "blocked-outside"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("got %q, want it to contain %q (stderr: %s)", stdout, want, stderr)
		}
	}

	t.Run("without the shell's own re-exec permitted", func(t *testing.T) {
		grants.Exec.Allow = seatbelt.Literal("/bin/sh")
		p, err := seatbelt.Composition{Base: seatbelt.Baseline(), Grants: []seatbelt.Profile{grants}}.Profile()
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := run(t, "-profile", profileFile(t, p), "-exec", "/bin/sh", "-c", script)
		if err == nil {
			t.Errorf("expected /bin/sh without /bin/bash exec permission to fail")
		}
		if strings.Contains(stdout, "wrote-inside") {
			t.Errorf("the command ran: got %q, want it not to have run", stdout)
		}
		if !strings.Contains(stderr, "/bin/bash") {
			t.Errorf("got stderr %q, want it to name the binary that could not be executed", stderr)
		}
	})
}

// TestExecUnderScopedReads runs a command under a profile whose reads are
// scoped by path rather than granting the whole filesystem, which is what a
// profile for a real command needs to do and what Baseline does not yet do.
//
// It is also the case that fails in the least helpful way. A profile that
// looks complete but does not permit reading the root directory aborts the
// command during exec, producing no output at all: the write below never
// happens and nothing reports why. See Profile.writeFilesystem.
func TestExecUnderScopedReads(t *testing.T) {
	dir := t.TempDir()
	allowed := filepath.Join(dir, "allowed")
	if err := os.Mkdir(allowed, 0700); err != nil {
		t.Fatal(err)
	}

	p := seatbelt.Profile{
		Read: allow(
			// What the loader and the shell need, and nothing else: no /etc,
			// no home directory, no /Applications.
			"/usr/lib", "/usr/share", "/System", "/bin", "/dev",
			"/private/var/db", allowed),
		Write:        allow(allowed),
		Exec:         allowFiles("/bin/sh", "/bin/bash"),
		MachLookup:   seatbelt.MachSet{All: true},
		Fork:         true,
		Signal:       seatbelt.AllSignals,
		ProcessInfo:  true,
		SysctlRead:   true,
		POSIXShmRead: true,
		Stdio:        true,
	}
	script := fmt.Sprintf(`: > %v/w && echo wrote-inside; cat /etc/hosts >/dev/null 2>&1 || echo no-etc`, allowed)

	stdout, stderr, err := run(t, "-profile", profileFile(t, p), "-exec", "/bin/sh", "-c", script)
	if err != nil {
		t.Fatalf("%v (stderr: %s)", err, stderr)
	}
	for _, want := range []string{"wrote-inside", "no-etc"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("got %q, want it to contain %q (stderr: %s)", stdout, want, stderr)
		}
	}
}

// TestExecDeniedEntirely verifies that a profile granting no exec at all stops
// a command from running, which is what an agent's own profile should do: with
// process-exec denied there is no command line for it to run anything through,
// and so nothing to pattern match.
func TestExecDeniedEntirely(t *testing.T) {
	p := seatbelt.Baseline()
	if _, stderr, err := run(t, "-profile", profileFile(t, p), "-exec", "/bin/sh", "-c", "echo ran"); err == nil {
		t.Errorf("the command ran under a profile granting no exec (stderr: %s)", stderr)
	}
}

// TestValidation verifies preflight validation errors in Apply and Check before
// reaching libsandbox.
func TestValidation(t *testing.T) {
	if err := seatbelt.Apply("(version 1)\x00(deny default)"); !errors.Is(err, seatbelt.ErrApplyFailed) {
		t.Errorf("Apply with NUL byte: got %v, want %v", err, seatbelt.ErrApplyFailed)
	}
	for _, pid := range []int{-1, math.MaxInt32 + 1} {
		if _, err := seatbelt.Check(pid, seatbelt.OpSysctlRead, ""); !errors.Is(err, seatbelt.ErrCheckFailed) {
			t.Errorf("Check with pid %v: got %v, want %v", pid, err, seatbelt.ErrCheckFailed)
		}
	}
	if _, err := seatbelt.Check(0, seatbelt.Operation("sysctl-read\x00"), ""); !errors.Is(err, seatbelt.ErrCheckFailed) {
		t.Errorf("Check with NUL op: got %v, want %v", err, seatbelt.ErrCheckFailed)
	}
}

// signalOutcome runs one signal attempt under the profile, with the helper in
// a process group of its own so that its parent is outside that group and the
// two can be told apart.
func signalOutcome(t *testing.T, profile, target string) string {
	t.Helper()
	cmd := exec.Command(testBinary, "-profile", profile, "-signal", target)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("signalling %v: %v (stderr: %s)", target, err, stderr.String())
	}
	return strings.TrimSpace(stdout.String())
}

// TestSignalConfinement records what each value of Signals is measured to
// permit, which is the whole reason the type has three values and not two.
//
// The first row is the one worth keeping: a profile granting no signals at all
// still permits a process to signal itself, because the kernel does not gate
// that, and no filter withholds it. It is why Signals documents self as
// permitted throughout, and why the policy package maps both none and self to
// no rule.
func TestSignalConfinement(t *testing.T) {
	for _, tc := range []struct {
		signals               seatbelt.Signals
		self, group, outsider string
	}{
		{seatbelt.NoSignals, "ok", "EPERM", "EPERM"},
		{seatbelt.GroupSignals, "ok", "ok", "EPERM"},
		{seatbelt.AllSignals, "ok", "ok", "ok"},
	} {
		t.Run(tc.signals.String(), func(t *testing.T) {
			p := inProcess()
			p.Signal = tc.signals
			// The group case starts a child of its own in this process group.
			p.Exec = seatbelt.Access{Allow: seatbelt.Literal("/bin/sleep")}
			profile := profileFile(t, p)

			for _, target := range []struct{ name, want string }{
				{"self", tc.self},
				{"group", tc.group},
				{"outsider", tc.outsider},
			} {
				if got := signalOutcome(t, profile, target.name); got != target.want {
					t.Errorf("signalling %v under %v: got %v, want %v",
						target.name, tc.signals, got, target.want)
				}
			}
		})
	}
}

// TestSignalGroupIsNotChildren records the distinction GroupSignals rests on:
// (target pgrp) is a process-group filter and not a descendant filter, so a
// child the confined process puts in a new process group of its own is outside
// what it may signal. SBPL can express the descendant form as
// (target children), which Signals deliberately does not model.
func TestSignalGroupIsNotChildren(t *testing.T) {
	p := inProcess()
	p.Signal = seatbelt.GroupSignals
	p.Exec = seatbelt.Access{Allow: seatbelt.Literal("/bin/sleep")}
	profile := profileFile(t, p)

	if got, want := signalOutcome(t, profile, "group"), "ok"; got != want {
		t.Errorf("a child in the same process group: got %v, want %v", got, want)
	}
	if got, want := signalOutcome(t, profile, "newgroup"), "EPERM"; got != want {
		t.Errorf("a child in a new process group: got %v, want %v", got, want)
	}
}
