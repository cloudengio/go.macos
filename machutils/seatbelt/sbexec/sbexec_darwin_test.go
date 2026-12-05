// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin && cgo

package sbexec_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"cloudeng.io/macos/machutils/seatbelt/sbexec"
	"cloudeng.io/macos/machutils/seatbelt/sbpl"
)

// There is no TestMain. The test binary imports the package, which is the
// whole of what a program using it has to do, and that is what makes the test
// binary able to confine its own children.

// writable is a directory the test profiles permit writing to, so that a test
// can tell a profile being in force from a command failing for other reasons.
func writable(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

// testBinaries are the commands these tests run. They are named individually
// because [sbpl.Invocations] takes literal paths: SBPL can express
// process-exec over a subtree, and sbpl cannot yet emit it.
var testBinaries = []string{
	// /bin/sh re-execs itself as /bin/bash, so naming only the command asked
	// for aborts it during exec with nothing to say why.
	"/bin/sh", "/bin/bash", "/bin/cat", "/bin/echo", "/bin/sleep",
}

// testProfile returns a profile permissive enough to run the few binaries
// these tests use, writing only under dir.
//
// The reads are what running a shell under a deny-default profile was measured
// to need beyond [sbpl.Loader]. None is guessable and none stops the shell
// from running, which is the reason to name them here: each arrives as a
// warning on stderr, and a warning on stderr is enough to fail a test that
// compares a command's output.
//
//	/private/var/select is where /bin/sh looks up which shell it is to become.
//	It is granted as a subtree because the entry there is a symbolic link and
//	the link's own node has to be readable, which a rule naming the resolved
//	path - /bin/bash - does not cover.
//
//	/bin and /usr/bin are read so that the shell can find a command on PATH.
//	Exec permits running them; it does not permit the stat that locates them,
//	and without it the shell reports "command not found".
//
//	The working directory and dir are read so that getcwd works. Write access
//	to dir is not enough: getcwd reads the directories it walks.
//
//	/dev/fd is read so that a command can reach an inherited descriptor by
//	path, which is what TestCallerExtraFilesKeepTheirNumbers has it do.
func testProfile(t *testing.T, dir string) string {
	t.Helper()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// The loader fragment is for /bin/sh because most of these tests run one,
	// but it is not what makes the others runnable: it grants the data read of
	// the root directory that any confined exec needs, and the reads below
	// cover the other binaries' own images.
	loader, err := sbpl.Loader("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	invocations, err := sbpl.Invocations(true, testBinaries...)
	if err != nil {
		t.Fatal(err)
	}
	read, err := sbpl.AllowRead(sbpl.Subtree(
		"/private/var/select", "/bin", "/usr/bin", "/dev/fd", cwd, dir)...)
	if err != nil {
		t.Fatal(err)
	}
	write, err := sbpl.AllowWrite(sbpl.Subtree(dir)...)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := sbpl.Compose(loader, invocations, read, write)
	if err != nil {
		t.Fatal(err)
	}
	return profile
}

// command returns a Cmd with an absolute path, which is what a profile can be
// written about. exec.Command resolves through PATH, which these tests do not
// want to depend on.
func command(path string, args ...string) *exec.Cmd {
	return exec.Command(path, args...) //nolint:gosec // the paths are literals in the tests
}

// TestExecCmdSurfaceSurvives is the point of the package: a confined Cmd still
// behaves like a Cmd. Each check is one thing os/exec promises.
func TestExecCmdSurfaceSurvives(t *testing.T) {
	checks := map[string]func(*testing.T, string, string){
		"stdout and stderr and the exit code":     checkExitStatus,
		"stdin from a reader":                     checkStdin,
		"Output after Confine":                    checkOutput,
		"StdoutPipe with Start and Wait":          checkStdoutPipe,
		"Dir and Env":                             checkDirAndEnv,
		"ProcessState reports the command itself": checkProcessState,
		"CommandContext cancels it":               checkCommandContext,
	}
	dir := writable(t)
	profile := testProfile(t, dir)
	for what, check := range checks {
		t.Run(what, func(t *testing.T) {
			check(t, dir, profile)
		})
	}
}

func checkExitStatus(t *testing.T, _, profile string) {
	cmd := command("/bin/sh", "-c", "echo out; echo err >&2; exit 7")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := sbexec.Run(profile, cmd)
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("got %v, want an ExitError", err)
	}
	if got, want := exit.ExitCode(), 7; got != want {
		t.Errorf("exit code: got %v, want %v", got, want)
	}
	if got, want := strings.TrimSpace(out.String()), "out"; got != want {
		t.Errorf("stdout: got %q, want %q", got, want)
	}
	if got, want := strings.TrimSpace(errb.String()), "err"; got != want {
		t.Errorf("stderr: got %q, want %q", got, want)
	}
}

func checkStdin(t *testing.T, _, profile string) {
	cmd := command("/bin/cat")
	cmd.Stdin = strings.NewReader("piped in")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := sbexec.Run(profile, cmd); err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), "piped in"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// checkOutput is the reason Confine is exported: a caller is not limited to
// Run and Start.
func checkOutput(t *testing.T, _, profile string) {
	cmd := command("/bin/echo", "from Output")
	if err := sbexec.Confine(profile, cmd); err != nil {
		t.Fatal(err)
	}
	defer cmd.ExtraFiles[len(cmd.ExtraFiles)-1].Close()
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(string(out)), "from Output"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func checkStdoutPipe(t *testing.T, _, profile string) {
	cmd := command("/bin/sh", "-c", "echo streamed")
	if err := sbexec.Confine(profile, cmd); err != nil {
		t.Fatal(err)
	}
	defer cmd.ExtraFiles[len(cmd.ExtraFiles)-1].Close()
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, _ := pipe.Read(buf)
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(string(buf[:n])), "streamed"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// checkDirAndEnv also covers the one thing Confine adds to Env: a caller that
// replaces the environment wholesale still gets a confined command, as long as
// it does so before confining.
func checkDirAndEnv(t *testing.T, dir, profile string) {
	cmd := command("/bin/sh", "-c", "pwd; echo $MARKER")
	cmd.Dir = dir
	cmd.Env = []string{"MARKER=env reached it", "PATH=/usr/bin:/bin"}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := sbexec.Run(profile, cmd); err != nil {
		t.Fatalf("%v: %v", err, out.String())
	}
	want := dir + "\nenv reached it\n"
	if out.String() != want {
		t.Errorf("got %q, want %q", out.String(), want)
	}
}

func checkProcessState(t *testing.T, _, profile string) {
	cmd := command("/bin/sleep", "30")
	if err := sbexec.Start(profile, cmd); err != nil {
		t.Fatal(err)
	}
	// Init has exec'd by now, so the process signalled is the command and not
	// a supervisor of it.
	time.Sleep(200 * time.Millisecond)
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if got, want := cmd.ProcessState.String(), "signal: killed"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func checkCommandContext(t *testing.T, _, profile string) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sleep", "30")
	start := time.Now()
	_ = sbexec.Run(profile, cmd)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("the context did not cancel it: %v elapsed", elapsed)
	}
}

// TestProfileIsInForce checks the obvious thing, which no amount of os/exec
// fidelity substitutes for.
func TestProfileIsInForce(t *testing.T) {
	dir := writable(t)
	profile := testProfile(t, dir)
	// Outside the one subtree the profile permits writing to, and removed with
	// the enclosing temporary directory either way.
	denied := filepath.Join(writable(t), "outside-the-profile")

	cmd := command("/bin/sh", "-c", "echo permitted > "+filepath.Join(dir, "allowed"))
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := sbexec.Run(profile, cmd); err != nil {
		t.Errorf("a write the profile permits: %v: %v", err, out.String())
	}

	out.Reset()
	cmd = command("/bin/sh", "-c", "echo denied > "+denied)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := sbexec.Run(profile, cmd); err == nil {
		t.Errorf("a write the profile does not permit succeeded: %v", out.String())
	}
	if _, err := os.Stat(denied); err == nil {
		t.Error("the denied write created the file")
	}
}

// TestArgv0 covers what the command path is carried separately for. os/exec
// sets Args[0] to the name as written rather than to the resolved path, and
// Confine replaces Path with this executable, so the argv has to be passed
// through untouched for the command to see the one its caller chose.
func TestArgv0(t *testing.T) {
	profile := testProfile(t, writable(t))

	// Resolved through PATH, so Path is /bin/sh while Args[0] is "sh". This is
	// what exec.Command does by default rather than a contrived case.
	cmd := exec.Command("sh", "-c", "echo $0")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if cmd.Err != nil {
		t.Skipf("sh is not on PATH: %v", cmd.Err)
	}
	if err := sbexec.Run(profile, cmd); err != nil {
		t.Fatalf("%v: %v", err, out.String())
	}
	if got, want := strings.TrimSpace(out.String()), "sh"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestCallerExtraFilesKeepTheirNumbers is why the descriptor is passed rather
// than fixed. The profile is appended to ExtraFiles, so a caller's own
// descriptors keep the numbers os/exec would have given them; at a fixed
// descriptor 3 the caller's first file would be read as the profile.
func TestCallerExtraFilesKeepTheirNumbers(t *testing.T) {
	profile := testProfile(t, writable(t))

	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	go func() {
		defer write.Close()
		_, _ = write.WriteString("the caller's own descriptor")
	}()

	cmd := command("/bin/sh", "-c", "cat /dev/fd/3")
	cmd.ExtraFiles = []*os.File{read}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := sbexec.Run(profile, cmd); err != nil {
		t.Fatalf("%v: %v", err, out.String())
	}
	if got, want := strings.TrimSpace(out.String()), "the caller's own descriptor"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestTheCallerIsNotReplaced pins the invariant that makes an init function a
// safe place to do this: Env is set on the Cmd, never on the calling process.
// The init function becomes the command only when it finds Env set, so a
// caller that leaked it into its own environment would replace itself with the
// command the next time it started - and in the meantime, every unrelated
// program it spawned would inherit the variable and try the same.
//
// The rest of this file is the other half of the evidence: it all runs in one
// process, which has called Confine many times by the end of it.
func TestTheCallerIsNotReplaced(t *testing.T) {
	profile := testProfile(t, writable(t))
	cmd := command("/bin/echo", "hello")
	if err := sbexec.Confine(profile, cmd); err != nil {
		t.Fatal(err)
	}
	defer cmd.ExtraFiles[len(cmd.ExtraFiles)-1].Close()

	if v, ok := os.LookupEnv(sbexec.Env); ok {
		t.Errorf("%v leaked into the caller's own environment as %q", sbexec.Env, v)
	}
	var found bool
	for _, e := range cmd.Env {
		if strings.HasPrefix(e, sbexec.Env+"=") {
			found = true
		}
	}
	if !found {
		t.Errorf("%v is not in cmd.Env, so the command would not be confined", sbexec.Env)
	}
}

// TestTheCommandDoesNotInheritEnv is the same invariant one process further
// on. The confined process strips Env before exec'ing, so neither the command
// nor anything it starts sees it; one that did would try to become something
// of its own.
func TestTheCommandDoesNotInheritEnv(t *testing.T) {
	profile := testProfile(t, writable(t))
	cmd := command("/bin/sh", "-c", `echo "${`+sbexec.Env+`:-unset}"`)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := sbexec.Run(profile, cmd); err != nil {
		t.Fatalf("%v: %v", err, out.String())
	}
	if got, want := strings.TrimSpace(out.String()), "unset"; got != want {
		t.Errorf("the command saw %v=%q", sbexec.Env, got)
	}
}

// TestRefusals covers the cases that must not start a command. Each of them
// would otherwise run it under a policy other than the one asked for.
func TestRefusals(t *testing.T) {
	profile := testProfile(t, writable(t))

	t.Run("an empty profile", func(t *testing.T) {
		if err := sbexec.Confine("", command("/bin/echo")); !errors.Is(err, sbexec.ErrEmptyProfile) {
			t.Errorf("got %v, want %v", err, sbexec.ErrEmptyProfile)
		}
	})

	t.Run("a relative command", func(t *testing.T) {
		cmd := &exec.Cmd{Path: "bin/echo", Args: []string{"bin/echo"}}
		if err := sbexec.Confine(profile, cmd); !errors.Is(err, sbexec.ErrNotAbsolute) {
			t.Errorf("got %v, want %v", err, sbexec.ErrNotAbsolute)
		}
	})

	t.Run("a command that was not found", func(t *testing.T) {
		cmd := exec.Command("sbexec-no-such-command-anywhere")
		if err := sbexec.Confine(profile, cmd); !errors.Is(err, exec.ErrNotFound) {
			t.Errorf("got %v, want %v", err, exec.ErrNotFound)
		}
	})

	t.Run("confining twice", func(t *testing.T) {
		cmd := command("/bin/echo", "hello")
		if err := sbexec.Confine(profile, cmd); err != nil {
			t.Fatal(err)
		}
		defer cmd.ExtraFiles[len(cmd.ExtraFiles)-1].Close()
		if err := sbexec.Confine(profile, cmd); !errors.Is(err, sbexec.ErrAlreadyConfined) {
			t.Errorf("got %v, want %v", err, sbexec.ErrAlreadyConfined)
		}
	})

	t.Run("after it has started", func(t *testing.T) {
		cmd := command("/bin/sleep", "1")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cmd.Wait() }()
		if err := sbexec.Confine(profile, cmd); !errors.Is(err, sbexec.ErrAlreadyStarted) {
			t.Errorf("got %v, want %v", err, sbexec.ErrAlreadyStarted)
		}
	})
}

// TestProfileForbiddingTheExec records what a profile that does not permit the
// command looks like from the outside. The profile is applied before the exec,
// so the exec is subject to it - and the caller gets this package's message
// and exit status rather than a process that dies with nothing to say why.
func TestProfileForbiddingTheExec(t *testing.T) {
	// A profile with no loader fragment and no exec grant at all, which is the
	// commonest way to write this mistake.
	runtime, err := sbpl.ProcessRuntime()
	if err != nil {
		t.Fatal(err)
	}
	profile, err := sbpl.Compose("", runtime)
	if err != nil {
		t.Fatal(err)
	}
	cmd := command("/bin/echo", "hello")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = sbexec.Run(profile, cmd)

	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("got %v, want an ExitError: %v", err, out.String())
	}
	if got, want := exit.ExitCode(), 126; got != want {
		t.Errorf("exit code: got %v, want %v", got, want)
	}
	if got := out.String(); !strings.Contains(got, "/bin/echo") {
		t.Errorf("stderr %q does not name the command", got)
	}
}

// TestRunClosesTheProfileDescriptor records that Run and Start do not leak the
// parent's copy of the pipe. os/exec does not close ExtraFiles, so without
// this a long-running caller would hold a descriptor per command until the Cmd
// was collected.
func TestRunClosesTheProfileDescriptor(t *testing.T) {
	profile := testProfile(t, writable(t))

	cmd := command("/bin/echo", "hello")
	cmd.Stdout = &bytes.Buffer{}
	if err := sbexec.Run(profile, cmd); err != nil {
		t.Fatal(err)
	}
	ours := cmd.ExtraFiles[len(cmd.ExtraFiles)-1]
	if err := ours.Close(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("closing it again: got %v, want %v", err, os.ErrClosed)
	}
}

// TestLargeProfile covers the reason the profile is written in the background:
// one larger than the pipe buffer would deadlock a caller that wrote it before
// starting the command, since nothing reads it until the child exists.
func TestLargeProfile(t *testing.T) {
	dir := writable(t)
	// Built as text rather than out of sbpl fragments so that the size is the
	// thing under test and not whatever a renderer happens to emit.
	var sb strings.Builder
	sb.WriteString(testProfile(t, dir))
	for i := 0; sb.Len() < 256*1024; i++ {
		// Rules that change nothing, since the paths do not exist, but that
		// the profile compiler still has to read.
		sb.WriteString("\n(deny file-write* (literal \"")
		sb.WriteString(filepath.Join(dir, "padding", strconv.Itoa(i)))
		sb.WriteString("\"))\n")
	}
	if sb.Len() < 64*1024 {
		t.Fatalf("the profile is only %v bytes, which the pipe buffer would hold", sb.Len())
	}

	cmd := command("/bin/sh", "-c", "echo large > "+filepath.Join(dir, "large"))
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := sbexec.Run(sb.String(), cmd); err != nil {
		t.Fatalf("%v: %v", err, out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "large")); err != nil {
		t.Error(err)
	}
}

// TestNegativeDescriptorRefused verifies that malformed or invalid
// CLOUDENG_SBEXEC values fail cleanly with exit status 126 rather than
// panicking or running the caller's binary unconfined.
func TestNegativeDescriptorRefused(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		env  string
		want string
	}{
		{"missing colon", "3", "malformed"},
		{"non-numeric descriptor", "abc:/bin/echo", "valid descriptor"},
		{"negative descriptor", "-1:/bin/echo", "valid descriptor"},
		{"unopened descriptor", "99:/bin/echo", "reading the profile"},
		{"huge descriptor", "999999:/bin/echo", "reading the profile"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := command(self, "-test.run=^$")
			cmd.Env = append(os.Environ(), sbexec.Env+"="+tc.env)
			var out bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &out
			err := cmd.Run()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 126 {
				t.Fatalf("got (%v, %q), want exit status 126", err, out.String())
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Errorf("got output %q, want it to contain %q", out.String(), tc.want)
			}
		})
	}
}

// TestConfineCornerCases verifies Cmd.Args initialization, Env slice
// isolation, and clean failure when Start fails on a large (>pipe buffer)
// profile.
func TestConfineCornerCases(t *testing.T) {
	profile := testProfile(t, writable(t))

	t.Run("nil Args populated with command path", func(t *testing.T) {
		cmd := &exec.Cmd{Path: "/bin/echo"}
		if err := sbexec.Confine(profile, cmd); err != nil {
			t.Fatal(err)
		}
		defer cmd.ExtraFiles[len(cmd.ExtraFiles)-1].Close()
		if len(cmd.Args) != 1 || cmd.Args[0] != "/bin/echo" {
			t.Errorf("got Args %v, want [/bin/echo]", cmd.Args)
		}
	})

	t.Run("caller Env slice is not mutated", func(t *testing.T) {
		backing := make([]string, 1, 8)
		backing[0] = "A=1"
		cmd := command("/bin/echo", "hi")
		cmd.Env = backing
		if err := sbexec.Confine(profile, cmd); err != nil {
			t.Fatal(err)
		}
		defer cmd.ExtraFiles[len(cmd.ExtraFiles)-1].Close()
		if len(backing) != 1 || backing[:2][1] != "" {
			t.Errorf("caller backing array was mutated: %v", backing[:2])
		}
	})

	t.Run("large profile when Start fails closes pipe without hanging", func(t *testing.T) {
		dir := writable(t)
		var sb strings.Builder
		sb.WriteString(profile)
		for i := 0; sb.Len() < 256*1024; i++ {
			sb.WriteString("\n(deny file-write* (literal \"")
			sb.WriteString(filepath.Join(dir, "pad", strconv.Itoa(i)))
			sb.WriteString("\"))\n")
		}
		cmd := command("/bin/echo", "hi")
		cmd.Dir = filepath.Join(t.TempDir(), "does-not-exist")
		if err := sbexec.Run(sb.String(), cmd); err == nil {
			t.Fatal("expected Start failure for missing working directory")
		}
		ours := cmd.ExtraFiles[len(cmd.ExtraFiles)-1]
		if err := ours.Close(); !errors.Is(err, os.ErrClosed) {
			t.Errorf("pipe read fd was not closed on Start failure: %v", err)
		}
	})
}
