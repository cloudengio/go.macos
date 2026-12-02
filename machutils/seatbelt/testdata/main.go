// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Command seatbelt-test applies a seatbelt profile to itself and then attempts
// one operation, reporting what the kernel made of it. It exists because a
// profile cannot be applied twice, nor undone, so every case has to be
// exercised in a process of its own: a test binary that applied one would
// confine the rest of its own run.
//
// It prints one line to stdout, which is "ok" when the operation succeeded and
// the name of the errno otherwise. The distinction that matters most is
// between EPERM, which is the sandbox refusing an operation, and any other
// failure, which means the operation was permitted and failed for its own
// reasons. ECONNREFUSED from a connection to a port nothing is listening on is
// the clearest example: it means the policy allowed the attempt.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"cloudeng.io/macos/machutils/seatbelt"
)

var (
	profileFlag    = flag.String("profile", "", "file holding the SBPL profile to apply")
	writeFlag      = flag.String("write", "", "create and remove a file at this path")
	readFlag       = flag.String("read", "", "read this path")
	connectFlag    = flag.String("connect", "", "make a TCP connection to this host:port")
	resolveFlag    = flag.String("resolve", "", "resolve this hostname")
	applyAgainFlag = flag.String("apply-again", "", "apply a second profile from this file")
	checkFlag      = flag.String("check", "", "check <operation>:<path>, with an empty path for an unfiltered check")
	signalFlag     = flag.String("signal", "", "signal a process: self, group (a child in this process group), newgroup (a child in a group of its own) or outsider (the parent)")
	execFlag       = flag.Bool("exec", false, "apply the profile and exec the remaining arguments")
)

func main() {
	flag.Parse()
	profile, err := os.ReadFile(*profileFlag)
	if err != nil {
		fail("reading the profile: %v", err)
	}

	// Exec replaces this process, so the profile is applied by Exec itself
	// and the operation flags do not apply.
	if *execFlag {
		argv := flag.Args()
		if err := seatbelt.Exec(string(profile), argv, os.Environ()); err != nil {
			fail("exec %v: %v", argv, err)
		}
		return
	}

	if err := seatbelt.Apply(string(profile)); err != nil {
		fail("applying the profile: %v", err)
	}
	op, err := operation()
	if err != nil {
		fail("%v", err)
	}
	fmt.Println(outcome(op()))
}

// operation returns the operation selected by the flags.
func operation() (func() error, error) {
	switch {
	case *writeFlag != "":
		return write, nil
	case *readFlag != "":
		return read, nil
	case *connectFlag != "":
		return connect, nil
	case *resolveFlag != "":
		return resolve, nil
	case *applyAgainFlag != "":
		return applyAgain, nil
	case *checkFlag != "":
		return check, nil
	case *signalFlag != "":
		return signal, nil
	}
	return nil, errors.New("no operation was requested")
}

func write() error {
	// The file is created rather than written to an existing one so that the
	// operation checked is one a policy scoped to a directory governs.
	path := *writeFlag
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return os.Remove(path)
}

func read() error {
	f, err := os.Open(*readFlag)
	if err != nil {
		return err
	}
	defer f.Close()
	buf := make([]byte, 1)
	// An empty file is not a policy outcome, so only a genuine failure to
	// read is reported.
	if _, err := f.Read(buf); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func connect() error {
	conn, err := net.Dial("tcp", *connectFlag)
	if err != nil {
		return err
	}
	return conn.Close()
}

func resolve() error {
	_, err := net.LookupHost(*resolveFlag)
	return err
}

func applyAgain() error {
	profile, err := os.ReadFile(*applyAgainFlag)
	if err != nil {
		return err
	}
	return seatbelt.Apply(string(profile))
}

// signal sends a signal to a process chosen by its relationship to this one.
// The relationships a profile can distinguish are what this is for, so each
// target is constructed rather than named by pid: "group" starts a child in
// this process group, and "outsider" uses the parent, which the test places
// outside this process's group.
func signal() error {
	switch *signalFlag {
	case "self":
		return syscall.Kill(os.Getpid(), syscall.SIGCONT)
	case "outsider":
		return syscall.Kill(os.Getppid(), syscall.SIGCONT)
	case "group", "newgroup":
		child := exec.Command("/bin/sleep", "2")
		if *signalFlag == "newgroup" {
			// A descendant that is not in this process group, which is what
			// tells a process-group filter apart from a descendant one.
			child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		}
		if err := child.Start(); err != nil {
			return fmt.Errorf("starting a child in this process group: %w", err)
		}
		defer func() {
			// Killing it may itself be denied by the profile under test, in
			// which case there is nothing to wait for: waiting would block
			// until the child exited on its own.
			if err := child.Process.Kill(); err != nil {
				_ = child.Process.Release()
				return
			}
			_, _ = child.Process.Wait()
		}()
		// Signalling a process that has not finished starting is still a
		// policy decision, so there is nothing to wait for here.
		return syscall.Kill(child.Process.Pid, syscall.SIGCONT)
	}
	return fmt.Errorf("unknown signal target %q", *signalFlag)
}

func check() error {
	op, path, _ := strings.Cut(*checkFlag, ":")
	allowed, err := seatbelt.Check(0, seatbelt.Operation(op), path)
	if err != nil {
		return err
	}
	if !allowed {
		return syscall.EPERM
	}
	return nil
}

// outcome renders the result of an operation as the name of the errno it
// failed with, so that a test can tell a policy decision from any other
// failure without matching on message text.
func outcome(err error) string {
	if err == nil {
		return "ok"
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return fmt.Sprintf("error %v", err)
	}
	switch errno {
	case syscall.EPERM:
		return "EPERM"
	case syscall.EACCES:
		return "EACCES"
	case syscall.ENOENT:
		return "ENOENT"
	case syscall.ECONNREFUSED:
		return "ECONNREFUSED"
	}
	return fmt.Sprintf("errno %v (%v)", int(errno), errno)
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
