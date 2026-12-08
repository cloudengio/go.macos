// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package seatbelt

import (
	"context"
	"os"
	"os/exec"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt/cmdperms"
	"cloudeng.io/macos/machutils/seatbelt/sbexec"
)

// Matcher answers, for one request, what policy it should run under - or that
// it may not run at all. It is what [Compile] returns and the entry point to
// this package.
type Matcher struct {
	*permissions.Policy
}

// Compile compiles cfg into a Matcher, against the registries
// [cmdperms.Compile] wires: the permissions package's own for the action and
// environment functions, and the seatbelt ones for the rest.
//
// Reading a configuration is left where it already works. The permissions
// package parses both dialects, from files or from bytes, and expands ${NAME}
// as it reads, which is how a policy names something known only at launch
// time - the port a proxy was given, or the directory a task was told to work
// in:
//
//	cfg, err := permissions.ParseYAMLFiles(ctx, files,
//		cmdyaml.WithExpandMapping(os.Getenv))
//	m, err := seatbelt.Compile(ctx, cfg)
func Compile(ctx context.Context, cfg *permissions.Config) (*Matcher, error) {
	return CompileScoped(ctx, cfg, cmdperms.Scope{})
}

// CompileScoped compiles cfg with optional action/parent-action scoping into a Matcher.
func CompileScoped(ctx context.Context, cfg *permissions.Config, scope cmdperms.Scope) (*Matcher, error) {
	policy, err := cmdperms.CompileScoped(ctx, cfg, scope)
	if err != nil {
		return nil, err
	}
	return &Matcher{Policy: policy}, nil
}

// Eval returns the SBPL argv should run under, and the decision that produced
// it. It is [cmdperms.Eval] against this process's own environment, which the
// configuration's environment filters are applied to.
//
// See cmdperms.Eval for what is returned for a command the configuration denies.
func (m *Matcher) Eval(ctx context.Context, argv ...string) (string, *permissions.Decision, error) {
	return cmdperms.Eval(ctx, m.Policy, argv, os.Environ())
}

// Exec applies what Eval decides for argv and replaces this process with the
// command. It returns only on failure.
//
// A profile is applied once per process and cannot be replaced, so attaching a
// policy to a command invocation means a process per command invocation: this
// is the entry point of a helper binary rather than something a long-lived
// process calls. [Matcher.Run] is the form for a process that wants to stay
// alive and run the command as a child.
func (m *Matcher) Exec(ctx context.Context, argv ...string) error {
	profile, dec, err := m.Eval(ctx, argv...)
	if err != nil {
		return err
	}
	return sbexec.Exec(profile, dec.Argv(), dec.Env())
}

// Run runs cmd as a child of this process under what Eval decides for it,
// returning what [os/exec.Cmd.Run] returns. Unlike [Matcher.Exec] it leaves
// the caller running, so one process can run many commands under policies of
// their own.
//
// cmd supplies everything about how the command runs that the configuration
// has no opinion on - stdio and pipes, Dir, the context of
// [os/exec.CommandContext], Cancel and WaitDelay - and it stays a Cmd
// afterwards, so Wait, ProcessState and exit codes behave as they would for an
// unconfined command. Build it with [os/exec.Command] and leave the rest to
// this:
//
//	cmd := exec.Command(argv[0], argv[1:]...)
//	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
//	err := m.Run(ctx, cmd)
//
// Path, Args and Env are taken from the decision rather than from cmd,
// because those three are what the configuration decided and using the
// caller's would discard it. A cmd with its Env already set is refused with
// [ErrEnvNotFromPolicy] rather than having it replaced silently, since one
// file governs both the kernel policy and the environment and a caller who
// set Env meant something by it.
func (m *Matcher) Run(ctx context.Context, cmd *exec.Cmd) error {
	if cmd.Env != nil {
		return ErrEnvNotFromPolicy
	}
	args := cmd.Args
	if len(args) == 0 && cmd.Path != "" {
		args = []string{cmd.Path}
	}
	profile, dec, err := m.Eval(ctx, args...)
	if err != nil {
		return err
	}
	argv := dec.Argv()
	cmd.Path, cmd.Args, cmd.Env = argv[0], argv, dec.Env()
	return sbexec.Run(profile, cmd)
}
