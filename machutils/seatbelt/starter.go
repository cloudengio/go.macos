// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package seatbelt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"

	"cloudeng.io/cmdutil/cmdrunner"
	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt/cmdperms"
	"cloudeng.io/macos/machutils/seatbelt/sbexec"
)

// Adjustment is what a [DecisionHook] adds to what the configuration decided.
// Every field is optional.
type Adjustment struct {
	// AllowFragments are SBPL fragments appended to the profile's grants,
	// emitted verbatim; see [cmdperms.Profile].
	AllowFragments []string
	// Env, if not nil, is applied to the environment that the decision
	// produced and returns the one the command is given.
	Env func(env []string) []string
	// Done, if not nil, is called once the command has exited, or if it could
	// not be started.
	Done func()
}

// DecisionHook is called with the decision for an allowed command, before its
// profile is rendered. It is for a caller that has to act on the decision to
// finish the profile - starting a proxy for the network ACLs that
// [permissions.Decision.NetACLs] carries, say, and granting access to its
// port. An error refuses the command.
type DecisionHook func(ctx context.Context, dec *permissions.Decision) (Adjustment, error)

// StarterOption configures [Matcher.Starter].
type StarterOption func(*starter)

// WithDecisionHook sets the hook called for each allowed command.
func WithDecisionHook(h DecisionHook) StarterOption {
	return func(s *starter) { s.hook = h }
}

// WithProfileObserver sets a function that is called with the action matched,
// the environment the command is given and the profile it runs under, just
// before it starts. It is for showing what a command was allowed to do.
func WithProfileObserver(f func(action string, env []string, profile string)) StarterOption {
	return func(s *starter) { s.observe = f }
}

type starter struct {
	m       *Matcher
	hook    DecisionHook
	observe func(action string, env []string, profile string)
}

// Starter returns a [cmdrunner.ProcessStarter] that runs each command under
// the profile that the matcher decides for it. A command that the configuration
// does not allow is refused with an error that wraps both
// [cmdrunner.ErrDenied] and [cmdperms.ErrNotAllowed].
//
// Cmd.Env is what the configuration's environment filters are applied to, so
// an environment set through the Chain or Spec is subject to the policy, as it
// is for cmdperm. This differs from [Matcher.Run], which requires Cmd.Env to
// be unset and starts from this process's own environment.
//
// The configuration is matched against Cmd.Path, the program that will run,
// made absolute, rather than the name in Cmd.Args[0], so that a rule applies
// however the command is named. Cmd.Path must be a program that exists.
func (m *Matcher) Starter(opts ...StarterOption) cmdrunner.ProcessStarter {
	s := &starter{m: m}
	for _, o := range opts {
		o(s)
	}
	return s
}

// Check implements [cmdrunner.Checker], reporting what the configuration
// would decide for argv without running it. As for [Matcher.Starter], argv[0]
// is resolved to the program that would run, and a command that cannot be
// resolved is refused.
func (m *Matcher) Check(ctx context.Context, argv, env []string) (bool, string) {
	argv, err := permissions.ParseCommandLine(argv)
	if err != nil {
		return false, err.Error()
	}
	dec, err := cmdperms.Check(ctx, m.Policy, argv, env)
	if err != nil {
		if dec != nil {
			return false, dec.Reason()
		}
		return false, err.Error()
	}
	return true, ""
}

// Start implements [cmdrunner.ProcessStarter].
func (s *starter) Start(ctx context.Context, cmd *exec.Cmd) (func(), error) {
	env := cmd.Env
	if env == nil {
		env = osEnviron()
	}
	if cmd.Err != nil {
		return nil, cmd.Err
	}
	// The policy is matched against the program that will run, cmd.Path,
	// rather than the name that cmd.Args gives it.
	path, err := filepath.Abs(cmd.Path)
	if err != nil {
		return nil, err
	}
	argv := slices.Clone(cmd.Args)
	if len(argv) == 0 {
		argv = []string{path}
	}
	name := argv[0]
	argv[0] = path
	dec, err := cmdperms.Check(ctx, s.m.Policy, argv, env)
	if err != nil {
		return nil, denied(err)
	}
	var adj Adjustment
	if s.hook != nil {
		if adj, err = s.hook(ctx, dec); err != nil {
			return nil, err
		}
	}
	finish := func() {
		if adj.Done != nil {
			adj.Done()
		}
	}
	profile, err := cmdperms.Profile(argv, dec, adj.AllowFragments...)
	if err != nil {
		finish()
		return nil, err
	}
	decided := dec.Env()
	if adj.Env != nil {
		decided = adj.Env(decided)
	}
	if s.observe != nil {
		s.observe(dec.Action(), decided, profile)
	}
	argv[0] = name
	cmd.Path, cmd.Args, cmd.Env = path, argv, decided
	if err := sbexec.Start(profile, cmd); err != nil {
		finish()
		return nil, err
	}
	return finish, nil
}

func osEnviron() []string { return os.Environ() }

// denied wraps a refusal so that it satisfies errors.Is for cmdrunner.ErrDenied
// as well as its own sentinel.
func denied(err error) error {
	if errors.Is(err, cmdperms.ErrNotAllowed) {
		return fmt.Errorf("%w: %w", cmdrunner.ErrDenied, err)
	}
	return err
}
