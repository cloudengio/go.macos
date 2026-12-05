// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package main

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"

	"cloudeng.io/cmdutil/flags"
	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt"
	"cloudeng.io/macos/machutils/seatbelt/sbexec"
)

type runFlags struct {
	Print bool            `subcmd:"print-profile,false,write the rendered profile and the permissions it came from to stderr before running the command"`
	Read  flags.Repeating `subcmd:"read,,additional read_glob patterns to allow (repeatable); relative paths are resolved against the current directory"`
	Write flags.Repeating `subcmd:"write,,additional write_glob patterns to allow (repeatable); relative paths are resolved against the current directory"`
	Exec  flags.Repeating `subcmd:"exec,,additional exec_glob patterns to allow (repeatable); relative paths are resolved against the current directory"`
}

// evaluate returns the profile the arguments should run under, together with
// the decision that produced it. The matcher is a parameter rather than
// compiled here because the hook subcommand needs the files it was compiled
// from as well, and compiling twice could read two different configurations.
func evaluate(ctx context.Context, m *seatbelt.Matcher, args []string) (string, *permissions.Decision, error) {
	argv, err := permissions.ParseCommandLine(args)
	if err != nil {
		return "", nil, err
	}
	return m.Eval(ctx, argv...)
}

// compileFlags compiles the matcher configured by fl, including any --read,
// --write, or --exec glob flags.
func compileFlags(ctx context.Context, fl *runFlags) (*seatbelt.Matcher, error) {
	for _, flag := range []struct {
		name   string
		values []string
	}{
		{"--read", fl.Read.Values},
		{"--write", fl.Write.Values},
		{"--exec", fl.Exec.Values},
	} {
		if slices.Contains(flag.values, "") {
			return nil, fmt.Errorf("%s: empty glob pattern", flag.name)
		}
	}
	var mods []func(*permissions.Config)
	if len(fl.Read.Values) > 0 || len(fl.Write.Values) > 0 || len(fl.Exec.Values) > 0 {
		cwd, err := os.Getwd()
		if err != nil {
			return nil, err
		}
		if len(fl.Read.Values) > 0 {
			mods = append(mods, func(c *permissions.Config) {
				c.AllowReadGlob(cwd, fl.Read.Values...)
			})
		}
		if len(fl.Write.Values) > 0 {
			mods = append(mods, func(c *permissions.Config) {
				c.AllowWriteGlob(cwd, fl.Write.Values...)
			})
		}
		if len(fl.Exec.Values) > 0 {
			mods = append(mods, func(c *permissions.Config) {
				c.AllowExecGlob(cwd, fl.Exec.Values...)
			})
		}
	}
	m, _, err := compiledPolicyFromContext(ctx, mods...)
	return m, err
}

// runCmd applies the policy for a command line and becomes the command.
func runCmd(ctx context.Context, values any, args []string) error {
	fl, ok := values.(*runFlags)
	if !ok {
		return fmt.Errorf("unexpected flag type %T", values)
	}
	argv, err := permissions.ParseCommandLine(args)
	if err != nil {
		return err
	}
	m, err := compileFlags(ctx, fl)
	if err != nil {
		return err
	}
	if !fl.Print {
		return m.Exec(ctx, argv...)
	}
	profile, dec, err := m.Eval(ctx, argv...)
	if err != nil {
		return err
	}
	env := dec.Env()
	_ = writeProfile(os.Stderr, dec.Action(), env, profile)
	return sbexec.Exec(profile, dec.Argv(), env)
}

// profileCmd prints what a command line would run under without running it.
func profileCmd(ctx context.Context, values any, args []string) error {
	fl, ok := values.(*runFlags)
	if !ok {
		return fmt.Errorf("unexpected flag type %T", values)
	}
	argv, err := permissions.ParseCommandLine(args)
	if err != nil {
		return err
	}
	m, err := compileFlags(ctx, fl)
	if err != nil {
		return err
	}
	profile, dec, err := m.Eval(ctx, argv...)
	if err != nil {
		return err
	}
	return writeProfile(os.Stdout, dec.Action(), dec.Env(), profile)
}

// writeProfile writes the rendered profile along with the configuration that
// produced it, which is the record of what a command was allowed to do: the
// profile says what the kernel was told and the comments say which lines of
// configuration said so.
func writeProfile(out *os.File, action string, env []string, profile string) error {
	if _, err := fmt.Fprintf(out, "; action: %v\n", action); err != nil {
		return err
	}
	for _, e := range env {
		name, _, _ := strings.Cut(e, "=")
		if _, err := fmt.Fprintf(out, "; env: %v\n", name); err != nil {
			return err
		}
	}
	_, err := fmt.Fprint(out, profile)
	return err
}
