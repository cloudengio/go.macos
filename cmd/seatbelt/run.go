// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"cloudeng.io/cmdutil/cmdjson"
	"cloudeng.io/cmdutil/cmdyaml"
	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt"
	"cloudeng.io/macos/machutils/seatbelt/sbexec"
)

type runFlags struct {
	Config string `subcmd:"config,,configuration files as a comma separated list parsed in order; a .json extension selects JSON"`
	Shell  bool   `subcmd:"shell,false,treat the arguments as a single shell command line and run it with sh -c; this is the form an agent harness supplies. A configuration pattern is matched against the whole argv - the leading /bin/sh -c included - because what is matched and what is run are the same thing"`
	Print  bool   `subcmd:"print-profile,false,write the rendered profile and the permissions it came from to stderr before running the command"`
}

// shellPath is the shell --shell runs a command line with. It is a constant
// rather than a flag because it has to be a path the configuration's profile
// was written about, and a shell chosen at run time could not be.
const shellPath = "/bin/sh"

// resolve turns the arguments into the argv to be matched and run. With shell
// set they are one command line for sh, which is the form a harness hands
// over; otherwise they are an argv whose first element is looked up on the
// path, since a profile names the binary it permits and a relative name cannot
// be matched against one.
//
// What is returned is both what the configuration is matched against and what
// is run, so that the two cannot disagree. Under --shell that means a pattern
// is matched against the whole of "/bin/sh -c <line>" rather than against the
// line alone.
//
// The lookup is here rather than in the seatbelt package because which PATH to
// resolve a name against is a property of how this command was invoked.
func resolve(args []string, shell bool) ([]string, error) {
	if len(args) == 0 {
		return nil, errors.New("no command")
	}
	if shell {
		// Which shell is named here rather than by the configuration: the
		// shell changes what a line does and so what access it needs, and it
		// has to be a path the profile can be written about.
		return []string{shellPath, "-c", strings.Join(args, " ")}, nil
	}
	path, err := exec.LookPath(args[0])
	if err != nil {
		return nil, fmt.Errorf("%v: %w", args[0], err)
	}
	if path, err = filepath.Abs(path); err != nil {
		return nil, err
	}
	return append([]string{path}, args[1:]...), nil
}

// splitConfigFiles splits a comma-separated configuration file list and
// validates that no entry is empty.
func splitConfigFiles(list string) ([]string, error) {
	names := strings.Split(list, ",")
	for i, name := range names {
		if names[i] = strings.TrimSpace(name); names[i] == "" {
			return nil, errors.New("empty configuration file name")
		}
	}
	return names, nil
}

// absConfigList resolves each path in a comma-separated configuration file list
// to an absolute path.
func absConfigList(list string) (string, error) {
	if list == "" {
		return "", nil
	}
	names, err := splitConfigFiles(list)
	if err != nil {
		return "", err
	}
	for i, name := range names {
		abs, err := filepath.Abs(name)
		if err != nil {
			return "", err
		}
		names[i] = abs
	}
	return strings.Join(names, ","), nil
}

// parse reads one or more configuration files, in order so that a later file
// can add to an earlier one. A .json extension on the first selects JSON;
// otherwise they are YAML.
//
// Values of the form ${NAME} are expanded from the environment as they are
// read, which is how a policy names something known only at launch time: the
// port a proxy was given, or the directory a task was told to work in.
func parse(ctx context.Context, list string) (*permissions.Config, error) {
	names, err := splitConfigFiles(list)
	if err != nil {
		return nil, err
	}
	if filepath.Ext(names[0]) == ".json" {
		return permissions.ParseJSONFiles(ctx, names,
			cmdjson.WithExpandMapping(os.Getenv))
	}
	return permissions.ParseYAMLFiles(ctx, names,
		cmdyaml.WithExpandMapping(os.Getenv))
}

// compile builds the matcher the flags describe.
func compile(ctx context.Context, fl *runFlags) (*seatbelt.Matcher, error) {
	if fl.Config == "" {
		return nil, errors.New("--config is required")
	}
	cfg, err := parse(ctx, fl.Config)
	if err != nil {
		return nil, err
	}
	return seatbelt.Compile(ctx, cfg)
}

// evaluate compiles the configuration and returns the profile the arguments
// should run under, together with the decision that produced it.
func evaluate(ctx context.Context, fl *runFlags, args []string) (string, permissions.Decision, error) {
	argv, err := resolve(args, fl.Shell)
	if err != nil {
		return "", permissions.Decision{}, err
	}
	m, err := compile(ctx, fl)
	if err != nil {
		return "", permissions.Decision{}, err
	}
	return m.Eval(ctx, permissions.ActionRequest{Argv: argv})
}

// runCmd applies the policy for a command line and becomes the command.
func runCmd(ctx context.Context, values any, args []string) error {
	fl, ok := values.(*runFlags)
	if !ok {
		return fmt.Errorf("unexpected flag type %T", values)
	}
	profile, dec, err := evaluate(ctx, fl, args)
	if err != nil {
		return err
	}
	if fl.Print {
		_ = writeProfile(os.Stderr, dec, profile)
	}
	// The environment is the one the configuration allowed rather than this
	// process's, so a credential the policy excluded does not reach the
	// command even though it reached this process.
	return sbexec.Exec(profile, dec.Argv, dec.Env)
}

// profileCmd prints what a command line would run under without running it.
func profileCmd(ctx context.Context, values any, args []string) error {
	fl, ok := values.(*runFlags)
	if !ok {
		return fmt.Errorf("unexpected flag type %T", values)
	}
	profile, dec, err := evaluate(ctx, fl, args)
	if err != nil {
		return err
	}
	return writeProfile(os.Stdout, dec, profile)
}

// writeProfile writes the rendered profile along with the configuration that
// produced it, which is the record of what a command was allowed to do: the
// profile says what the kernel was told and the comments say which lines of
// configuration said so.
func writeProfile(out *os.File, dec permissions.Decision, profile string) error {
	if _, err := fmt.Fprintf(out, "; action: %v\n", dec.Action); err != nil {
		return err
	}
	for _, p := range dec.Allow {
		if _, err := fmt.Fprintf(out, "; allowed: %v\n", p); err != nil {
			return err
		}
	}
	for _, p := range dec.Deny {
		if _, err := fmt.Fprintf(out, "; denied: %v\n", p); err != nil {
			return err
		}
	}
	for _, e := range dec.Env {
		name, _, _ := strings.Cut(e, "=")
		if _, err := fmt.Fprintf(out, "; env: %v\n", name); err != nil {
			return err
		}
	}
	_, err := fmt.Fprint(out, profile)
	return err
}
