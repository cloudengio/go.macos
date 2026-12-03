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
	"cloudeng.io/macos/machutils/seatbelt/policy"
	"cloudeng.io/macos/machutils/seatbelt/sbexec"
)

type runFlags struct {
	Config string `subcmd:"config,,configuration files as a comma separated list parsed in order; a .json extension selects JSON"`
	Bound  string `subcmd:"bound,,optional configuration file whose matched action limits what any action can grant; a bound must grant everything it means to permit - process capabilities included - since intersecting with it cannot widen anything"`
	Shell  bool   `subcmd:"shell,false,treat the arguments as a single shell command line and run it with sh -c; this is the form an agent harness supplies"`
	Loader bool   `subcmd:"loader,true,merge the profile a dynamically linked binary was measured to need in order to reach its own first instruction; it grants nothing else - every read a command needs in order to work has to be named by the configuration"`
	Print  bool   `subcmd:"print-profile,false,write the rendered profile and the permissions it came from to stderr before running the command"`
}

// shellPath is the shell --shell runs a command line with. It is a constant
// rather than a flag because it has to be a path the configuration's profile
// was written about, and a shell chosen at run time could not be.
const shellPath = "/bin/sh"

// resolve turns the arguments into an invocation. With shell set they are one
// command line for sh, which is what a harness hands over and what the
// configuration's patterns are written against; otherwise they are an argv
// whose first element is looked up on the path, since a profile names the
// binary it permits and a relative name cannot be matched against one.
//
// The lookup is here rather than in the policy package because which PATH to
// resolve a name against is a property of how this command was invoked.
func resolve(args []string, shell bool) (policy.Invocation, error) {
	if len(args) == 0 {
		return policy.Invocation{}, errors.New("no command")
	}
	if shell {
		// Matched as the line was written, because that is what the
		// configuration's patterns are written against, and run through the
		// shell. Which shell is named here rather than chosen by the policy
		// package: the shell changes what a line does and so what access it
		// needs, and it has to be a path the profile can be written about.
		line := strings.Join(args, " ")
		return policy.Invocation{
			Match: []string{line},
			Argv:  []string{shellPath, "-c", line},
			Env:   os.Environ(),
		}, nil
	}
	path, err := exec.LookPath(args[0])
	if err != nil {
		return policy.Invocation{}, fmt.Errorf("%v: %w", args[0], err)
	}
	if path, err = filepath.Abs(path); err != nil {
		return policy.Invocation{}, err
	}
	return policy.Command(path, args[1:]...).WithEnv(os.Environ()), nil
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

// compile builds the policy the flags describe: the configuration, the base,
// and the bound if there is one.
func compile(ctx context.Context, fl *runFlags) (*policy.Policy, error) {
	if fl.Config == "" {
		return nil, errors.New("--config is required")
	}
	var opts []policy.Option
	if fl.Loader {
		opts = append(opts, policy.WithLoader())
	}
	if fl.Bound != "" {
		boundCfg, err := parse(ctx, fl.Bound)
		if err != nil {
			return nil, fmt.Errorf("bound: %w", err)
		}
		bound, err := policy.Compile(ctx, boundCfg)
		if err != nil {
			return nil, fmt.Errorf("bound: %w", err)
		}
		opts = append(opts, policy.WithBound(bound))
	}
	cfg, err := parse(ctx, fl.Config)
	if err != nil {
		return nil, err
	}
	return policy.Compile(ctx, cfg, opts...)
}

// decisionFor compiles the policy and decides on the arguments.
func decisionFor(ctx context.Context, fl *runFlags, args []string) (*policy.Decision, error) {
	inv, err := resolve(args, fl.Shell)
	if err != nil {
		return nil, err
	}
	pol, err := compile(ctx, fl)
	if err != nil {
		return nil, err
	}
	return pol.Decide(ctx, inv)
}

// runCmd applies the policy for a command line and becomes the command.
func runCmd(ctx context.Context, values any, args []string) error {
	fl, ok := values.(*runFlags)
	if !ok {
		return fmt.Errorf("unexpected flag type %T", values)
	}
	dec, err := decisionFor(ctx, fl, args)
	if err != nil {
		return err
	}
	sbpl, err := dec.SBPL()
	if err != nil {
		return err
	}
	if fl.Print {
		_ = writeProfile(os.Stderr, dec, sbpl)
	}
	// The environment is the one the configuration allowed rather than this
	// process's, so a credential the policy excluded does not reach the
	// command even though it reached this process.
	return sbexec.Exec(sbpl, dec.Argv, dec.Env)
}

// profileCmd prints what a command line would run under without running it.
func profileCmd(ctx context.Context, values any, args []string) error {
	fl, ok := values.(*runFlags)
	if !ok {
		return fmt.Errorf("unexpected flag type %T", values)
	}
	dec, err := decisionFor(ctx, fl, args)
	if err != nil {
		return err
	}
	sbpl, err := dec.SBPL()
	if err != nil {
		return err
	}
	return writeProfile(os.Stdout, dec, sbpl)
}

// writeProfile writes the rendered profile along with the configuration that
// produced it, which is the record of what a command was allowed to do: the
// profile says what the kernel was told and the comments say which lines of
// configuration said so.
func writeProfile(out *os.File, dec *policy.Decision, sbpl string) error {
	if _, err := fmt.Fprintf(out, "; action: %v\n", dec.Action); err != nil {
		return err
	}
	for _, g := range dec.Granted {
		if _, err := fmt.Fprintf(out, "; granted: %v\n", g); err != nil {
			return err
		}
	}
	for _, w := range dec.Withheld {
		if _, err := fmt.Fprintf(out, "; withheld: %v\n", w); err != nil {
			return err
		}
	}
	for _, e := range dec.Env {
		name, _, _ := strings.Cut(e, "=")
		if _, err := fmt.Fprintf(out, "; env: %v\n", name); err != nil {
			return err
		}
	}
	_, err := fmt.Fprint(out, sbpl)
	return err
}
