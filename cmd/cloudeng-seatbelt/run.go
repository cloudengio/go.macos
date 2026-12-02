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
	"cloudeng.io/macos/machutils/seatbelt/policy"
)

type runFlags struct {
	Config   string `subcmd:"config,,configuration files as a comma separated list parsed in order; a .json extension selects JSON"`
	Bound    string `subcmd:"bound,,optional configuration file whose matched action limits what any action can grant; a bound must grant everything it means to permit - process capabilities included - since intersecting with it cannot widen anything"`
	Shell    bool   `subcmd:"shell,false,treat the arguments as a single shell command line and run it with sh -c; this is the form an agent harness supplies"`
	Baseline bool   `subcmd:"baseline,true,merge the profile a dynamically linked binary was measured to need in order to start at all"`
	Print    bool   `subcmd:"print-profile,false,write the rendered profile and the permissions it came from to stderr before running the command"`
}

// errDenied is returned for a command the configuration does not permit. It is
// separate from any other failure so that a denial reads as a decision rather
// than as a malfunction.
var errDenied = errors.New("denied")

// command is a command line resolved into the form it will be matched and
// executed in.
type command struct {
	// match is what the configuration's action patterns are applied to.
	match []string
	// argv is what is executed, with an absolute path at argv[0].
	argv []string
}

// resolve turns the arguments into a command. With shell set they are one
// command line for sh, which is what a harness hands over and what the
// configuration's patterns are written against; otherwise they are an argv
// whose first element is looked up on the path, since a profile names the
// binary it permits and a relative name cannot be matched against one.
func resolve(args []string, shell bool) (command, error) {
	if len(args) == 0 {
		return command{}, errors.New("no command")
	}
	if shell {
		line := strings.Join(args, " ")
		return command{
			match: []string{line},
			argv:  []string{"/bin/sh", "-c", line},
		}, nil
	}
	path, err := exec.LookPath(args[0])
	if err != nil {
		return command{}, fmt.Errorf("%v: %w", args[0], err)
	}
	if path, err = filepath.Abs(path); err != nil {
		return command{}, err
	}
	argv := append([]string{path}, args[1:]...)
	return command{match: argv, argv: argv}, nil
}

// parse reads one or more configuration files. Values of the form ${NAME} are
// expanded from the environment as they are read, which is how a policy names
// something known only at launch time: the port a proxy was given, or the
// directory a task was told to work in.
func parse(ctx context.Context, files string) (*permissions.Config, error) {
	names := strings.Split(files, ",")
	for i, name := range names {
		if names[i] = strings.TrimSpace(name); names[i] == "" {
			return nil, errors.New("empty configuration file name")
		}
	}
	if filepath.Ext(names[0]) == ".json" {
		return permissions.ParseJSONFiles(ctx, names,
			cmdjson.WithExpandMapping(os.Getenv))
	}
	return permissions.ParseYAMLFiles(ctx, names,
		cmdyaml.WithExpandMapping(os.Getenv))
}

// compile parses and compiles a configuration against the standard vocabulary
// and this package's seatbelt implementation of the filesystem functions.
func compile(ctx context.Context, files string) (*permissions.Policy, error) {
	cfg, err := parse(ctx, files)
	if err != nil {
		return nil, err
	}
	return cfg.Compile(ctx, permissions.DefaultRegistry(), policy.Registry())
}

// profileFor makes the decision for cmd and composes the profile it should run
// under, or reports why it may not run at all.
func profileFor(ctx context.Context, fl *runFlags, cmd command) (seatbelt.Profile, permissions.Decision, error) {
	if fl.Config == "" {
		return seatbelt.Profile{}, permissions.Decision{}, errors.New("--config is required")
	}
	pol, err := compile(ctx, fl.Config)
	if err != nil {
		return seatbelt.Profile{}, permissions.Decision{}, err
	}
	dec, err := pol.CheckAction(ctx, cmd.match, os.Environ())
	if err != nil {
		return seatbelt.Profile{}, permissions.Decision{}, err
	}
	if !dec.Allowed {
		return seatbelt.Profile{}, dec, fmt.Errorf("%w: %v: %v",
			errDenied, strings.Join(cmd.match, " "), dec.Reason)
	}

	var bounds []seatbelt.Profile
	if fl.Bound != "" {
		bound, err := boundFor(ctx, fl.Bound, cmd)
		if err != nil {
			return seatbelt.Profile{}, dec, err
		}
		bounds = append(bounds, bound)
	}

	base := seatbelt.Profile{}
	if fl.Baseline {
		base = seatbelt.Baseline()
	}
	prof, err := policy.Compose(base, dec, bounds...)
	if err != nil {
		return seatbelt.Profile{}, dec, err
	}
	if err := checkExec(prof, cmd.argv[0]); err != nil {
		return seatbelt.Profile{}, dec, err
	}
	return prof, dec, nil
}

// boundFor returns the profile limiting what any action may grant. The bound
// is matched against the same command line, so it can differ by command; a
// bound no action of which matches grants nothing, and the command is refused.
func boundFor(ctx context.Context, file string, cmd command) (seatbelt.Profile, error) {
	pol, err := compile(ctx, file)
	if err != nil {
		return seatbelt.Profile{}, fmt.Errorf("bound: %w", err)
	}
	dec, err := pol.CheckAction(ctx, cmd.match, os.Environ())
	if err != nil {
		return seatbelt.Profile{}, fmt.Errorf("bound: %w", err)
	}
	if !dec.Allowed {
		return seatbelt.Profile{}, fmt.Errorf("%w: %v: not permitted by the bound: %v",
			errDenied, strings.Join(cmd.match, " "), dec.Reason)
	}
	bound, err := policy.Profile(dec)
	if err != nil {
		return seatbelt.Profile{}, fmt.Errorf("bound: %w", err)
	}
	return bound, nil
}

// checkExec reports whether prof permits executing path, before the profile is
// applied rather than after.
//
// It is worth doing separately because of how badly the alternative fails. A
// profile that does not permit executing the command aborts it during exec,
// before it can produce any output, with nothing anywhere to say what was
// refused. Answering the question while there is still somewhere to print the
// answer is the difference between a diagnosable failure and a silent one.
func checkExec(prof seatbelt.Profile, path string) error {
	withheld, err := prof.Exec.Deny.Covers(path)
	if err != nil {
		return err
	}
	if withheld {
		return fmt.Errorf("%w: the configuration withholds executing %v", errDenied, path)
	}
	permitted, err := prof.Exec.Allow.Covers(path)
	if err != nil {
		return err
	}
	if permitted {
		return nil
	}
	hint := fmt.Sprintf("add exec_file('%v') to the matched action", path)
	if path == "/bin/sh" || path == "/bin/zsh" {
		// The shell re-execs itself as another binary, and the failure names
		// that binary rather than the shell, which is not obvious.
		hint += ", and /bin/bash, which the shell re-execs itself as"
	}
	return fmt.Errorf("%w: the profile does not permit executing %v: %v", errDenied, path, hint)
}

// runCmd applies the policy for a command line and becomes the command.
func runCmd(ctx context.Context, values any, args []string) error {
	fl, ok := values.(*runFlags)
	if !ok {
		return fmt.Errorf("unexpected flag type %T", values)
	}
	cmd, err := resolve(args, fl.Shell)
	if err != nil {
		return err
	}
	prof, dec, err := profileFor(ctx, fl, cmd)
	if err != nil {
		return err
	}
	sbpl, err := prof.SBPL()
	if err != nil {
		return err
	}
	if fl.Print {
		writeProfile(os.Stderr, dec, sbpl)
	}
	// The environment is the one the configuration allowed rather than this
	// process's, so a credential the policy excluded does not reach the
	// command even though it reached this process.
	return seatbelt.Exec(sbpl, cmd.argv, dec.Env)
}

// profileCmd prints what a command line would run under without running it.
func profileCmd(ctx context.Context, values any, args []string) error {
	fl, ok := values.(*runFlags)
	if !ok {
		return fmt.Errorf("unexpected flag type %T", values)
	}
	cmd, err := resolve(args, fl.Shell)
	if err != nil {
		return err
	}
	prof, dec, err := profileFor(ctx, fl, cmd)
	if err != nil {
		return err
	}
	sbpl, err := prof.SBPL()
	if err != nil {
		return err
	}
	writeProfile(os.Stdout, dec, sbpl)
	return nil
}

// writeProfile writes the rendered profile along with the configuration that
// produced it, which is the record of what a command was allowed to do: the
// profile says what the kernel was told and the comments say which lines of
// configuration said so.
func writeProfile(out *os.File, dec permissions.Decision, sbpl string) {
	fmt.Fprintf(out, "; action: %v\n", dec.Action)
	granted, withheld := policy.Describe(dec)
	for _, g := range granted {
		fmt.Fprintf(out, "; granted: %v\n", g)
	}
	for _, w := range withheld {
		fmt.Fprintf(out, "; withheld: %v\n", w)
	}
	for _, e := range dec.Env {
		name, _, _ := strings.Cut(e, "=")
		fmt.Fprintf(out, "; env: %v\n", name)
	}
	fmt.Fprint(out, sbpl)
}
