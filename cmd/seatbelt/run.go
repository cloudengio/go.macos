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

	"cloudeng.io/cmdutil/cmdconfig"
	"cloudeng.io/cmdutil/flags"
	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt"
	"cloudeng.io/macos/machutils/seatbelt/sbexec"
)

type runFlags struct {
	Config cmdconfig.FilesFlag `subcmd:"config,config.yaml,configuration files as a comma separated list; a name without a directory is looked for on the configuration search path and a .json or .env suffix says what a file is. Naming any file replaces the default rather than adding to it"`
	Print  bool                `subcmd:"print-profile,false,write the rendered profile and the permissions it came from to stderr before running the command"`
	Read   flags.Repeating     `subcmd:"read,,additional read_glob patterns to allow (repeatable); relative paths are resolved against the current directory"`
	Write  flags.Repeating     `subcmd:"write,,additional write_glob patterns to allow (repeatable); relative paths are resolved against the current directory"`
}

// resolve turns the arguments into the argv to be matched and run. Its first
// element is looked up on the path, since a profile names the binary it
// permits and a relative name cannot be matched against one.
//
// What is returned is both what the configuration is matched against and what
// is run, so that the two cannot disagree. A shell command line is therefore
// passed as what it is - "/bin/sh -c <line>" - and the pattern that selects
// its policy sees the shell as well as the line. This command has no mode in
// which a shell is implied: see wrapPrefix, where the one caller that needs to
// name a shell names it.
func resolve(args []string) ([]string, error) {
	if len(args) == 0 {
		return nil, errors.New("no command")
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

// compile builds the matcher the files describe, and returns the absolute
// paths of the files it was built from so that a caller rewriting a command
// line can name them.
func compile(ctx context.Context, files *cmdconfig.FilesFlag, extraPerms ...string) (*seatbelt.Matcher, []string, error) {
	loc, err := locate(files)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := parse(ctx, loc)
	if err != nil {
		return nil, nil, err
	}
	if len(extraPerms) > 0 {
		cfg.AddAllowPermission(extraPerms...)
	}
	m, err := seatbelt.Compile(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	paths, err := configFiles(loc)
	if err != nil {
		return nil, nil, err
	}
	return m, paths, nil
}

var globArgEscaper = strings.NewReplacer(`\`, `\\`, `'`, `\'`)

func globPermissions(fn string, globs []string, cwd string) ([]string, error) {
	if len(globs) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(globs))
	for _, g := range globs {
		if g == "" {
			return nil, fmt.Errorf("--%s: empty glob pattern", strings.TrimSuffix(fn, "_glob"))
		}
		if !filepath.IsAbs(g) {
			g = filepath.Join(cwd, g)
		}
		if _, err := permissions.ParseFileGlob(g); err != nil {
			return nil, err
		}
		out = append(out, fmt.Sprintf("%s('%s')", fn, globArgEscaper.Replace(g)))
	}
	return out, nil
}

// evaluate returns the profile the arguments should run under, together with
// the decision that produced it. The matcher is a parameter rather than
// compiled here because the hook subcommand needs the files it was compiled
// from as well, and compiling twice could read two different configurations.
func evaluate(ctx context.Context, m *seatbelt.Matcher, args []string) (string, *permissions.Decision, error) {
	argv, err := resolve(args)
	if err != nil {
		return "", nil, err
	}
	return m.Eval(ctx, permissions.ActionRequest{Argv: argv})
}

// evaluateFlags is evaluate for a caller that has flags rather than a matcher.
func evaluateFlags(ctx context.Context, fl *runFlags, args []string) (string, *permissions.Decision, error) {
	var extra []string
	if len(fl.Read.Values) > 0 || len(fl.Write.Values) > 0 {
		cwd, err := os.Getwd()
		if err != nil {
			return "", nil, err
		}
		reads, err := globPermissions(permissions.FuncReadGlob, fl.Read.Values, cwd)
		if err != nil {
			return "", nil, err
		}
		writes, err := globPermissions(permissions.FuncWriteGlob, fl.Write.Values, cwd)
		if err != nil {
			return "", nil, err
		}
		extra = append(extra, reads...)
		extra = append(extra, writes...)
	}
	m, _, err := compile(ctx, &fl.Config, extra...)
	if err != nil {
		return "", nil, err
	}
	return evaluate(ctx, m, args)
}

// runCmd applies the policy for a command line and becomes the command.
func runCmd(ctx context.Context, values any, args []string) error {
	fl, ok := values.(*runFlags)
	if !ok {
		return fmt.Errorf("unexpected flag type %T", values)
	}
	profile, dec, err := evaluateFlags(ctx, fl, args)
	if err != nil {
		return err
	}
	if fl.Print {
		_ = writeProfile(os.Stderr, dec, profile)
	}
	// The environment is the one the configuration allowed rather than this
	// process's, so a credential the policy excluded does not reach the
	// command even though it reached this process.
	return sbexec.Exec(profile, dec.Argv(), dec.Env())
}

// profileCmd prints what a command line would run under without running it.
func profileCmd(ctx context.Context, values any, args []string) error {
	fl, ok := values.(*runFlags)
	if !ok {
		return fmt.Errorf("unexpected flag type %T", values)
	}
	profile, dec, err := evaluateFlags(ctx, fl, args)
	if err != nil {
		return err
	}
	return writeProfile(os.Stdout, dec, profile)
}

// writeProfile writes the rendered profile along with the configuration that
// produced it, which is the record of what a command was allowed to do: the
// profile says what the kernel was told and the comments say which lines of
// configuration said so.
func writeProfile(out *os.File, dec *permissions.Decision, profile string) error {
	if _, err := fmt.Fprintf(out, "; action: %v\n", dec.Action()); err != nil {
		return err
	}
	for _, p := range dec.Deny() {
		if _, err := fmt.Fprintf(out, "; denied: %v\n", p); err != nil {
			return err
		}
	}
	for _, e := range dec.Env() {
		name, _, _ := strings.Cut(e, "=")
		if _, err := fmt.Fprintf(out, "; env: %v\n", name); err != nil {
			return err
		}
	}
	_, err := fmt.Fprint(out, profile)
	return err
}
