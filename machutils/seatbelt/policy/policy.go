// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package policy

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt"
)

// Policy is a compiled permissions configuration that answers, for one command
// line, what profile it should run under - or that it may not run at all.
//
// It is the whole of this package's intended use. The pieces it is built from
// are exported too ([Registry], [Profile], [Compose], [Describe]) for a caller
// that already has a [permissions.Decision] from somewhere else, but a caller
// starting from a [permissions.Config] wants this.
//
// Build one with [Compile].
type Policy struct {
	compiled *permissions.Policy
	base     seatbelt.Profile
	bound    *Policy
}

// options are the settings a Policy is built with.
type options struct {
	base  seatbelt.Profile
	bound *Policy
	extra []*permissions.Registry
}

// Option configures a Policy.
type Option func(*options)

// WithBase sets the profile every decision is composed onto: what a command
// needs whatever the configuration says about it. Use [WithLoader] for the
// measured one.
//
// Without a base, the profile a configuration describes is almost never one a
// command can run under: a Go or Rust command dies before main for want of one
// sysctl-read that no configuration would think to state. That is nearly the
// whole of it, which is why the base is small.
func WithBase(p seatbelt.Profile) Option {
	return func(o *options) { o.base = p }
}

// WithLoader sets the base to [seatbelt.Loader], which is what a dynamically
// linked binary was measured to need in order to reach its own first
// instruction and nothing else. Every other grant a command runs under then
// comes from the configuration, including the reads - the profile this composes
// is deny-by-default in every dimension, so a tool that loads a library or a
// data file from outside the dyld shared cache needs the path named.
func WithLoader() Option {
	return func(o *options) { o.base = seatbelt.Loader() }
}

// WithBound clamps every decision by what bound grants for the same command
// line: the limit no action may exceed however it matched.
//
// The bound is a Policy rather than a Profile so that it can differ by command,
// which is what makes it useful - and so that it is written in the same
// configuration language as everything else. A bound that matches no action
// grants nothing, and the command is refused.
//
// A bound must grant everything it means to permit, process capabilities
// included, because clamping cannot widen anything.
func WithBound(bound *Policy) Option {
	return func(o *options) { o.bound = bound }
}

// WithRegistries adds permission registries beyond the two a seatbelt policy
// always needs, which are [permissions.DefaultRegistry] for the action and
// environment functions and [Registry] for the rest.
func WithRegistries(regs ...*permissions.Registry) Option {
	return func(o *options) { o.extra = append(o.extra, regs...) }
}

// Compile compiles cfg against the registries a seatbelt policy needs and
// returns the result.
//
// Parsing is left to the permissions package, which already does it in both
// dialects, from files or from bytes, with ${NAME} expansion:
//
//	cfg, err := permissions.ParseYAMLFiles(ctx, files,
//		cmdyaml.WithExpandMapping(os.Getenv))
//	pol, err := policy.Compile(ctx, cfg, policy.WithLoader())
//
// The expansion is how a policy names something known only at launch time -
// the port a proxy was given, or the directory a task was told to work in -
// and it belongs to reading the configuration rather than to this package.
func Compile(ctx context.Context, cfg *permissions.Config, opts ...Option) (*Policy, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	return compile(ctx, cfg, o)
}

// compile wires the registries a seatbelt policy needs and compiles cfg
// against them. The two defaults are added here rather than asked for because
// a policy compiled without them cannot work: between them they are what
// permissions.VerifyEssentialFuncs requires, and Config.Compile refuses to
// compile anything until that is satisfied.
func compile(ctx context.Context, cfg *permissions.Config, o options) (*Policy, error) {
	regs := append([]*permissions.Registry{
		permissions.DefaultRegistry(), Registry(),
	}, o.extra...)
	compiled, err := cfg.Compile(ctx, regs...)
	if err != nil {
		return nil, err
	}
	return &Policy{compiled: compiled, base: o.base, bound: o.bound}, nil
}

// Invocation is a command line to be decided on. It separates what the
// configuration's action patterns are matched against from what is actually
// run, because the two are not always the same thing: a shell command line is
// matched as written and run as /bin/sh -c.
type Invocation struct {
	// Match is what the action patterns are applied to.
	Match []string

	// Argv is what will be executed. Argv[0] must be an absolute path: a
	// profile's rules name resolved paths, so a relative name would be
	// confined by a policy written about a different file. Resolving a name to
	// a path is the caller's job, since which PATH to resolve against is the
	// caller's decision; see [os/exec.LookPath].
	Argv []string

	// Env is the environment offered to the configuration's environment
	// filters. The environment the command should actually get is
	// [Decision.Env], which is what those filters made of this.
	Env []string
}

// Command returns an Invocation for a command named by an absolute path, which
// is both matched and run as given.
//
// There is deliberately no constructor for the other shape, where a command
// line is matched as written and run through a shell. That one needs a shell
// named, and which shell runs a line changes what the line does and therefore
// what access it needs - so it is a decision for whoever is running the
// command, stated where they can see it:
//
//	inv := policy.Invocation{
//		Match: []string{line},
//		Argv:  []string{"/bin/bash", "-c", line},
//		Env:   os.Environ(),
//	}
//
// Note also that a shell re-execs itself as the binary it really is, so a
// profile naming only the shell that was asked for will not permit the command
// to start; [ErrCannotExec] says as much when it happens.
func Command(path string, args ...string) Invocation {
	argv := append([]string{path}, args...)
	return Invocation{Match: argv, Argv: argv}
}

// WithEnv returns inv with Env set.
func (inv Invocation) WithEnv(environ []string) Invocation {
	inv.Env = slices.Clone(environ)
	return inv
}

// Decision is everything the configuration said about one invocation.
type Decision struct {
	// Action is the name of the action that matched.
	Action string

	// Argv is what to execute, as the Invocation gave it.
	Argv []string

	// Env is the environment the command should be given: what the
	// configuration's environment filters made of the one offered. Using
	// anything else discards half of what the configuration said, since one
	// file governs both the kernel policy and the environment.
	Env []string

	// Profile is what to apply: the base, plus what this action grants,
	// clamped by the bound, with everything withheld removed. It has been
	// checked to permit executing Argv[0].
	Profile seatbelt.Profile

	// Granted and Withheld are the configuration expressions that produced
	// Profile, as they were written. They are the record of why a command was
	// allowed to do what it did, worth keeping next to the rendered profile.
	Granted  []string
	Withheld []string
}

// SBPL renders the profile.
func (d *Decision) SBPL() (string, error) {
	return d.Profile.SBPL()
}

// Decide returns what the configuration says about inv, or an error saying why
// the command may not run.
//
// It does the whole of it: matches the action, refuses a command the
// configuration denies, composes the profile onto the base, clamps it by the
// bound, and checks that the result permits executing the command. That last
// check is here rather than left to the caller because of how badly its absence
// fails - a profile that does not permit executing the command aborts it during
// exec, before it can produce any output, with nothing anywhere to say what was
// refused.
//
// Errors are [ErrNotAllowed] for a command the configuration denies and
// [ErrCannotExec] for one whose profile would not let it start. Both are
// decisions rather than malfunctions, and a caller reporting them to a user
// should say so.
func (p *Policy) Decide(ctx context.Context, inv Invocation) (*Decision, error) {
	if len(inv.Argv) == 0 {
		return nil, errors.New("no command")
	}
	if !filepath.IsAbs(inv.Argv[0]) {
		return nil, fmt.Errorf("%w: %q", seatbelt.ErrPathNotAbsolute, inv.Argv[0])
	}
	if len(inv.Match) == 0 {
		inv.Match = inv.Argv
	}

	dec, err := p.compiled.CheckAction(ctx, inv.Match, inv.Env)
	if err != nil {
		return nil, err
	}
	if !dec.Allowed {
		return nil, fmt.Errorf("%w: %v: %v",
			ErrNotAllowed, strings.Join(inv.Match, " "), dec.Reason)
	}

	var bounds []seatbelt.Profile
	if p.bound != nil {
		bound, err := p.bound.boundFor(ctx, inv)
		if err != nil {
			return nil, err
		}
		bounds = append(bounds, bound)
	}

	profile, err := Compose(p.base, dec, bounds...)
	if err != nil {
		return nil, err
	}
	if err := permitsExec(profile, inv.Argv[0]); err != nil {
		return nil, err
	}

	granted, withheld := Describe(dec)
	return &Decision{
		Action:   dec.Action,
		Argv:     slices.Clone(inv.Argv),
		Env:      slices.Clone(dec.Env),
		Profile:  profile,
		Granted:  granted,
		Withheld: withheld,
	}, nil
}

// boundFor returns the profile this policy grants inv as a limit on another.
// It is Decide without the base, the bound or the exec check: a bound is a
// ceiling, so composing a base into it would raise the ceiling, and whether
// the command can be executed is a question about the profile that results
// rather than about the limit.
func (p *Policy) boundFor(ctx context.Context, inv Invocation) (seatbelt.Profile, error) {
	dec, err := p.compiled.CheckAction(ctx, inv.Match, inv.Env)
	if err != nil {
		return seatbelt.Profile{}, fmt.Errorf("bound: %w", err)
	}
	if !dec.Allowed {
		return seatbelt.Profile{}, fmt.Errorf("%w: %v: not permitted by the bound: %v",
			ErrNotAllowed, strings.Join(inv.Match, " "), dec.Reason)
	}
	bound, err := Profile(dec)
	if err != nil {
		return seatbelt.Profile{}, fmt.Errorf("bound: %w", err)
	}
	if p.bound != nil {
		inner, err := p.bound.boundFor(ctx, inv)
		if err != nil {
			return seatbelt.Profile{}, err
		}
		return seatbelt.Composition{
			Grants: []seatbelt.Profile{bound},
			Bounds: []seatbelt.Profile{inner},
		}.Profile()
	}
	return bound, nil
}

// permitsExec reports whether prof permits executing path, with a message
// saying what to add to the configuration when it does not.
func permitsExec(prof seatbelt.Profile, path string) error {
	// Withholding is checked first because SBPL is last-match-wins and the
	// rendered profile emits exclusions after every grant, so a path that is
	// both granted and withheld is denied.
	withheld, err := prof.Exec.Deny.Covers(path)
	if err != nil {
		return err
	}
	if withheld {
		return fmt.Errorf("%w: %v is withheld", ErrCannotExec, path)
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
	return fmt.Errorf("%w: %v: %v", ErrCannotExec, path, hint)
}
