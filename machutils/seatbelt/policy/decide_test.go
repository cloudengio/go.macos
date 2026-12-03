// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package policy_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt"
	"cloudeng.io/macos/machutils/seatbelt/policy"
)

// shellSpec permits one shell command line and nothing else. The patterns are
// written against what was asked for rather than against /bin/sh, which is
// what Shell is for.
const shellSpec = `
actions:
  allow:
    - name: status
      match: '^git status'
      permissions:
        - exec_file('/bin/sh', '/bin/bash', '/usr/bin/git')
        - read_fs('/private/tmp/project')
        - write_fs('/private/tmp/project/out')
        - process('fork')
        - env_allow('PATH', 'HOME')
        - env_set('GIT_CONFIG_GLOBAL=/dev/null')
`

func compileSpec(tb testing.TB, spec string, opts ...policy.Option) *policy.Policy {
	tb.Helper()
	cfg, err := permissions.ParseYAML([]byte(spec))
	if err != nil {
		tb.Fatalf("parsing the configuration: %v", err)
	}
	p, err := policy.Compile(context.Background(), cfg, opts...)
	if err != nil {
		tb.Fatalf("compiling the configuration: %v", err)
	}
	return p
}

// shellInvocation is what a caller writes for a command line matched as
// written and run through a shell. There is no constructor for it in the
// package because the shell has to be named by whoever runs the command.
func shellInvocation(line string) policy.Invocation {
	return policy.Invocation{
		Match: []string{line},
		Argv:  []string{"/bin/sh", "-c", line},
	}
}

// TestDecide is the whole of the intended use: a configuration and a command
// line in, everything needed to run it out.
func TestDecide(t *testing.T) {
	p := compileSpec(t, shellSpec, policy.WithBaseline())

	inv := shellInvocation("git status --porcelain").WithEnv([]string{
		"PATH=/usr/bin:/bin",
		"HOME=/Users/nobody",
		"AWS_SECRET_ACCESS_KEY=should not survive",
	})
	dec, err := p.Decide(context.Background(), inv)
	if err != nil {
		t.Fatal(err)
	}

	if got, want := dec.Action, "status"; got != want {
		t.Errorf("action: got %q, want %q", got, want)
	}
	if got, want := dec.Argv, []string{"/bin/sh", "-c", "git status --porcelain"}; !slices.Equal(got, want) {
		t.Errorf("argv: got %v, want %v", got, want)
	}

	// The environment is half of what the configuration said, and Decide
	// carries it rather than leaving the caller to find it.
	want := []string{"GIT_CONFIG_GLOBAL=/dev/null", "HOME=/Users/nobody", "PATH=/usr/bin:/bin"}
	got := slices.Clone(dec.Env)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("env: got %v, want %v", got, want)
	}

	// The profile is composed onto the base, so it can actually start a
	// binary: the baseline's sysctl-read is there alongside what the action
	// granted.
	if !dec.Profile.SysctlRead {
		t.Error("the base was not composed in")
	}
	if !dec.Profile.Fork {
		t.Error("the action's process('fork') is not in the profile")
	}
	sbpl, err := dec.SBPL()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{
		`(allow process-exec (literal "/bin/bash") (literal "/bin/sh") (literal "/usr/bin/git"))`,
		`(allow file-write* (subpath "/private/tmp/project/out"))`,
		`(allow process-fork)`,
	} {
		if !strings.Contains(sbpl, rule) {
			t.Errorf("the profile does not contain\n%v\ngot:\n%v", rule, sbpl)
		}
	}

	// And the record of why, as the configuration wrote it.
	if !slices.Contains(dec.Granted, "process('fork')") {
		t.Errorf("granted: %v", dec.Granted)
	}
}

// TestMatchIsNotArgv covers the distinction the Invocation type exists for:
// what the configuration matches is not always what runs. The action below is
// written against the line as asked for, and the profile is checked against
// the shell that will run it.
func TestMatchIsNotArgv(t *testing.T) {
	p := compileSpec(t, shellSpec, policy.WithBaseline())
	dec, err := p.Decide(context.Background(), shellInvocation("git status"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := dec.Argv, []string{"/bin/sh", "-c", "git status"}; !slices.Equal(got, want) {
		t.Errorf("argv: got %v, want %v", got, want)
	}

	direct := policy.Command("/usr/bin/git", "status")
	if !slices.Equal(direct.Match, direct.Argv) {
		t.Errorf("a direct command is matched as it is run: %v vs %v", direct.Match, direct.Argv)
	}

	// A profile's rules name resolved paths, so a relative command cannot be
	// decided on at all.
	_, err = compileSpec(t, shellSpec).Decide(context.Background(), policy.Command("git", "status"))
	if !errors.Is(err, seatbelt.ErrPathNotAbsolute) {
		t.Errorf("got %v, want %v", err, seatbelt.ErrPathNotAbsolute)
	}
}

// TestDecideRefusals covers the two outcomes that are decisions rather than
// malfunctions, and which a caller should report as such.
func TestDecideRefusals(t *testing.T) {
	ctx := context.Background()

	t.Run("an action the configuration denies", func(t *testing.T) {
		p := compileSpec(t, shellSpec, policy.WithBaseline())
		_, err := p.Decide(ctx, shellInvocation("rm -rf /"))
		if !errors.Is(err, policy.ErrNotAllowed) {
			t.Errorf("got %v, want %v", err, policy.ErrNotAllowed)
		}
	})

	t.Run("a profile that would not let the command start", func(t *testing.T) {
		// Permits the action, but says nothing about executing anything - the
		// mistake that otherwise aborts the command during exec with no output.
		const spec = `
actions:
  allow:
    - name: build
      match: 'make'
      permissions:
        - read_fs('/usr/lib')
`
		p := compileSpec(t, spec, policy.WithBaseline())
		_, err := p.Decide(ctx, policy.Command("/usr/bin/make"))
		if !errors.Is(err, policy.ErrCannotExec) {
			t.Fatalf("got %v, want %v", err, policy.ErrCannotExec)
		}
		if !strings.Contains(err.Error(), "exec_file('/usr/bin/make')") {
			t.Errorf("the error does not say what to add: %v", err)
		}
	})

	t.Run("a command the configuration withholds executing", func(t *testing.T) {
		const spec = `
actions:
  allow:
    - name: shell
      match: '^/bin/'
      permissions:
        - exec_fs('/bin')
        - '!exec_file("/bin/zsh")'
`
		p := compileSpec(t, spec, policy.WithBaseline())
		if _, err := p.Decide(ctx, policy.Command("/bin/sh")); err != nil {
			t.Errorf("a command the configuration permits: %v", err)
		}
		_, err := p.Decide(ctx, policy.Command("/bin/zsh"))
		if !errors.Is(err, policy.ErrCannotExec) {
			t.Errorf("got %v, want %v", err, policy.ErrCannotExec)
		}
	})

	t.Run("the shell hint", func(t *testing.T) {
		const spec = `
actions:
  allow:
    - name: anything
      match: '.'
      permissions:
        - exec_file('/bin/sh')
`
		p := compileSpec(t, spec, policy.WithBaseline())
		// Granting /bin/sh alone is not enough, and the failure would name
		// bash rather than sh, so the hint says so.
		if _, err := p.Decide(ctx, policy.Command("/bin/zsh")); !strings.Contains(err.Error(), "bash") {
			t.Errorf("the hint for a shell should mention bash: %v", err)
		}
	})
}

// TestBound covers the limit no action may exceed. It is a policy rather than
// a profile so that it can differ by command and be written in the same
// language as everything else.
func TestBound(t *testing.T) {
	ctx := context.Background()
	const spec = `
actions:
  allow:
    - name: generous
      match: '.'
      permissions:
        - exec_fs('/bin', '/usr/bin')
        - write_fs('/private/tmp')
        - process('fork')
`
	const boundSpec = `
actions:
  allow:
    - name: ceiling
      match: '.'
      permissions:
        - exec_fs('/bin')
        - write_fs('/private/tmp/allowed')
        - process('fork')
`
	bound := compileSpec(t, boundSpec)
	p := compileSpec(t, spec, policy.WithBaseline(), policy.WithBound(bound))

	dec, err := p.Decide(ctx, policy.Command("/bin/sh", "-c", "true"))
	if err != nil {
		t.Fatal(err)
	}
	sbpl, err := dec.SBPL()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sbpl, `(allow file-write* (subpath "/private/tmp/allowed"))`) {
		t.Errorf("the bound did not clamp the write grant:\n%v", sbpl)
	}
	if strings.Contains(sbpl, `(subpath "/usr/bin")`) {
		t.Errorf("the bound did not clamp the exec grant:\n%v", sbpl)
	}

	// Clamped to what the bound permits, so a command only the action permits
	// cannot be executed at all.
	if _, err := p.Decide(ctx, policy.Command("/usr/bin/true")); !errors.Is(err, policy.ErrCannotExec) {
		t.Errorf("got %v, want %v", err, policy.ErrCannotExec)
	}

	// A bound no action of which matches grants nothing, and refuses.
	narrow := compileSpec(t, `
actions:
  allow:
    - name: only-git
      match: '^/usr/bin/git'
      permissions:
        - exec_fs('/')
`)
	refusing := compileSpec(t, spec, policy.WithBaseline(), policy.WithBound(narrow))
	if _, err := refusing.Decide(ctx, policy.Command("/bin/sh")); !errors.Is(err, policy.ErrNotAllowed) {
		t.Errorf("got %v, want %v", err, policy.ErrNotAllowed)
	}

	// A bound that itself carries a bound enforces both ceilings.
	innerBound := compileSpec(t, `
actions:
  allow:
    - name: inner
      match: '.'
      permissions:
        - exec_fs('/bin')
        - write_fs('/private/tmp/allowed/sub')
        - process('fork')
`)
	outerBound := compileSpec(t, boundSpec, policy.WithBound(innerBound))
	nested := compileSpec(t, spec, policy.WithBaseline(), policy.WithBound(outerBound))
	nestedDec, err := nested.Decide(ctx, policy.Command("/bin/sh", "-c", "true"))
	if err != nil {
		t.Fatal(err)
	}
	nestedSBPL, err := nestedDec.SBPL()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(nestedSBPL, `(allow file-write* (subpath "/private/tmp/allowed/sub"))`) {
		t.Errorf("the nested bound did not clamp the write grant:\n%v", nestedSBPL)
	}
}

// TestWithoutABase records why WithBase exists. The profile a configuration
// describes is what it said and no more, which is not a profile a command can
// run under.
func TestWithoutABase(t *testing.T) {
	p := compileSpec(t, shellSpec)
	dec, err := p.Decide(context.Background(), shellInvocation("git status"))
	if err != nil {
		t.Fatal(err)
	}
	if dec.Profile.SysctlRead {
		t.Error("something added the baseline without being asked")
	}
}

// TestCompileWiresBothRegistries records what Compile does beyond calling
// Config.Compile. A seatbelt policy needs the default registry for the action
// and environment functions and this package's for the rest, and between them
// they are what permissions.VerifyEssentialFuncs requires. A caller that had
// to name them could name only one, and Config.Compile would refuse the
// configuration for a reason that is not the caller's mistake to fix.
func TestCompileWiresBothRegistries(t *testing.T) {
	const spec = `
actions:
  allow:
    - name: anything
      match: '.'
      permissions:
        - env_allow('PATH')
        - exec_fs('/bin')
        - signal('process-group')
`
	// No base, so what the profile carries is what the action granted:
	// Baseline grants every signal, which would mask the check below.
	p := compileSpec(t, spec)
	dec, err := p.Decide(context.Background(),
		policy.Command("/bin/sh").WithEnv([]string{"PATH=/bin", "SECRET=no"}))
	if err != nil {
		t.Fatal(err)
	}
	// env_allow comes from the default registry, exec_fs and signal from this
	// package's; both took effect.
	if got, want := dec.Env, []string{"PATH=/bin"}; !slices.Equal(got, want) {
		t.Errorf("env: got %v, want %v", got, want)
	}
	if dec.Profile.Signal != seatbelt.GroupSignals {
		t.Errorf("signal: got %v, want %v", dec.Profile.Signal, seatbelt.GroupSignals)
	}
}

// TestExtraRegistries covers WithRegistries, which is how a caller adds a
// vocabulary of its own beside the two Compile always supplies.
func TestExtraRegistries(t *testing.T) {
	ctx := context.Background()
	cfg, err := permissions.ParseYAML([]byte(`
actions:
  allow:
    - name: anything
      match: '.'
      permissions:
        - exec_fs('/bin')
        - test_marker('anything')
`))
	if err != nil {
		t.Fatal(err)
	}

	// Without the registry the function is not in the vocabulary at all.
	if _, err := policy.Compile(ctx, cfg, policy.WithBaseline()); err == nil {
		t.Error("expected an error for an unregistered function")
	}

	reg := &permissions.Registry{}
	permissions.Register(reg, "test_marker",
		func(context.Context, ...any) (*markerPermission, error) {
			return &markerPermission{}, nil
		})
	p, err := policy.Compile(ctx, cfg, policy.WithBaseline(), policy.WithRegistries(reg))
	if err != nil {
		t.Fatal(err)
	}

	// It compiles and is matched, and a decision passes over it rather than
	// misreading it: it contributes nothing to the profile, and Granted names
	// only the permissions that did.
	dec, err := p.Decide(ctx, policy.Command("/bin/sh"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := dec.Granted, []string{"exec_fs('/bin')"}; !slices.Equal(got, want) {
		t.Errorf("granted: got %v, want %v", got, want)
	}
}

// markerPermission is a permission from a registry other than this package's.
type markerPermission struct{}

func (*markerPermission) Kind() string { return "test.marker" }
func (*markerPermission) Match(context.Context, permissions.Request) (bool, string, error) {
	return false, "", nil
}
