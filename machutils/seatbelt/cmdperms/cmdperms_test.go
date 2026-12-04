// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package cmdperms_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt/cmdperms"
	"cloudeng.io/macos/machutils/seatbelt/sbpl"
)

// TestEssentialFuncs is the contract this package exists to satisfy: the
// registry it returns, together with the permissions package's own, provides
// every function in the essential vocabulary. It is written against
// VerifyEssentialFuncs rather than a list of names so that a function added
// upstream fails here rather than when a configuration happens to use it.
func TestEssentialFuncs(t *testing.T) {
	if err := permissions.VerifyEssentialFuncs(
		cmdperms.Registry(), permissions.DefaultRegistry()); err != nil {
		t.Fatalf("the registry does not provide the essential vocabulary: %v", err)
	}
}

// TestRegistryCoversSBPL records that every fragment the sbpl package can emit
// is reachable from a configuration. A fragment with no permission function
// behind it cannot be asked for, which is a gap in this package rather than in
// sbpl.
func TestRegistryCoversSBPL(t *testing.T) {
	reg := cmdperms.Registry()
	for _, fn := range []string{
		permissions.FuncReadRegex,
		permissions.FuncWriteRegex,
		permissions.FuncExecRegex,
		permissions.FuncNetConnect, permissions.FuncSignal,
		cmdperms.FuncMachLookup, cmdperms.FuncProcess,
	} {
		if reg.Get(fn) == nil {
			t.Errorf("%v is not registered", fn)
		}
	}
}

// compilePolicy compiles one action's permissions and returns the Policy.
func compilePolicy(t *testing.T, perms ...string) *permissions.Policy {
	t.Helper()
	var spec strings.Builder
	spec.WriteString("allow:\n  - name: test\n    match: '^cmd'\n    permissions:\n")
	for _, p := range perms {
		// Quoted because a permission written with the ! form would otherwise
		// be read as a YAML tag.
		fmt.Fprintf(&spec, "      - %q\n", p)
	}
	cfg, err := permissions.ParseYAML([]byte(spec.String()))
	if err != nil {
		t.Fatalf("parsing %v: %v", spec.String(), err)
	}
	pol, err := cmdperms.Compile(context.Background(), cfg)
	if err != nil {
		t.Fatalf("compiling %v: %v", spec.String(), err)
	}
	return pol
}

// compile compiles one action's permissions and returns the decision for it.
func compile(t *testing.T, perms ...string) *permissions.Decision {
	t.Helper()
	pol := compilePolicy(t, perms...)
	dec, err := pol.CheckAction(context.Background(), []string{"cmd"}, nil)
	if err != nil {
		t.Fatalf("deciding: %v", err)
	}
	if !dec.Allowed() {
		t.Fatalf("the action was not allowed: %v", dec.Reason())
	}
	return dec
}

// compileErr compiles one permission expecting the configuration to be
// refused, and returns the error.
func compileErr(t *testing.T, perm string) error {
	t.Helper()
	spec := fmt.Sprintf(
		"allow:\n  - name: test\n    match: '^cmd'\n    permissions:\n      - %q\n", perm)
	cfg, err := permissions.ParseYAML([]byte(spec))
	if err != nil {
		return err
	}
	_, err = cmdperms.Compile(context.Background(), cfg)
	if err == nil {
		t.Fatalf("%v: compiled, but it names something SBPL cannot carry", perm)
	}
	return err
}

// grants renders every allow permission of dec, in order, and returns the
// composed policy.
func grants(t *testing.T, dec *permissions.Decision) string {
	t.Helper()
	var fragments []string
	for _, p := range permissions.AllowOf[cmdperms.Fragment](dec) {
		rules, err := p.Allow()
		if err != nil {
			t.Fatalf("granting %v: %v", p, err)
		}
		fragments = append(fragments, rules)
	}
	for _, p := range permissions.DenyOf[cmdperms.Fragment](dec) {
		rules, err := p.Deny()
		if err != nil {
			t.Fatalf("withholding %v: %v", p, err)
		}
		fragments = append(fragments, rules)
	}
	loader, err := sbpl.Loader("/bin/echo")
	if err != nil {
		t.Fatalf("loader: %v", err)
	}
	// Compose validates every fragment, so a fragment this package renders
	// badly enough to corrupt a policy fails here.
	policy, err := sbpl.Compose(loader, fragments...)
	if err != nil {
		t.Fatalf("composing: %v", err)
	}
	return policy
}

func TestGrants(t *testing.T) {
	for _, tc := range []struct {
		perm string
		want []string
	}{
		{`read_regex('^/private/etc/app/.*\.conf$')`, []string{`(allow file-read* file-map-executable (regex #"^/private/etc/app/.*\.conf$"))`}},
		{"read_glob('/private/var/log/*.log')", []string{`(allow file-read* file-map-executable (regex #"^/private/var/log/[^/]*\.log$"))`}},
		{`write_regex('^/private/tmp/work/.*$')`, []string{`(allow file-write* (regex #"^/private/tmp/work/.*$"))`}},
		{"write_glob('/tmp/**')", []string{`(allow file-write* (regex #"^/private/tmp(/[^/]*)*$") (regex #"^/tmp(/[^/]*)*$"))`}},
		{`exec_regex('^/bin/echo$')`, []string{`(allow process-exec (regex #"^/bin/echo$"))`}},
		{"exec_glob('/usr/bin/*')", []string{`(allow process-exec (regex #"^/usr/bin/[^/]*$"))`}},
		{"net_connect('127.0.0.1:8080')", []string{`(allow network-outbound (remote tcp "localhost:8080"))`}},
		{"signal('process-group')", []string{`(allow signal (target pgrp))`}},
		{"signal('any')", []string{`(allow signal)`}},
		{"signal('others')", []string{`(allow signal)`}},
		{"signal('self')", []string{`(allow signal (target self))`}},
		{"mach_lookup('com.apple.logd')", []string{`(allow mach-lookup (global-name "com.apple.logd"))`}},
		{"process('fork')", []string{`(allow process-fork)`}},
		{"process('runtime')", []string{`(allow sysctl-read)`, `(allow ipc-posix-shm-read*)`}},
		{"process('stdio')", []string{`(literal "/dev/null")`}},
	} {
		got := grants(t, compile(t, tc.perm))
		for _, want := range tc.want {
			if !strings.Contains(got, want) {
				t.Errorf("%v: rendered policy is missing %v:\n%v", tc.perm, want, got)
			}
		}
	}
}

// TestSignalNoneGrantsNothing records that none renders no rule. It is not the
// same as omitting the permission: the configuration said so explicitly, and
// the absence of a rule is what saying so produces.
func TestSignalNoneGrantsNothing(t *testing.T) {
	dec := compile(t, "signal('none')")
	for _, p := range permissions.AllowOf[cmdperms.Fragment](dec) {
		rules, err := p.Allow()
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(rules) != "" {
			t.Errorf("signal('none') rendered %q, want nothing", rules)
		}
	}
}

// TestWithholding checks the exclusions, which have to be rendered after the
// grants to be exclusions at all: SBPL is last-match-wins.
func TestWithholding(t *testing.T) {
	policy := grants(t, compile(t,
		"read_glob('/private/tmp/**')",
		"!read_glob('/private/tmp/secret/**')",
		"!read_glob('/private/var/log/secret*.log')",
		"!write_glob('/private/tmp/ro/**')",
		`!write_regex('^/private/tmp/locked/.*$')`,
		"!exec_glob('/bin/rm')",
	))
	allow := strings.Index(policy, `(allow file-read* file-map-executable (regex #"^/private/tmp(/[^/]*)*$"))`)
	deny := strings.Index(policy, `(deny file-read* file-map-executable (regex #"^/private/tmp/secret(/[^/]*)*$"))`)
	switch {
	case allow < 0:
		t.Fatalf("the grant is missing:\n%v", policy)
	case deny < 0:
		t.Fatalf("the exclusion is missing:\n%v", policy)
	case deny < allow:
		t.Errorf("the exclusion precedes the grant, so the grant overrides it:\n%v", policy)
	}
	for _, want := range []string{
		`(deny file-read* file-map-executable (regex #"^/private/var/log/secret[^/]*\.log$"))`,
		`(deny file-write* (regex #"^/private/tmp/ro(/[^/]*)*$"))`,
		`(deny file-write* (regex #"^/private/tmp/locked/.*$"))`,
		`(deny process-exec (regex #"^/bin/rm$"))`,
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("missing %q in:\n%s", want, policy)
		}
	}
}

// TestCannotWithhold records the dimensions that are allow-lists with nothing
// to subtract from. Each is refused rather than ignored, because the
// alternative is a configuration that states a restriction and a policy that
// does not carry it.
func TestCannotWithhold(t *testing.T) {
	for _, perm := range []string{
		"!net_connect('127.0.0.1:8080')",
		"!signal('any')",
		"!mach_lookup('com.apple.logd')",
		"!process('fork')",
	} {
		dec := compile(t, perm)
		found := false
		for _, p := range permissions.DenyOf[cmdperms.Fragment](dec) {
			found = true
			if _, err := p.Deny(); !errors.Is(err, cmdperms.ErrCannotWithhold) {
				t.Errorf("%v: withheld with %v, want ErrCannotWithhold", perm, err)
			}
		}
		if !found {
			t.Errorf("%v: compiled to no deny permission", perm)
		}
	}
}

// TestCannotEnforce records what is refused when the configuration is
// compiled: a target SBPL has no way to write at all.
func TestCannotEnforce(t *testing.T) {
	for _, perm := range []string{
		"net_connect('example.com:443')",
		"net_connect('127.0.0.1:*')",
		"net_connect('udp://127.0.0.1:53')",
	} {
		if err := compileErr(t, perm); !errors.Is(err, cmdperms.ErrCannotEnforce) {
			t.Errorf("%v: refused with %v, want ErrCannotEnforce", perm, err)
		}
	}
}

// TestConfigurationErrors checks that what cannot appear in a rule is refused
// while the configuration is still in hand, rather than when a command is
// about to run.
func TestConfigurationErrors(t *testing.T) {
	for _, tc := range []struct {
		perm string
		want error
	}{
		{"read_regex()", cmdperms.ErrNoArguments},
		{"read_regex('')", permissions.ErrInvalidFileRegex},
		{"read_regex('[')", permissions.ErrInvalidFileRegex},
		{"read_regex('^/tmp/\n$')", sbpl.ErrInvalidRegex},
		{"read_glob('relative/*.log')", permissions.ErrInvalidFileGlob},
		{"exec_regex()", cmdperms.ErrNoArguments},
		{"process()", cmdperms.ErrNoArguments},
		{"process('sysctl_read')", cmdperms.ErrUnknownCapability},
		{"mach_lookup()", cmdperms.ErrNoArguments},
		{"mach_lookup('')", sbpl.ErrInvalidMachName},
		{"net_connect()", cmdperms.ErrNoArguments},
		{"net_connect('127.0.0.1:abc')", permissions.ErrInvalidNetTarget},
		{"signal()", cmdperms.ErrNoArguments},
		{"signal('self', 'others')", nil},
		{"signal('sideways')", permissions.ErrInvalidSignalTarget},
	} {
		err := compileErr(t, tc.perm)
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%v: refused with %v, want %v", tc.perm, err, tc.want)
		}
	}
}

// TestMatch checks that a compiled permission answers requests of its own kind
// and ignores the others, which is what keeps a rule about one dimension from
// deciding a question about another.
func TestMatch(t *testing.T) {
	ctx := context.Background()

	t.Run("filesystem", func(t *testing.T) {
		pol := compilePolicy(t, "read_glob('/private/tmp/**')")
		for _, tc := range []struct {
			req  permissions.Request
			want bool
		}{
			{permissions.FileRequest{Op: permissions.KindFileRead, Path: "/private/tmp/x"}, true},
			{permissions.FileRequest{Op: permissions.KindFileRead, Path: "/private/etc/hosts"}, false},
			{permissions.FileRequest{Op: permissions.KindFileRead, Path: "relative/path"}, false},
			{permissions.FileRequest{Op: permissions.KindFileWrite, Path: "/private/tmp/x"}, false},
			{permissions.FileRequest{Op: permissions.KindFileExec, Path: "/private/tmp/x"}, false},
			{cmdperms.MachRequest{Name: "com.apple.logd"}, false},
			{cmdperms.ProcessRequest{Capability: cmdperms.CapFork}, false},
		} {
			checkMatch(ctx, t, pol, tc.req, tc.want)
		}
	})

	t.Run("mach_lookup", func(t *testing.T) {
		pol := compilePolicy(t, "mach_lookup('com.apple.logd')")
		checkMatch(ctx, t, pol, cmdperms.MachRequest{Name: "com.apple.logd"}, true)
		checkMatch(ctx, t, pol, cmdperms.MachRequest{Name: "com.apple.other"}, false)
		checkMatch(ctx, t, pol, cmdperms.ProcessRequest{Capability: cmdperms.CapFork}, false)
	})

	t.Run("net_connect", func(t *testing.T) {
		pol := compilePolicy(t, "net_connect('127.0.0.1:8080')")
		checkMatch(ctx, t, pol, permissions.NetRequest{Network: permissions.NetTCP, Host: "127.0.0.1", Port: 8080}, true)
		checkMatch(ctx, t, pol, permissions.NetRequest{Network: permissions.NetTCP, Host: "localhost", Port: 8080}, true)
		checkMatch(ctx, t, pol, permissions.NetRequest{Host: "::1", Port: 8080}, true)
		checkMatch(ctx, t, pol, permissions.NetRequest{Network: permissions.NetTCP, Host: "127.0.0.1", Port: 9090}, false)
		checkMatch(ctx, t, pol, permissions.NetRequest{Network: permissions.NetUDP, Host: "127.0.0.1", Port: 8080}, false)
		checkMatch(ctx, t, pol, permissions.NetRequest{Network: permissions.NetTCP, Host: "10.0.0.1", Port: 8080}, false)
		checkMatch(ctx, t, pol, permissions.FileRequest{Op: permissions.KindFileRead, Path: "/private/tmp"}, false)
		checkMatch(ctx, t, pol, cmdperms.MachRequest{Name: "com.apple.logd"}, false)
	})

	t.Run("process", func(t *testing.T) {
		pol := compilePolicy(t, "process('fork', 'stdio')")
		checkMatch(ctx, t, pol, cmdperms.ProcessRequest{Capability: cmdperms.CapFork}, true)
		checkMatch(ctx, t, pol, cmdperms.ProcessRequest{Capability: cmdperms.CapStdio}, true)
		checkMatch(ctx, t, pol, cmdperms.ProcessRequest{Capability: cmdperms.CapRuntime}, false)
		checkMatch(ctx, t, pol, cmdperms.MachRequest{Name: "com.apple.logd"}, false)
	})

	t.Run("signal", func(t *testing.T) {
		nonePol := compilePolicy(t, "signal('none')")
		checkMatch(ctx, t, nonePol, permissions.SignalRequest{Target: permissions.ToSelf}, true)
		checkMatch(ctx, t, nonePol, permissions.SignalRequest{Target: permissions.ToGroupMember}, false)
		checkMatch(ctx, t, nonePol, permissions.SignalRequest{Target: permissions.ToOutsider}, false)

		pgrpPol := compilePolicy(t, "signal('process-group')")
		checkMatch(ctx, t, pgrpPol, permissions.SignalRequest{Target: permissions.ToSelf}, true)
		checkMatch(ctx, t, pgrpPol, permissions.SignalRequest{Target: permissions.ToGroupMember}, true)
		checkMatch(ctx, t, pgrpPol, permissions.SignalRequest{Target: permissions.ToOutsider}, false)

		othersPol := compilePolicy(t, "signal('others')")
		checkMatch(ctx, t, othersPol, permissions.SignalRequest{Target: permissions.ToSelf}, true)
		checkMatch(ctx, t, othersPol, permissions.SignalRequest{Target: permissions.ToOutsider}, true)
		checkMatch(ctx, t, othersPol, permissions.FileRequest{Op: permissions.KindFileRead, Path: "/private/tmp"}, false)
		checkMatch(ctx, t, othersPol, cmdperms.ProcessRequest{Capability: cmdperms.CapFork}, false)
	})

	t.Run("non-string registry arg", func(t *testing.T) {
		reg := cmdperms.Registry()
		for _, fn := range []string{
			permissions.FuncReadRegex,
			permissions.FuncWriteRegex,
			permissions.FuncExecRegex,
			permissions.FuncNetConnect,
			permissions.FuncSignal,
			cmdperms.FuncMachLookup,
			cmdperms.FuncProcess,
		} {
			factory := reg.Get(fn)
			if factory == nil {
				t.Fatalf("%s is not registered", fn)
			}
			_, err := factory(ctx, 123)
			if err == nil || !strings.Contains(err.Error(), "must be a string") || strings.Contains(err.Error(), "expected one or more") {
				t.Errorf("%s: got %v, want plain type error", fn, err)
			}
		}
	})
}

func checkMatch(ctx context.Context, t *testing.T, pol *permissions.Policy, req permissions.Request, want bool) {
	t.Helper()
	dec, err := pol.CheckAction(ctx, []string{"cmd"}, nil)
	if err != nil {
		t.Fatalf("CheckAction: %v", err)
	}
	allowed, _, err := dec.Permits(ctx, req)
	if err != nil {
		t.Fatalf("%#v: %v", req, err)
	}
	if allowed != want {
		t.Errorf("%#v: allowed=%v, want %v", req, allowed, want)
	}
}

// TestCompileNeedsNoRegistries records that Compile wires the essential
// vocabulary itself, so a caller starting from a configuration supplies
// nothing.
func TestCompileNeedsNoRegistries(t *testing.T) {
	cfg, err := permissions.ParseYAML([]byte(
		"allow:\n  - name: t\n    match: '^cmd'\n    permissions:\n      - \"exec_glob('/bin/echo')\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cmdperms.Compile(context.Background(), cfg); err != nil {
		t.Fatalf("Compile: %v", err)
	}
}

// TestSBPLOrdering records the ordering SBPL renders in, which is the whole of
// why it is a function rather than a loop at each call site: SBPL is
// last-match-wins, so every grant has to precede every withholding.
func TestSBPLOrdering(t *testing.T) {
	cfg, err := permissions.ParseYAML([]byte(`
allow:
  - name: test
    match: '^/bin/echo$'
    permissions:
      - "exec_glob('/bin/echo')"
      - "read_glob('/private/etc/**')"
      - "!read_glob('/private/etc/hosts')"
`))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := cmdperms.Compile(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	profile, _, err := cmdperms.Eval(context.Background(), pol, permissions.ActionRequest{Argv: []string{"/bin/echo"}}, nil)
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	if n := strings.Count(profile, "(deny default)"); n != 1 {
		t.Errorf("got %v (deny default) lines, want 1", n)
	}
	allow := strings.Index(profile, `(allow file-read* file-map-executable (regex #"^/private/etc(/[^/]*)*$"))`)
	deny := strings.Index(profile, `(deny file-read* file-map-executable (regex #"^/private/etc/hosts$"))`)
	switch {
	case allow < 0 || deny < 0:
		t.Fatalf("a rule is missing:\n%v", profile)
	case deny < allow:
		t.Errorf("the exclusion precedes its grant:\n%v", profile)
	}
}

// TestSBPLNeedsACommand records that there is no profile without one: the
// loader fragment is rendered for Argv()[0].
func TestSBPLNeedsACommand(t *testing.T) {
	if _, err := cmdperms.SBPL(&permissions.Decision{}); !errors.Is(err, cmdperms.ErrNoCommand) {
		t.Errorf("got %v, want ErrNoCommand", err)
	}
	if _, err := cmdperms.SBPL(nil); !errors.Is(err, cmdperms.ErrNoCommand) {
		t.Errorf("nil: got %v, want ErrNoCommand", err)
	}
}

func TestRegexMatchingAndMisorderedRegistry(t *testing.T) {
	ctx := context.Background()
	pol := compilePolicy(t,
		`read_glob('/var/log/*.log')`,
		`!read_glob('/var/log/secret*.log')`,
		`write_regex('^/tmp/work/.*$')`,
	)
	checkMatch(ctx, t, pol, permissions.FileRequest{Op: permissions.KindFileRead, Path: "/var/log/app.log"}, true)
	checkMatch(ctx, t, pol, permissions.FileRequest{Op: permissions.KindFileRead, Path: "/var/log/secret1.log"}, false)
	checkMatch(ctx, t, pol, permissions.FileRequest{Op: permissions.KindFileWrite, Path: "/tmp/work/out.txt"}, true)
	checkMatch(ctx, t, pol, permissions.FileRequest{Op: permissions.KindFileWrite, Path: "/var/log/app.log"}, false)

	// Compiling with DefaultRegistry ahead of cmdperms.Registry leaves
	// *permissions.FileRegexPermission in the decision; SBPL must refuse it
	// rather than silently dropping the rule.
	cfg, err := permissions.ParseYAML([]byte(
		"allow:\n  - name: t\n    match: '^cmd'\n    permissions:\n      - \"read_glob('/var/log/*.log')\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	pol, err = cfg.Compile(ctx, permissions.DefaultRegistry(), cmdperms.Registry())
	if err != nil {
		t.Fatal(err)
	}
	badDec, err := pol.CheckAction(ctx, []string{"cmd"}, nil)
	if err != nil || !badDec.Allowed() {
		t.Fatalf("%+v, %v", badDec, err)
	}
	if _, err := cmdperms.SBPL(badDec); !errors.Is(err, cmdperms.ErrCannotEnforce) {
		t.Errorf("SBPL with DefaultRegistry-first FileRegexPermission: got %v, want ErrCannotEnforce", err)
	}
}

func TestDecisionSingleUse(t *testing.T) {
	ctx := context.Background()
	cfg, err := permissions.ParseYAML([]byte(`
allow:
  - name: echo
    match: '^/bin/echo$'
    permissions:
      - "exec_glob('/bin/echo')"
`))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := cmdperms.Compile(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}

	_, dec, err := cmdperms.Eval(ctx, pol, permissions.ActionRequest{Argv: []string{"/bin/echo"}}, nil)
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	if dec.Allowed() {
		t.Errorf("dec.Allowed() = true on second call after Eval, want false")
	}
	if got := dec.Allow(); got != nil {
		t.Errorf("dec.Allow() = %v after Eval, want nil", got)
	}
	if got := dec.Argv(); got != nil {
		t.Errorf("dec.Argv() = %v after Eval, want nil", got)
	}
	if got := dec.Deny(); got != nil {
		t.Errorf("dec.Deny() = %v after Eval, want nil", got)
	}

	dec2, err := pol.CheckAction(ctx, []string{"/bin/echo"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cmdperms.SBPL(dec2); err != nil {
		t.Fatalf("SBPL: %v", err)
	}
	if got := dec2.Allow(); got != nil {
		t.Errorf("dec2.Allow() = %v after SBPL, want nil", got)
	}
	if got := dec2.Argv(); got != nil {
		t.Errorf("dec2.Argv() = %v after SBPL, want nil", got)
	}
}

func TestUseAnotherAction(t *testing.T) {
	ctx := context.Background()
	cfg, err := permissions.ParseYAML([]byte(`
allow:
  - name: base-echo
    match: '^/bin/echo$'
    permissions:
      - "read_glob('/private/tmp/**')"
  - name: wrapper
    match: '^/bin/sh$'
    permissions:
      - "use('base-echo')"
`))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := cmdperms.Compile(ctx, cfg)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	profile, _, err := cmdperms.Eval(ctx, pol, permissions.ActionRequest{Argv: []string{"/bin/sh"}}, nil)
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	if !strings.Contains(profile, `(allow file-read* file-map-executable (regex #"^/private/tmp(/[^/]*)*$"))`) {
		t.Errorf("missing inherited read_glob in profile:\n%s", profile)
	}
}

func TestSubcommandActions(t *testing.T) {
	ctx := context.Background()
	cfg, err := permissions.ParseYAML([]byte(`
permissions:
  shared:
    - "read_glob('/private/tmp/**')"
    - "process('stdio')"
allow:
  - name: helper
    match: '^/usr/local/bin/helper$'
    permissions:
      - "use('shared')"
  - name: parent
    match: '^/bin/sh$'
    permissions:
      - "use('shared')"
      - "action('helper')"
      - "action('^/bin/echo$')"
      - "!action('^/bin/rm$')"
`))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := cmdperms.Compile(ctx, cfg)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	profile, _, err := cmdperms.Eval(ctx, pol, permissions.ActionRequest{Argv: []string{"/bin/sh"}}, nil)
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	for _, want := range []string{
		"(allow process-fork)",
		`(allow process-exec (regex #"^/usr/local/bin/helper$"))`,
		`(allow process-exec (regex #"^/bin/echo$"))`,
		`(deny process-exec (regex #"^/bin/rm$"))`,
	} {
		if !strings.Contains(profile, want) {
			t.Errorf("profile missing %q:\n%s", want, profile)
		}
	}
	for _, tc := range []struct {
		req  permissions.Request
		want bool
	}{
		{permissions.ActionRequest{Name: "helper"}, true},
		{permissions.ActionRequest{Argv: []string{"/usr/local/bin/helper"}}, true},
		{permissions.ActionRequest{Argv: []string{"/bin/echo"}}, true},
		{permissions.ActionRequest{Argv: []string{"/bin/rm"}}, false},
	} {
		d, err := pol.CheckAction(ctx, []string{"/bin/sh"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		allowed, _, err := d.Permits(ctx, tc.req)
		if err != nil || allowed != tc.want {
			t.Errorf("%#v: allowed=%v, want %v (err=%v)", tc.req, allowed, tc.want, err)
		}
	}
}

func TestSubcommandActionErrors(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		yaml string
	}{
		{
			name: "subcommand grows permissions",
			yaml: `
allow:
  - name: helper
    match: '^/usr/local/bin/helper$'
    permissions:
      - "read_glob('/private/tmp/**')"
      - "write_glob('/private/tmp/**')"
  - name: parent
    match: '^/bin/sh$'
    permissions:
      - "read_glob('/private/tmp/**')"
      - "action('helper')"
`,
		},
		{
			name: "subcommand narrows permissions",
			yaml: `
allow:
  - name: helper
    match: '^/usr/local/bin/helper$'
    permissions:
      - "read_glob('/private/tmp/**')"
  - name: parent
    match: '^/bin/sh$'
    permissions:
      - "read_glob('/private/tmp/**')"
      - "write_glob('/private/tmp/**')"
      - "action('helper')"
`,
		},
		{
			name: "subcommand restricts args",
			yaml: `
allow:
  - name: git-status
    match:
      program: '^/usr/bin/git$'
      args: ['^status$']
    permissions:
      - "read_glob('/private/tmp/**')"
  - name: parent
    match: '^/bin/sh$'
    permissions:
      - "read_glob('/private/tmp/**')"
      - "action('git-status')"
`,
		},
		{
			name: "action regex restricts args",
			yaml: `
allow:
  - name: parent
    match: '^/bin/sh$'
    permissions:
      - "action('^/usr/bin/git\\s+status$')"
`,
		},
		{
			name: "unknown non-path action",
			yaml: `
allow:
  - name: parent
    match: '^/bin/sh$'
    permissions:
      - "action('missing-action')"
`,
		},
		{
			name: "conflicts with deny action",
			yaml: `
deny:
  - name: no-rm
    match: '^/bin/rm$'
allow:
  - name: parent
    match: '^/bin/sh$'
    permissions:
      - "action('^/bin/rm$')"
`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := permissions.ParseYAML([]byte(tc.yaml))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cmdperms.Compile(ctx, cfg); !errors.Is(err, cmdperms.ErrCannotEnforce) {
				t.Errorf("got %v, want ErrCannotEnforce", err)
			}
		})
	}
}
