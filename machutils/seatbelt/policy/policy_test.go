// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package policy_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt"
	"cloudeng.io/macos/machutils/seatbelt/policy"
)

// decide compiles spec and returns the decision for argv.
func decide(t *testing.T, spec string, argv ...string) permissions.Decision {
	t.Helper()
	ctx := context.Background()
	cfg, err := permissions.ParseYAML([]byte(spec))
	if err != nil {
		t.Fatalf("parsing the configuration: %v", err)
	}
	pol, err := cfg.Compile(ctx, permissions.DefaultRegistry(), policy.Registry())
	if err != nil {
		t.Fatalf("compiling the configuration: %v", err)
	}
	dec, err := pol.CheckAction(ctx, argv, nil)
	if err != nil {
		t.Fatalf("checking %v: %v", argv, err)
	}
	return dec
}

// compileErr compiles spec and returns the error, failing if there is none.
func compileErr(t *testing.T, spec string) error {
	t.Helper()
	ctx := context.Background()
	cfg, err := permissions.ParseYAML([]byte(spec))
	if err != nil {
		return err
	}
	if _, err = cfg.Compile(ctx, permissions.DefaultRegistry(), policy.Registry()); err == nil {
		t.Fatalf("expected an error compiling\n%v", spec)
	}
	return err
}

// TestRegistryProvidesTheContract verifies that every essential function the
// permissions package defines is provided, by this package or by the default
// registry beside it. It is the check that makes the contract more than a
// convention: a function added there without an implementation here fails this
// test rather than failing at the first configuration that uses it.
func TestRegistryProvidesTheContract(t *testing.T) {
	if err := permissions.VerifyEssentialFuncs(
		permissions.DefaultRegistry(), policy.Registry()); err != nil {
		t.Error(err)
	}
	// Everything this package implements is implemented here, so nothing is
	// left to the refusals of permissions.UnsupportedFuncs.
	for _, f := range permissions.EssentialFuncs {
		if f.Builtin {
			continue
		}
		if policy.Registry().Get(f.Name) == nil {
			t.Errorf("%v is not registered", f.Name)
		}
	}
}

// TestProfile verifies that a configuration becomes the profile it describes,
// in every dimension, and that the kinds do not leak into one another.
func TestProfile(t *testing.T) {
	const spec = `
actions:
  allow:
    - name: build
      match: '^build\b'
      permissions:
        - read_fs('/usr/lib')
        - read_file('/private/etc/hosts')
        - write_fs('/private/tmp/out')
        - exec_file('/bin/sh')
        - mach_lookup('com.apple.b', 'com.apple.a')
        - net_connect('127.0.0.1:9050', 'localhost:8080')
        - process('fork', 'stdio', 'sysctl_read')
        - '!write_fs("/private/tmp/out/keep")'
`
	prof, err := policy.Profile(decide(t, spec, "build"))
	if err != nil {
		t.Fatal(err)
	}
	sbpl, err := prof.SBPL()
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		`(version 1)`,
		`(deny default)`,
		`(allow process-fork)`,
		`(allow sysctl-read)`,
		`(allow mach-lookup (global-name "com.apple.a") (global-name "com.apple.b"))`,
		`(allow file-read-metadata (path-ancestors "/bin/sh") (path-ancestors "/dev/dtracehelper") (path-ancestors "/dev/null") (path-ancestors "/dev/stderr") (path-ancestors "/dev/stdout") (path-ancestors "/dev/tty") (path-ancestors "/dev/urandom") (path-ancestors "/dev/zero") (path-ancestors "/private/etc/hosts") (path-ancestors "/private/tmp/out") (path-ancestors "/usr/lib"))`,
		`(allow file-read* file-map-executable (literal "/private/etc/hosts") (subpath "/usr/lib"))`,
		`(allow file-read* (literal "/"))`,
		`(allow file-write* (subpath "/private/tmp/out"))`,
		`(allow process-exec (literal "/bin/sh"))`,
		`(allow file-read* file-write-data file-ioctl (literal "/dev/null") (literal "/dev/zero") (literal "/dev/urandom") (literal "/dev/tty") (literal "/dev/stdout") (literal "/dev/stderr") (literal "/dev/dtracehelper"))`,
		`(allow network-outbound (remote tcp "localhost:8080"))`,
		`(allow network-outbound (remote tcp "localhost:9050"))`,
		`(deny file-write* (subpath "/private/tmp/out/keep"))`,
		"",
	}, "\n")
	if sbpl != want {
		t.Errorf("got\n%v\nwant\n%v", sbpl, want)
	}
	// Signals and ProcessInfo were not granted by this configuration, so they
	// are absent rather than implied by the others.
	if prof.Signal != seatbelt.NoSignals || prof.ProcessInfo || prof.POSIXShmRead {
		t.Errorf("got %+v, want only the capabilities the configuration named", prof)
	}
}

// TestProfileResolvesPaths verifies that a configuration naming a path through
// a symbolic link produces rules that match it. On macOS /tmp, /var and /etc
// are all links, so a configuration written the way a person would write it
// names paths that match nothing until they are resolved.
func TestProfileResolvesPaths(t *testing.T) {
	resolved, err := filepath.EvalSymlinks("/tmp")
	if err != nil || resolved == "/tmp" {
		t.Skip("/tmp is not a symbolic link on this platform")
	}
	const spec = `
actions:
  allow:
    - match: '^build\b'
      permissions:
        - write_fs('/tmp/project')
`
	prof, err := policy.Profile(decide(t, spec, "build"))
	if err != nil {
		t.Fatal(err)
	}
	sbpl, err := prof.SBPL()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`(allow file-write* (subpath "` + resolved + `/project"))`,
		// The spelling the configuration used has to be traversable too.
		`(path-ancestors "/tmp/project")`,
	} {
		if !strings.Contains(sbpl, want) {
			t.Errorf("got\n%v\nwant it to contain %v", sbpl, want)
		}
	}
}

// TestCheck verifies that a decision can be asked what it permits without
// applying anything, and that a deny rule is answered before an allow rule so
// that a withheld path inside a granted tree comes back denied.
func TestCheck(t *testing.T) {
	const spec = `
actions:
  allow:
    - match: '^build\b'
      permissions:
        - read_fs('/private/tmp/project')
        - '!read_file("/private/tmp/project/.env")'
        - write_fs('/private/tmp/project/out')
        - exec_file('/bin/sh')
        - net_connect('127.0.0.1:9050')
        - process('fork')
`
	ctx := context.Background()
	dec := decide(t, spec, "build")

	for _, tc := range []struct {
		name string
		req  permissions.Request
		want bool
	}{
		{"a read in the granted tree",
			permissions.FileRequest{Op: permissions.KindFileRead, Path: "/private/tmp/project/main.go"}, true},
		{"a read of the withheld file",
			permissions.FileRequest{Op: permissions.KindFileRead, Path: "/private/tmp/project/.env"}, false},
		{"a read outside the granted tree",
			permissions.FileRequest{Op: permissions.KindFileRead, Path: "/private/etc/hosts"}, false},
		{"a write in the writable tree",
			permissions.FileRequest{Op: permissions.KindFileWrite, Path: "/private/tmp/project/out/x"}, true},
		{"a write that is only readable",
			permissions.FileRequest{Op: permissions.KindFileWrite, Path: "/private/tmp/project/main.go"}, false},
		{"executing the permitted binary",
			permissions.FileRequest{Op: permissions.KindFileExec, Path: "/bin/sh"}, true},
		{"executing anything else",
			permissions.FileRequest{Op: permissions.KindFileExec, Path: "/bin/cat"}, false},
		{"the granted port",
			permissions.NetRequest{Network: permissions.NetTCP, Host: "127.0.0.1", Port: 9050}, true},
		// The profile grants the port on the loopback interface however a
		// connection names it, so the answer follows the interface rather than
		// the spelling the configuration happened to use.
		{"the granted port by name",
			permissions.NetRequest{Network: permissions.NetTCP, Host: "localhost", Port: 9050}, true},
		{"any other port",
			permissions.NetRequest{Network: permissions.NetTCP, Host: "127.0.0.1", Port: 9051}, false},
		{"the granted port anywhere else",
			permissions.NetRequest{Network: permissions.NetTCP, Host: "10.0.0.1", Port: 9050}, false},
		{"the granted port over UDP",
			permissions.NetRequest{Network: permissions.NetUDP, Host: "127.0.0.1", Port: 9050}, false},
		{"a granted capability", policy.ProcessRequest{Capability: policy.CapFork}, true},
		{"a capability that was not granted", policy.ProcessRequest{Capability: policy.CapStdio}, false},
		{"a mach service, none having been granted", policy.MachRequest{Name: "com.apple.a"}, false},
	} {
		got, err := dec.Check(ctx, tc.req)
		if err != nil {
			t.Fatalf("%v: %v", tc.name, err)
		}
		if got.Allowed != tc.want {
			t.Errorf("%v: got %v (%v), want %v", tc.name, got.Allowed, got.Reason, tc.want)
		}
	}

	t.Run("a path reached through a symbolic link", func(t *testing.T) {
		// The request is answered about the file, not about the spelling, so
		// a question asked with an unresolved path gets the same answer.
		if resolved, err := filepath.EvalSymlinks("/tmp"); err != nil || resolved != "/private/tmp" {
			t.Skip("/tmp does not resolve to /private/tmp on this platform")
		}
		got, err := dec.Check(ctx,
			permissions.FileRequest{Op: permissions.KindFileRead, Path: "/tmp/project/main.go"})
		if err != nil {
			t.Fatal(err)
		}
		if !got.Allowed {
			t.Errorf("got %v (%v), want it to be permitted", got.Allowed, got.Reason)
		}
	})
}

// TestCompose verifies the composition order: a baseline widens, a bound
// cannot, and an exclusion survives both.
func TestCompose(t *testing.T) {
	const spec = `
actions:
  allow:
    - match: '^build\b'
      permissions:
        - write_fs('/private/tmp')
        - '!read_fs("/private/tmp/project/.secrets")'
`
	dec := decide(t, spec, "build")

	bound := seatbelt.Baseline()
	bound.Write = seatbelt.Access{Allow: seatbelt.Subtree("/private/tmp/project")}

	prof, err := policy.Compose(seatbelt.Baseline(), dec, bound)
	if err != nil {
		t.Fatal(err)
	}
	sbpl, err := prof.SBPL()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		// The baseline supplies what the configuration did not mention.
		`(allow process-fork)`,
		// The bound narrows what the configuration asked for.
		`(allow file-write* (subpath "/private/tmp/project"))`,
		// The exclusion survives a merge with a baseline that reads
		// everything and an intersection with a bound that withholds nothing.
		`(deny file-read* file-map-executable (subpath "/private/tmp/project/.secrets"))`,
	} {
		if !strings.Contains(sbpl, want) {
			t.Errorf("got\n%v\nwant it to contain %v", sbpl, want)
		}
	}
}

// TestComposeRefusesADenial verifies that there is no profile for a command
// that may not run, since a caller that treated a denial as a profile would
// run the command confined rather than not at all.
func TestComposeRefusesADenial(t *testing.T) {
	const spec = `
actions:
  deny:
    - name: no-push
      match: '^git\s+push\b'
  allow:
    - match: '^git\s+status$'
      permissions:
        - process('fork')
`
	for _, argv := range [][]string{{"git", "push"}, {"curl", "example.com"}} {
		dec := decide(t, spec, argv...)
		if _, err := policy.Profile(dec); !errors.Is(err, policy.ErrNotAllowed) {
			t.Errorf("%v: got %v, want %v", argv, err, policy.ErrNotAllowed)
		}
		if _, err := policy.Compose(seatbelt.Baseline(), dec); !errors.Is(err, policy.ErrNotAllowed) {
			t.Errorf("%v: got %v, want %v", argv, err, policy.ErrNotAllowed)
		}
	}
}

// TestWithholdRefused verifies that withholding something a profile cannot
// express is refused rather than ignored. A profile can exclude paths from
// what it grants; it has no way to grant every Mach service except one.
func TestWithholdRefused(t *testing.T) {
	for _, expr := range []string{
		`'!mach_lookup("com.apple.lsd.mapdb")'`,
		`'!net_connect("127.0.0.1:9050")'`,
		`'!process("fork")'`,
	} {
		spec := "actions:\n  allow:\n    - match: '^build\\b'\n      permissions:\n        - " + expr + "\n"
		dec := decide(t, spec, "build")
		_, err := policy.Profile(dec)
		if !errors.Is(err, policy.ErrCannotWithhold) {
			t.Errorf("%v: got %v, want %v", expr, err, policy.ErrCannotWithhold)
		}
		if !strings.Contains(err.Error(), "(") {
			t.Errorf("%v: got %v, want it to name the expression", expr, err)
		}
	}
}

// TestInvalidConfigurations verifies that a configuration which cannot be
// carried out is refused when it is compiled rather than when a command is
// run. Each of these would otherwise produce a profile granting less than the
// configuration said, and nothing would report it.
func TestInvalidConfigurations(t *testing.T) {
	for _, tc := range []struct {
		name string
		expr string
		want string
	}{
		{"a relative path", `read_fs('usr/lib')`, "not absolute"},
		{"a path that cannot be rendered", `read_fs('/tmp/a"b')`, "cannot be represented"},
		{"no paths at all", `read_fs()`, "at least one path"},
		{"a misspelled capability", `process('forrk')`, "unknown process capability"},
		{"no capabilities", `process()`, "at least one of"},
		{"a target with no port", `net_connect('127.0.0.1')`, "host:port"},
		{"a port that is not a number", `net_connect('127.0.0.1:http')`, "invalid port"},
		{"a port out of range", `net_connect('127.0.0.1:65536')`, "invalid port"},
		{"no targets at all", `net_connect()`, "at least one target"},
		// A target this implementation cannot enforce is refused rather than
		// narrowed to what it can, which would confine less than was written.
		{"a host that is not the loopback interface", `net_connect('10.0.0.1:443')`,
			"loopback interface only"},
		{"any host at all", `net_connect('*:443')`, "loopback interface only"},
		{"a protocol a profile cannot confine", `net_connect('udp://127.0.0.1:53')`, "TCP only"},
		{"every port on the loopback interface", `net_connect('127.0.0.1:*')`,
			"names the ports it permits"},
		{"a mach name with a space", `mach_lookup('com apple')`, "invalid mach service name"},
		{"no mach names", `mach_lookup()`, "at least one service name"},
	} {
		spec := "actions:\n  allow:\n    - match: '^build\\b'\n      permissions:\n        - \"" +
			strings.ReplaceAll(tc.expr, `"`, `\"`) + "\"\n"
		err := compileErr(t, spec)
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: got %v, want it to mention %v", tc.name, err, tc.want)
		}
	}
}

// TestDescribe verifies that the expressions which built a profile can be
// recovered, and that permissions belonging to other registries are left out
// rather than misreported.
func TestDescribe(t *testing.T) {
	const spec = `
actions:
  allow:
    - match: '^build\b'
      permissions:
        - env_allow('^PATH$')
        - env_rm('^AWS_.*$')
        - read_fs('/usr/lib', '/usr/share')
        - '!read_file("/private/etc/hosts")'
`
	granted, withheld := policy.Describe(decide(t, spec, "build"))
	if want := []string{`read_fs('/usr/lib', '/usr/share')`}; !slices.Equal(granted, want) {
		t.Errorf("granted: got %v, want %v", granted, want)
	}
	if want := []string{`read_file('/private/etc/hosts')`}; !slices.Equal(withheld, want) {
		t.Errorf("withheld: got %v, want %v", withheld, want)
	}
}

// TestRegistryRejectsNonStringArgs verifies that calling registered factories
// directly with non-string arguments returns an error instead of silently
// dropping them.
func TestRegistryRejectsNonStringArgs(t *testing.T) {
	ctx := context.Background()
	reg := policy.Registry()
	for _, tc := range []struct {
		name string
		args []any
	}{
		{permissions.FuncReadFS, []any{"/tmp", 123}},
		{permissions.FuncNetConnect, []any{"127.0.0.1:8080", 9050}},
		{"mach_lookup", []any{"com.apple.a", 123}},
		{"process", []any{"fork", true}},
	} {
		factory := reg.Get(tc.name)
		if factory == nil {
			t.Fatalf("%v is not registered", tc.name)
		}
		if _, err := factory(ctx, tc.args...); err == nil || !strings.Contains(err.Error(), "must be a string") {
			t.Errorf("%v(%v): got %v, want 'must be a string' error", tc.name, tc.args, err)
		}
	}
}
