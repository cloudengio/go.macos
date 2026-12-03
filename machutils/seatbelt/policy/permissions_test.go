// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package policy_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt"
	"cloudeng.io/macos/machutils/seatbelt/policy"
)

// TestAllEssentialFileFuncsAndWithholding verifies all 6 filesystem permission
// functions (read/write/exec x subtree/literal) and their ! withholdings.
func TestAllEssentialFileFuncsAndWithholding(t *testing.T) {
	t.Parallel()
	const spec = `
actions:
  allow:
    - name: all
      match: '^run$'
      permissions:
        - read_fs('/usr')
        - '!read_file("/usr/secret")'
        - read_file('/private/etc/hosts')
        - write_fs('/private/tmp/w')
        - '!write_fs("/private/tmp/w/ro")'
        - write_file('/private/tmp/single')
        - '!write_file("/private/tmp/w/file-ro")'
        - exec_fs('/bin')
        - '!exec_file("/bin/rm")'
        - exec_file('/usr/bin/true')
        - '!exec_fs("/bin/sub")'
        - mach_lookup('com.apple.a')
        - net_connect('tcp://[::1]:8080', '127.0.0.2:9050')
        - process('fork', 'process_info', 'sysctl_read', 'posix_shm_read', 'stdio')
        - signal('others')
`
	ctx := context.Background()
	dec := decide(t, spec, "run")
	prof, err := policy.Profile(dec)
	if err != nil {
		t.Fatal(err)
	}
	if !prof.Fork || !prof.ProcessInfo || !prof.SysctlRead || !prof.POSIXShmRead || !prof.Stdio {
		t.Errorf("expected all process capabilities enabled, got %+v", prof)
	}
	if prof.Signal != seatbelt.AllSignals {
		t.Errorf("signal: got %v, want %v", prof.Signal, seatbelt.AllSignals)
	}

	for _, tc := range []struct {
		name string
		req  permissions.Request
		want bool
	}{
		{"read_fs", permissions.FileRequest{Op: permissions.KindFileRead, Path: "/usr/lib/dyld"}, true},
		{"!read_file", permissions.FileRequest{Op: permissions.KindFileRead, Path: "/usr/secret"}, false},
		{"read_file", permissions.FileRequest{Op: permissions.KindFileRead, Path: "/private/etc/hosts"}, true},
		{"write_fs", permissions.FileRequest{Op: permissions.KindFileWrite, Path: "/private/tmp/w/out"}, true},
		{"!write_fs", permissions.FileRequest{Op: permissions.KindFileWrite, Path: "/private/tmp/w/ro/x"}, false},
		{"write_file", permissions.FileRequest{Op: permissions.KindFileWrite, Path: "/private/tmp/single"}, true},
		{"!write_file", permissions.FileRequest{Op: permissions.KindFileWrite, Path: "/private/tmp/w/file-ro"}, false},
		{"exec_fs", permissions.FileRequest{Op: permissions.KindFileExec, Path: "/bin/sh"}, true},
		{"!exec_file", permissions.FileRequest{Op: permissions.KindFileExec, Path: "/bin/rm"}, false},
		{"exec_file", permissions.FileRequest{Op: permissions.KindFileExec, Path: "/usr/bin/true"}, true},
		{"!exec_fs", permissions.FileRequest{Op: permissions.KindFileExec, Path: "/bin/sub/tool"}, false},
		{"mach_lookup match", policy.MachRequest{Name: "com.apple.a"}, true},
		{"mach_lookup miss", policy.MachRequest{Name: "com.apple.b"}, false},
		{"net_connect ::1", permissions.NetRequest{Network: permissions.NetTCP, Host: "::1", Port: 8080}, true},
		{"net_connect empty network", permissions.NetRequest{Host: "127.0.0.1", Port: 9050}, true},
		{"net_connect unknown network", permissions.NetRequest{Network: "unix", Host: "127.0.0.1", Port: 9050}, false},
		{"process cap", policy.ProcessRequest{Capability: policy.CapPOSIXShmRead}, true},
	} {
		got, err := dec.Check(ctx, tc.req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got.Allowed != tc.want {
			t.Errorf("%s: got %v (%v), want %v", tc.name, got.Allowed, got.Reason, tc.want)
		}
	}
}

// TestSymlinkExecWithhold verifies that withholding a symlinked binary path
// refuses execution even when the resolved target directory is allowed.
func TestSymlinkExecWithhold(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	realBin := filepath.Join(dir, "real-bin")
	if err := os.WriteFile(realBin, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkBin := filepath.Join(dir, "link-bin")
	if err := os.Symlink(realBin, linkBin); err != nil {
		t.Fatal(err)
	}
	spec := "actions:\n  allow:\n    - match: '.'\n      permissions:\n" +
		"        - exec_fs('" + dir + "')\n" +
		"        - '!exec_file(\"" + linkBin + "\")'\n"
	p := compileSpec(t, spec, policy.WithBaseline())
	if _, err := p.Decide(context.Background(), policy.Command(realBin)); !errors.Is(err, policy.ErrCannotExec) {
		t.Errorf("realBin when linkBin is withheld: got %v, want %v", err, policy.ErrCannotExec)
	}
	if _, err := p.Decide(context.Background(), policy.Command(linkBin)); !errors.Is(err, policy.ErrCannotExec) {
		t.Errorf("linkBin when linkBin is withheld: got %v, want %v", err, policy.ErrCannotExec)
	}
}

// TestInvocationCornerCases verifies empty argv, empty Match fallback, and
// environment slice immutability.
func TestInvocationCornerCases(t *testing.T) {
	t.Parallel()
	const directSpec = `
actions:
  allow:
    - name: status
      match: '^/usr/bin/git\s+status'
      permissions:
        - exec_file('/usr/bin/git')
        - env_allow('^PATH$')
`
	p := compileSpec(t, directSpec, policy.WithBaseline())
	ctx := context.Background()

	if _, err := p.Decide(ctx, policy.Invocation{}); err == nil {
		t.Error("expected error for empty Invocation.Argv")
	}

	// Empty Match falls back to Argv.
	dec, err := p.Decide(ctx, policy.Invocation{
		Argv: []string{"/usr/bin/git", "status"},
		Env:  []string{"PATH=/usr/bin", "SECRET=x"},
	})
	if err != nil {
		t.Fatalf("empty Match fallback: %v", err)
	}
	if dec.Action != "status" {
		t.Errorf("got action %q, want status", dec.Action)
	}

	// Mutating the caller's slice after WithEnv does not mutate inv.Env.
	hostEnv := []string{"PATH=/usr/bin", "AWS_SECRET=nope"}
	inv := policy.Command("/usr/bin/git", "status").WithEnv(hostEnv)
	hostEnv[0] = "PATH=/evil"
	dec, err = p.Decide(ctx, inv)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(dec.Env, "PATH=/usr/bin") || slices.Contains(dec.Env, "PATH=/evil") {
		t.Errorf("WithEnv did not clone slice: %v", dec.Env)
	}
}

// FuzzNetConnectCompilation fuzzes net_connect targets and enforces that any
// accepted target is strictly loopback TCP with a valid port.
func FuzzNetConnectCompilation(f *testing.F) {
	f.Add("127.0.0.1:8080")
	f.Add("tcp://[::1]:443")
	f.Add("udp://127.0.0.1:53")
	f.Add("127.0.0.1:*")
	f.Add("*:8080")
	f.Add("0.0.0.0:8080")
	f.Add("10.0.0.1:443")
	f.Add("example.com:80")

	factory := policy.Registry().Get(permissions.FuncNetConnect)
	if factory == nil {
		f.Fatal("net_connect not registered")
	}
	ctx := context.Background()
	f.Fuzz(func(t *testing.T, target string) {
		perm, err := factory(ctx, target)
		if err != nil {
			return
		}
		if ok, _, err := perm.Match(ctx, permissions.NetRequest{
			Network: permissions.NetUDP, Host: "127.0.0.1", Port: 8080,
		}); err != nil || ok {
			t.Fatalf("UDP matched for target %q", target)
		}
		if ok, _, err := perm.Match(ctx, permissions.NetRequest{
			Network: permissions.NetTCP, Host: "10.0.0.1", Port: 8080,
		}); err != nil || ok {
			t.Fatalf("non-loopback host matched for target %q", target)
		}
	})
}

// FuzzDecideEnvIsolation fuzzes command lines and environment entries to ensure
// unallowed secrets never leak into Decision.Env and valid decisions always
// produce valid SBPL.
func FuzzDecideEnvIsolation(f *testing.F) {
	f.Add("git status --porcelain", "AWS_SECRET", "supersecret")
	f.Add("git status", "PATH", "/usr/bin")
	f.Add("git push origin", "HOME", "/Users/a")
	f.Add("rm -rf /", "GIT_CONFIG_GLOBAL", "/evil")

	const fuzzSpec = `
actions:
  allow:
    - name: status
      match: '^git status'
      permissions:
        - exec_file('/bin/sh', '/bin/bash', '/usr/bin/git')
        - read_fs('/private/tmp/project')
        - write_fs('/private/tmp/project/out')
        - process('fork')
        - env_allow('^PATH$', '^HOME$')
        - env_set('GIT_CONFIG_GLOBAL=/dev/null')
`
	p := compileSpec(f, fuzzSpec, policy.WithBaseline())
	ctx := context.Background()
	f.Fuzz(func(t *testing.T, line, envKey, envVal string) {
		if envKey == "" || strings.ContainsAny(envKey, "=\x00") || strings.ContainsRune(envVal, 0) {
			return
		}
		inv := shellInvocation(line).WithEnv([]string{
			"AWS_SECRET_ACCESS_KEY=secret",
			envKey + "=" + envVal,
		})
		dec, err := p.Decide(ctx, inv)
		if err != nil {
			return
		}
		for _, e := range dec.Env {
			k, _, _ := strings.Cut(e, "=")
			if k == "AWS_SECRET_ACCESS_KEY" {
				t.Fatalf("unallowed secret leaked into dec.Env: %v", dec.Env)
			}
			if k != "PATH" && k != "HOME" && k != "GIT_CONFIG_GLOBAL" {
				t.Fatalf("unexpected env var %q leaked into dec.Env: %v", k, dec.Env)
			}
		}
		sbpl, err := dec.SBPL()
		if err != nil {
			t.Fatalf("SBPL failed on valid decision: %v", err)
		}
		if !strings.Contains(sbpl, "(deny default)") {
			t.Fatalf("SBPL missing (deny default):\n%s", sbpl)
		}
	})
}
