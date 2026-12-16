// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"

	"cloudeng.io/cmdutil/flags"
	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt"
	"cloudeng.io/macos/machutils/seatbelt/cmdperms"
	"cloudeng.io/macos/machutils/seatbelt/sbexec"
	"cloudeng.io/macos/machutils/seatbelt/sbpl"
	"cloudeng.io/webapp/webproxy"
)

// ExecFlags are the flags shared by exec, run, and profile.
//
// Exported, unlike every other flag type here, because runFlags embeds it and
// cloudeng.io/cmdutil/flags reflects over the embedded field to register what
// it holds: an unexported embedded struct panics there rather than registering
// nothing, so this name is load-bearing.
type ExecFlags struct {
	Print        bool            `subcmd:"print-profile,false,write the rendered profile and the permissions it came from to stderr before running the command"`
	Read         flags.Repeating `subcmd:"read,,additional read_glob patterns to allow (repeatable); relative paths are resolved against the current directory"`
	Write        flags.Repeating `subcmd:"write,,additional write_glob patterns to allow (repeatable); relative paths are resolved against the current directory"`
	ReadWrite    flags.Repeating `subcmd:"read-write,,additional read_write_glob patterns to allow (repeatable) that are both readable and writable; relative paths are resolved against the current directory"`
	Exec         flags.Repeating `subcmd:"exec,,additional exec_glob patterns to allow (repeatable); relative paths are resolved against the current directory"`
	Action       string          `subcmd:"action,,restrict matching to the named allow action"`
	ParentAction string          `subcmd:"parent-action,,restrict matching to child allow actions permitted by this named parent action"`
}

type runFlags struct {
	ExecFlags
	NoProxy bool `subcmd:"no-proxy,false,disable the automatic local network proxy even when the matched action has network ACLs"`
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
// --write, --read-write, or --exec glob flags and action scoping.
func compileFlags(ctx context.Context, fl *ExecFlags) (*seatbelt.Matcher, error) {
	for _, flag := range []struct {
		name   string
		values []string
	}{
		{"--read", fl.Read.Values},
		{"--write", fl.Write.Values},
		{"--read-write", fl.ReadWrite.Values},
		{"--exec", fl.Exec.Values},
	} {
		if slices.Contains(flag.values, "") {
			return nil, fmt.Errorf("%s: empty glob pattern", flag.name)
		}
	}
	var mods []func(*permissions.Config)
	if len(fl.Read.Values) > 0 || len(fl.Write.Values) > 0 || len(fl.ReadWrite.Values) > 0 || len(fl.Exec.Values) > 0 {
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
		if len(fl.ReadWrite.Values) > 0 {
			mods = append(mods, func(c *permissions.Config) {
				c.AllowReadWriteGlob(cwd, fl.ReadWrite.Values...)
			})
		}
		if len(fl.Exec.Values) > 0 {
			mods = append(mods, func(c *permissions.Config) {
				c.AllowExecGlob(cwd, fl.Exec.Values...)
			})
		}
	}
	m, _, err := compiledPolicyFromContextScoped(ctx, cmdperms.Scope{
		Action:       fl.Action,
		ParentAction: fl.ParentAction,
	}, mods...)
	return m, err
}

// execCmd applies the policy for a command line and replaces this process with it.
func execCmd(ctx context.Context, values any, args []string) error {
	fl, ok := values.(*ExecFlags)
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
	// argv rather than dec.Argv(): the decision's accessors are single-use and
	// there is nothing to gain from spending one on a value already to hand.
	return sbexec.Exec(profile, argv, env)
}

// runCmd applies the policy for a command line and runs it as a child process,
// starting a local network proxy when the matched action has network ACLs.
//
// The command's own exit status is this process's exit status, as it is for
// exec. exec gets that for free by replacing the process; run has to pass it
// on, and without it every command a harness runs through the hook would look
// like it exited 1 - which for grep, diff, or a test runner means something
// quite different from what happened.
func runCmd(ctx context.Context, values any, args []string) error {
	fl, ok := values.(*runFlags)
	if !ok {
		return fmt.Errorf("unexpected flag type %T", values)
	}
	code, err := runConfined(ctx, fl, args)
	if err != nil {
		return err
	}
	if code != 0 {
		// Reached only once runConfined's deferred proxy shutdown has unwound.
		os.Exit(code)
	}
	return nil
}

// exitCode is the status a caller should exit with for a finished command: its
// own, or the shell's 128+n for one a signal ended. An error that is not the
// command's exit status is returned for reporting instead.
//
// A profile that could not be applied arrives here as 126, which sbexec's
// re-exec'd child exits with after writing why to stderr, so "could not be
// confined" stays distinguishable from any status a command chooses itself.
func exitCode(err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return 0, err
	}
	if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal()), nil
	}
	return exitErr.ExitCode(), nil
}

// runConfined does the work of runCmd, returning the command's exit status so
// that every deferred close here has run before the caller exits with it.
func runConfined(ctx context.Context, fl *runFlags, args []string) (int, error) {
	argv, err := permissions.ParseCommandLine(args)
	if err != nil {
		return 0, err
	}
	m, err := compileFlags(ctx, &fl.ExecFlags)
	if err != nil {
		return 0, err
	}
	// The proxy is started from a decision hook because the grant that reaches
	// it is part of the profile, which cannot be rendered until the proxy has a
	// port.
	hook := func(ctx context.Context, dec *permissions.Decision) (seatbelt.Adjustment, error) {
		acls := dec.NetACLs()
		if len(acls) == 0 || fl.NoProxy {
			return seatbelt.Adjustment{}, nil
		}
		port, stopProxy, err := startWebProxy(ctx, acls...)
		if err != nil {
			return seatbelt.Adjustment{}, fmt.Errorf("starting network proxy: %w", err)
		}
		netFrag, err := sbpl.NetworkOutboundTCP(fmt.Sprintf("localhost:%d", port))
		if err != nil {
			stopProxy()
			return seatbelt.Adjustment{}, err
		}
		return seatbelt.Adjustment{
			AllowFragments: []string{netFrag},
			Env: func(env []string) []string {
				return withProxyEnv(env, fmt.Sprintf("http://127.0.0.1:%d", port))
			},
			Done: stopProxy,
		}, nil
	}
	opts := []seatbelt.StarterOption{seatbelt.WithDecisionHook(hook)}
	if fl.Print {
		opts = append(opts, seatbelt.WithProfileObserver(func(action string, env []string, profile string) {
			_ = writeProfile(os.Stderr, action, env, profile)
		}))
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // argv is checked by the starter
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	finish, err := m.Starter(opts...).Start(ctx, cmd)
	if err != nil {
		return 0, err
	}
	err = cmd.Wait()
	if finish != nil {
		finish()
	}
	return exitCode(err)
}

func startWebProxy(ctx context.Context, acls ...permissions.NetworkACLConfig) (int, func(), error) {
	proxyCtx, cancel := context.WithCancel(ctx)
	srv, err := webproxy.NewServer(proxyCtx, policyConfigFromNetACLs(acls...))
	if err != nil {
		cancel()
		return 0, nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		return 0, nil, err
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		cancel()
		return 0, nil, fmt.Errorf("unexpected listener address %T", ln.Addr())
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = srv.Serve(proxyCtx, ln, nil)
	}()
	return tcpAddr.Port, func() {
		cancel()
		wg.Wait()
	}, nil
}

func policyConfigFromNetACLs(acls ...permissions.NetworkACLConfig) webproxy.PolicyConfig {
	merged := permissions.MergeNetworkACLs(acls...)
	return webproxy.PolicyConfig{
		AllowDomains:     merged.Domains.Allow,
		DenyDomains:      merged.Domains.Deny,
		AllowIPs:         merged.IPs.Allow,
		DenyIPs:          merged.IPs.Deny,
		AllowPorts:       merged.Ports.Allow,
		DenyPorts:        merged.Ports.Deny,
		AllowURLPrefixes: merged.URLs.AllowPrefixes,
		DenyURLPrefixes:  merged.URLs.DenyPrefixes,
		AllowURLRegexps:  merged.URLs.AllowRegexps,
		DenyURLRegexps:   merged.URLs.DenyRegexps,
		AllowPrivateIPs:  merged.IPs.AllowPrivate,
		AllowRawIPs:      merged.IPs.AllowRaw,
		AllowAll:         merged.Domains.AllowAll || merged.IPs.AllowAll,
	}
}

// proxyEnvKeys are the variables set to the local proxy.
var proxyEnvKeys = []string{
	"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy",
}

// noProxyEnvKeys are dropped rather than set. An inherited NO_PROXY tells a
// client to bypass the proxy for hosts it names, and the profile grants nothing
// but the proxy's own port: bypassing it means a connection the kernel refuses,
// reported as a network error that says nothing about policy.
var noProxyEnvKeys = []string{"NO_PROXY", "no_proxy"}

func withProxyEnv(env []string, proxyURL string) []string {
	out := make([]string, 0, len(env)+len(proxyEnvKeys))
	for _, e := range env {
		name, _, _ := strings.Cut(e, "=")
		if slices.Contains(proxyEnvKeys, name) || slices.Contains(noProxyEnvKeys, name) {
			continue
		}
		out = append(out, e)
	}
	for _, k := range proxyEnvKeys {
		out = append(out, k+"="+proxyURL)
	}
	return out
}

// profileCmd prints what a command line would run under without running it.
func profileCmd(ctx context.Context, values any, args []string) error {
	fl, ok := values.(*ExecFlags)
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
