// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

// Command seatbelt runs commands under seatbelt policies described by
// a cloudeng.io/cmdutil/permissions configuration, and answers the pre-tool
// hooks of agent harnesses so that the commands an agent runs are confined by
// the kernel rather than by a pattern match.
//
// The exec subcommand replaces itself with the command under the composed
// profile; the run subcommand runs the command as a child process, which lets
// it stay alive alongside it to serve the local network proxy the matched
// action's netacl rules are enforced by.
//
// The hook subcommand answers a PreToolUse hook by making the same decision and
// then rewriting the command to run under run, which is what turns a decision a
// harness need not respect into a policy the kernel does. It rewrites to run
// rather than exec because a harness may hand it a command line with netacl
// rules, and enforcing those needs a process left over to proxy them.
package main

import (
	"context"
	"fmt"
	"os"

	"cloudeng.io/cmdutil/cmdconfig"
	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/cmdutil/subcmd"
	"cloudeng.io/macos/cmd/seatbelt/internal/helper"
)

const cmdSpec = `name: seatbelt
summary: |-
  run commands under seatbelt policies described by a permissions configuration.

  A configuration names actions, matched by regular expression against the argv
  of the command to be run, and the permissions each one is granted. The argv
  matched is the argv run, with nothing implied and nothing added: a shell
  command line is passed as "/bin/sh -c <line>" and its pattern sees the shell
  as well as the line.

  Matching is not a boundary and is not meant to be one: it selects a policy,
  and the kernel then enforces that policy on the syscalls the command makes,
  whatever its command line said. An argv no action matches is refused.
commands:
  - name: run
    summary: |-
      apply the policy for a command line and run it as a child process. If the
      matched action has network ACLs, a local HTTP/CONNECT proxy is started
      automatically unless disabled with --no-proxy.
    arguments:
      - <command>
      - <arguments>...
  - name: exec
    summary: |-
      apply the policy for a command line and replace this process with it. The
      command is replaced by itself under the composed profile, so its exit
      status and output are its own.
    arguments:
      - <command>
      - <arguments>...
  - name: hook
    summary: |-
      answer a PreToolUse hook read as JSON on stdin, writing the decision to
      stdout. Both the Claude Code and Antigravity dialects are recognised. An
      allowed command is rewritten to run under the run subcommand, so that the
      decision is enforced rather than advisory.
  - name: profile
    summary: |-
      print the profile a command line would run under, without running it. The
      output is the SBPL the kernel would be given, which is also the record of
      what the command was allowed to do.
    arguments:
      - <command>
      - <arguments>...
  - name: install
    summary: |-
      configure an agent harness to run its pre-tool hook through this binary,
      which is what puts the hook subcommand in the path of every command the
      agent runs. Naming no target is an error rather than a no-op.
  - name: helper
    summary: |-
      apply a profile read from a file descriptor and become the command. This
      is for a caller that composes a profile itself and wants it applied to one
      command: it takes no decisions and reads no configuration, and it can only
      remove access from the process that runs it, never add any. A Go caller
      needs none of it and should use the sbexec package, which re-execs the
      calling program instead.
    arguments:
      - <command>
      - <arguments>...
`

type globalFlags struct {
	Config cmdconfig.FilesFlag `subcmd:"config,config.yaml,configuration files as a comma separated list; a name without a directory is looked for on the configuration search path and a .json or .env suffix says what a file is. Naming any file replaces the default rather than adding to it"`
}

func cli() *subcmd.CommandSetYAML {
	cmd, err := subcmd.FromYAML([]byte(cmdSpec))
	if err != nil {
		panic(fmt.Errorf("failed to parse the command spec: %w", err))
	}
	var globals globalFlags
	fs := subcmd.NewFlagSet().MustRegisterFlagStruct(&globals, nil, nil)
	cmd.WithGlobalFlags(fs)

	cfgHook := cmdconfig.ConfigHook[permissions.Config]{
		Files:    &globals.Config,
		Spec:     cmdconfig.Spec{Path: cmdconfig.SearchPath(appDir)},
		Required: true,
	}

	cmd.Set("run").MustRunner(runCmd, &runFlags{})
	cmd.Set("run").MustAppendPreHooks(cfgHook.Run)
	cmd.Set("exec").MustRunner(execCmd, &ExecFlags{})
	cmd.Set("exec").MustAppendPreHooks(cfgHook.Run)
	cmd.Set("hook").MustRunner(hookCmd, &hookFlags{})
	cmd.Set("hook").MustAppendPreHooks(cfgHook.Run)
	cmd.Set("profile").MustRunner(profileCmd, &ExecFlags{})
	cmd.Set("profile").MustAppendPreHooks(cfgHook.Run)
	cmd.Set("install").MustRunner(installCmd, &installFlags{})
	cmd.Set("helper").MustRunner(helperCmd, &helper.Flags{})
	return cmd
}

func main() {
	// Before anything else: the helper subcommand is handed a profile on a
	// descriptor agreed in advance, and that number only means anything while
	// nothing else in this process has taken it. See helper.Capture.
	if err := helper.Capture(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	subcmd.Dispatch(context.Background(), cli())
}
