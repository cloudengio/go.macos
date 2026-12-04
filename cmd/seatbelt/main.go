// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

// Command seatbelt runs commands under seatbelt policies described by
// a cloudeng.io/cmdutil/permissions configuration, and answers the pre-tool
// hooks of agent harnesses so that the commands an agent runs are confined by
// the kernel rather than by a pattern match.
//
// The run subcommand is the enforcement point: it matches a command line
// against the configuration, composes the profile the matched action
// describes, applies it, and becomes the command. The hook subcommand answers
// a PreToolUse hook by making the same decision and then rewriting the command
// to run under run, which is what turns a decision a harness need not respect
// into a policy the kernel does.
package main

import (
	"context"
	"fmt"

	"cloudeng.io/cmdutil/subcmd"
)

const cmdSpec = `name: seatbelt
summary: |-
  run commands under seatbelt policies described by a permissions configuration.

  A configuration names actions, matched by regular expression against the argv
  of the command to be run, and the permissions each one is granted. The argv
  matched is the argv run, so under --shell a pattern sees the leading
  "/bin/sh -c" as well as the command line itself.

  Matching is not a boundary and is not meant to be one: it selects a policy,
  and the kernel then enforces that policy on the syscalls the command makes,
  whatever its command line said. An argv no action matches is refused.
commands:
  - name: run
    summary: |-
      apply the policy for a command line and run it. The command is replaced by
      itself under the composed profile, so its exit status and output are its own.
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
`

func cli() *subcmd.CommandSetYAML {
	cmd, err := subcmd.FromYAML([]byte(cmdSpec))
	if err != nil {
		panic(fmt.Errorf("failed to parse the command spec: %w", err))
	}
	cmd.Set("run").MustRunner(runCmd, &runFlags{})
	cmd.Set("hook").MustRunner(hookCmd, &hookFlags{})
	cmd.Set("profile").MustRunner(profileCmd, &runFlags{})
	return cmd
}

func main() {
	subcmd.Dispatch(context.Background(), cli())
}
