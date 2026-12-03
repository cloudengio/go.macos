// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type hookFlags struct {
	Config string `subcmd:"config,,configuration files as a comma separated list parsed in order; a .json extension selects JSON"`
	Bound  string `subcmd:"bound,,optional configuration file whose matched action limits what any action can grant"`
	Self   string `subcmd:"self,,absolute path to this binary to use in the rewritten command; the running executable by default"`
	Decide bool   `subcmd:"decide-only,false,answer with a decision but do not rewrite the command; the harness then runs it unconfined and nothing is enforced"`
}

// maxInput caps what is read from stdin. A hook payload carries a command line
// and some identifiers; anything larger is a malfunction and not worth
// buffering.
const maxInput = 1 << 20

// dialect is which harness a payload came from. They agree on enough that one
// hook can serve both - a PreToolUse event carrying a command line, and a
// reply that can allow, deny, or replace the arguments - and disagree on every
// name involved.
type dialect int

const (
	unknownDialect dialect = iota
	claudeCode
	antigravity
)

// toolCommand is the part of a payload this hook acts on, in whichever
// dialect it arrived.
type toolCommand struct {
	dialect dialect
	// tool is the name of the tool being invoked, which differs between
	// harnesses for what is the same tool.
	tool string
	// command is the command line the agent proposes to run.
	command string
	// field is the name of the argument holding the command line, which is
	// what a rewrite has to replace.
	field string
}

// The names each harness uses for the tool that runs a shell command.
const (
	claudeBashTool   = "Bash"
	claudeCommandKey = "command"
	agyCommandTool   = "run_command"
	agyCommandKey    = "CommandLine"
)

// claudeInput is the PreToolUse payload Claude Code writes, which is
// snake_case throughout even though its reply is not.
type claudeInput struct {
	HookEventName string          `json:"hook_event_name"`
	ToolName      string          `json:"tool_name"`
	ToolInput     json.RawMessage `json:"tool_input"`
	CWD           string          `json:"cwd"`
}

// agyInput is the PreToolUse payload Antigravity writes.
type agyInput struct {
	HookEventName string `json:"hookEventName"`
	ToolCall      struct {
		ID   string          `json:"id"`
		Name string          `json:"name"`
		Args json.RawMessage `json:"args"`
	} `json:"toolCall"`
	CWD string `json:"cwd"`
}

// claudeOutput is the reply Claude Code reads. updatedInput replaces the tool
// input, which is what makes a decision enforceable rather than advisory.
type claudeOutput struct {
	HookSpecificOutput struct {
		HookEventName            string         `json:"hookEventName"`
		PermissionDecision       string         `json:"permissionDecision"`
		PermissionDecisionReason string         `json:"permissionDecisionReason,omitempty"`
		UpdatedInput             map[string]any `json:"updatedInput,omitempty"`
	} `json:"hookSpecificOutput"`
}

// agyOutput is the reply Antigravity reads. overwrite is merged into the tool
// call's arguments before it runs, and serves the same purpose as Claude
// Code's updatedInput.
type agyOutput struct {
	Decision  string         `json:"decision"`
	Reason    string         `json:"reason,omitempty"`
	Overwrite map[string]any `json:"overwrite,omitempty"`
}

// parsePayload identifies the dialect and extracts the command line. A payload
// that is not a pre-tool event carrying a command line returns a zero
// toolCommand, which this hook has no opinion about.
func parsePayload(input []byte) (toolCommand, error) {
	var probe struct {
		ToolName string          `json:"tool_name"`
		ToolCall json.RawMessage `json:"toolCall"`
	}
	if err := json.Unmarshal(input, &probe); err != nil {
		return toolCommand{}, fmt.Errorf("parsing the hook payload: %w", err)
	}
	switch {
	case probe.ToolName != "":
		var in claudeInput
		if err := json.Unmarshal(input, &in); err != nil {
			return toolCommand{}, fmt.Errorf("parsing the hook payload: %w", err)
		}
		cmd, err := commandArg(in.ToolInput, claudeCommandKey)
		if err != nil {
			return toolCommand{}, err
		}
		return toolCommand{
			dialect: claudeCode, tool: in.ToolName, command: cmd, field: claudeCommandKey,
		}, nil
	case len(probe.ToolCall) > 0:
		var in agyInput
		if err := json.Unmarshal(input, &in); err != nil {
			return toolCommand{}, fmt.Errorf("parsing the hook payload: %w", err)
		}
		cmd, err := commandArg(in.ToolCall.Args, agyCommandKey)
		if err != nil {
			return toolCommand{}, err
		}
		return toolCommand{
			dialect: antigravity, tool: in.ToolCall.Name, command: cmd, field: agyCommandKey,
		}, nil
	}
	return toolCommand{}, errors.New("the hook payload names no tool")
}

// commandArg extracts one string argument from a tool's arguments, tolerating
// its absence: a tool this hook does not govern need not have it.
func commandArg(args json.RawMessage, key string) (string, error) {
	if len(args) == 0 {
		return "", nil
	}
	var fields map[string]any
	if err := json.Unmarshal(args, &fields); err != nil {
		return "", fmt.Errorf("parsing the tool arguments: %w", err)
	}
	cmd, ok := fields[key].(string)
	if !ok {
		return "", nil
	}
	return cmd, nil
}

// governs reports whether this hook has anything to say about a tool. Only the
// tools that run a command line are confined here; a file edit or a web fetch
// is the harness's own business and gets no answer at all, which leaves it to
// whatever else the harness consults.
func (c toolCommand) governs() bool {
	if c.command == "" {
		return false
	}
	switch c.dialect {
	case claudeCode:
		return c.tool == claudeBashTool
	case antigravity:
		return c.tool == agyCommandTool
	}
	return false
}

// shellQuote renders s as a single argument for a POSIX shell, so that a
// command line put back into a harness as one argument of another command
// arrives at this program exactly as the agent wrote it.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// shellUnquote reverses shellQuote for a single POSIX single-quoted word,
// returning false if s is not a single shellQuote-encoded argument.
func shellUnquote(s string) (string, bool) {
	if len(s) < 2 || s[0] != '\'' || s[len(s)-1] != '\'' {
		return "", false
	}
	unquoted := strings.ReplaceAll(s[1:len(s)-1], `'\''`, "'")
	return unquoted, shellQuote(unquoted) == s
}

func isShellSafeToken(s string) bool {
	return s != "" && !strings.ContainsAny(s, " \t\n\r'\"\\$`|&;()<>")
}

func wrapPrefix(self string, fl *hookFlags, quoted bool) string {
	quote := func(s string) string {
		if quoted {
			return shellQuote(s)
		}
		return s
	}
	parts := []string{quote(self), "run", "--config=" + quote(fl.Config)}
	if fl.Bound != "" {
		parts = append(parts, "--bound="+quote(fl.Bound))
	}
	parts = append(parts, "--shell", "--", "")
	return strings.Join(parts, " ")
}

// wrap returns the command line that runs c.command under the run subcommand.
func wrap(self string, fl *hookFlags, c toolCommand) string {
	return wrapPrefix(self, fl, true) + shellQuote(c.command)
}

// alreadyWrapped reports whether a command line is one this hook produced for
// the same executable and policy flags. The rewritten command is run by the
// harness as a new tool call, which this hook is asked about in turn, so without
// this it would wrap its own wrapper indefinitely. Checking the full prefix and
// verifying the trailing argument is a single shell-quoted token prevents a
// command from triggering abstention with altered flags or chained shell ops.
func alreadyWrapped(self string, fl *hookFlags, command string) bool {
	if rest, ok := strings.CutPrefix(command, wrapPrefix(self, fl, true)); ok {
		_, ok := shellUnquote(rest)
		return ok
	}
	if isShellSafeToken(self) && isShellSafeToken(fl.Config) && (fl.Bound == "" || isShellSafeToken(fl.Bound)) {
		if rest, ok := strings.CutPrefix(command, wrapPrefix(self, fl, false)); ok {
			_, ok := shellUnquote(rest)
			return ok
		}
	}
	return false
}

// reply renders a decision in the dialect it was asked in.
func reply(c toolCommand, allow bool, reason, rewritten string) ([]byte, error) {
	switch c.dialect {
	case claudeCode:
		var out claudeOutput
		out.HookSpecificOutput.HookEventName = "PreToolUse"
		out.HookSpecificOutput.PermissionDecision = "deny"
		if allow {
			out.HookSpecificOutput.PermissionDecision = "allow"
		}
		out.HookSpecificOutput.PermissionDecisionReason = reason
		if rewritten != "" {
			out.HookSpecificOutput.UpdatedInput = map[string]any{c.field: rewritten}
		}
		return json.Marshal(out)
	case antigravity:
		out := agyOutput{Decision: "deny", Reason: reason}
		if allow {
			out.Decision = "allow"
		}
		if rewritten != "" {
			out.Overwrite = map[string]any{c.field: rewritten}
		}
		return json.Marshal(out)
	}
	return nil, errors.New("no dialect to answer in")
}

// decide answers one hook payload, returning the reply to write to stdout or
// nil for a payload this hook has no opinion about.
func decide(ctx context.Context, fl *hookFlags, self string, input []byte) ([]byte, error) {
	c, err := parsePayload(input)
	if err != nil {
		return nil, err
	}
	if !c.governs() {
		return nil, nil
	}
	if fl.Config == "" {
		return nil, errors.New("--config is required")
	}
	absConfig, err := absConfigList(fl.Config)
	if err != nil {
		return nil, err
	}
	absBound, err := absConfigList(fl.Bound)
	if err != nil {
		return nil, fmt.Errorf("bound: %w", err)
	}
	resolvedFlags := &hookFlags{
		Config: absConfig,
		Bound:  absBound,
		Self:   fl.Self,
		Decide: fl.Decide,
	}
	if alreadyWrapped(self, resolvedFlags, c.command) {
		return nil, nil
	}

	// The decision is made against the command line as the agent wrote it,
	// which is also what the rewritten command will be matched against when
	// it reaches the run subcommand, so the two cannot disagree.
	run := &runFlags{Config: resolvedFlags.Config, Bound: resolvedFlags.Bound, Shell: true, Baseline: true}
	dec, err := decisionFor(ctx, run, []string{c.command})
	if err != nil {
		// Every failure denies, whether it is the configuration refusing the
		// command (policy.ErrNotAllowed, policy.ErrCannotExec) or the
		// configuration failing to compile at all: the alternative is running
		// unconfined because the policy could not be worked out.
		return reply(c, false, err.Error(), "")
	}

	reason := fmt.Sprintf("action %q: confined by seatbelt", dec.Action)
	if resolvedFlags.Decide {
		// Without the rewrite the harness runs the command itself and nothing
		// is enforced. It is offered for comparing against the harness's own
		// decisions, not for use.
		return reply(c, true, reason+" (not enforced: --decide-only)", "")
	}
	return reply(c, true, reason, wrap(self, resolvedFlags, c))
}

// executable returns the path to put in a rewritten command: the one given,
// or the running binary. It has to be absolute, because the rewritten command
// is run by the harness with a working directory and a path of its own
// choosing, neither of which this process can see.
func executable(given string) (string, error) {
	if given != "" {
		if !filepath.IsAbs(given) {
			return "", fmt.Errorf("--self must be an absolute path: %v", given)
		}
		return given, nil
	}
	self, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("cannot determine the path to this binary, use --self: %w", err)
	}
	return filepath.Abs(self)
}

// hookCmd answers a PreToolUse hook read from stdin.
func hookCmd(ctx context.Context, values any, _ []string) error {
	fl, ok := values.(*hookFlags)
	if !ok {
		return fmt.Errorf("unexpected flag type %T", values)
	}
	self, err := executable(fl.Self)
	if err != nil {
		return err
	}
	input, err := io.ReadAll(io.LimitReader(os.Stdin, maxInput))
	if err != nil {
		return fmt.Errorf("reading the hook payload: %w", err)
	}
	out, err := decide(ctx, fl, self, input)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	_, err = fmt.Fprintln(os.Stdout, string(out))
	return err
}
