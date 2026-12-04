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
	"os"
	"path/filepath"
	"strings"
)

// A target is something install configures to run commands under this binary.
//
// The targets are harnesses rather than files because what has to be written
// differs per harness in location, in schema and in what counts as already
// installed; naming the harness is the only thing a caller can be expected to
// know.
type target string

const (
	// TargetClaude is Claude Code's user settings, ~/.claude/settings.json.
	targetClaude target = "claude"
	// TargetAgy is Antigravity's user settings.
	targetAgy target = "agy"
)

// targets are the known targets, in the order install applies them.
var targets = []target{targetClaude, targetAgy}

type installFlags struct {
	Targets string `subcmd:"target,,comma separated list of harnesses to configure - claude or agy - or 'all' for every one this binary knows about"`
	Self    string `subcmd:"self,,absolute path to this binary to put in the harness configuration; the running executable by default"`
	Config  string `subcmd:"config,,configuration file to name in the harness configuration; by default none is named and the hook looks for config.yaml on the search path at the time it runs"`
	DryRun  bool   `subcmd:"dry-run,false,write what would change to stdout and leave every file alone"`
}

// parseTargets turns the flag into the list of targets to apply. A name that
// is not a target is an error rather than something skipped, since installing
// nothing while reporting success is how a harness ends up unconfined.
func parseTargets(list string) ([]target, error) {
	if strings.TrimSpace(list) == "" {
		return nil, fmt.Errorf("--target is required: name one or more of %v, or all", names(targets))
	}
	if strings.TrimSpace(list) == "all" {
		return targets, nil
	}
	var out []target
	for _, name := range strings.Split(list, ",") {
		name = strings.TrimSpace(name)
		t := target(name)
		found := false
		for _, known := range targets {
			if t == known {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("unknown target %q: want one or more of %v, or all", name, names(targets))
		}
		if !contains(out, t) {
			out = append(out, t)
		}
	}
	return out, nil
}

func names(ts []target) string {
	out := make([]string, 0, len(ts))
	for _, t := range ts {
		out = append(out, string(t))
	}
	return strings.Join(out, ", ")
}

func contains(ts []target, want target) bool {
	for _, t := range ts {
		if t == want {
			return true
		}
	}
	return false
}

// hookCommand is the command line a harness is configured to run: this binary,
// its hook subcommand, and the configuration to use if one was named.
//
// The configuration is named absolutely or not at all. A relative name would
// be resolved against whatever directory the harness happens to run the hook
// in, which is not something this command can see or the harness promises to
// keep.
func hookCommand(self, config string) (string, error) {
	parts := []string{quoteIfNeeded(self), "hook"}
	if config != "" {
		abs, err := filepath.Abs(config)
		if err != nil {
			return "", err
		}
		if _, err := os.Stat(abs); err != nil {
			return "", fmt.Errorf("--config %v: %w", config, err)
		}
		parts = append(parts, "--config="+quoteIfNeeded(abs))
	}
	return strings.Join(parts, " "), nil
}

// quoteIfNeeded quotes s for a shell only if it holds something a shell would
// act on. A harness runs the hook command through a shell, so quoting has to
// be correct; quoting everything regardless would be, but it puts quotes
// around every path in a file a person reads and edits.
func quoteIfNeeded(s string) string {
	if isShellSafeToken(s) {
		return s
	}
	return shellQuote(s)
}

// installCmd configures each named harness to run its pre-tool hook through
// this binary.
func installCmd(_ context.Context, values any, _ []string) error {
	fl, ok := values.(*installFlags)
	if !ok {
		return fmt.Errorf("unexpected flag type %T", values)
	}
	chosen, err := parseTargets(fl.Targets)
	if err != nil {
		return err
	}
	self, err := executable(fl.Self)
	if err != nil {
		return err
	}
	command, err := hookCommand(self, fl.Config)
	if err != nil {
		return err
	}
	// Every target is attempted, and the failures are reported together: one
	// that cannot be installed is not a reason to leave the others alone, and
	// stopping at the first would make the result depend on their order.
	var errs []error
	for _, t := range chosen {
		if err := install(t, command, fl.DryRun); err != nil {
			errs = append(errs, fmt.Errorf("%v: %w", t, err))
		}
	}
	return errors.Join(errs...)
}

// install configures one harness.
func install(t target, command string, dryRun bool) error {
	switch t {
	case targetClaude:
		return installClaude(command, dryRun)
	case targetAgy:
		// Deliberately not guessed. The payload Antigravity sends is known and
		// handled, see parsePayload, but the schema for registering a hook in
		// its settings is not, and a configuration written from a guess would
		// be accepted by nothing and would leave the harness unconfined while
		// reporting that it had been installed.
		return errors.New("installing the Antigravity hook configuration is not implemented: its settings schema is not known here, so writing one would be a guess. Add the PreToolUse hook by hand, running: " + command)
	}
	return fmt.Errorf("unknown target %q", t)
}

// claudeSettings is the part of Claude Code's settings.json this command
// touches. Everything else in the file is preserved, so it is read as a
// generic object and only the hooks key is rewritten.
const (
	claudeSettingsPath = ".claude/settings.json"
	claudeHookEvent    = "PreToolUse"
	claudeMatcher      = "Bash"
)

// installClaude adds a PreToolUse hook for the Bash tool to Claude Code's user
// settings, leaving everything else in the file as it was.
//
// It is idempotent: an entry already running this command is left alone rather
// than added a second time, because a harness that runs the hook twice gets
// two decisions for one command and the second one is about an already
// rewritten command line.
func installClaude(command string, dryRun bool) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	path := filepath.Join(home, claudeSettingsPath)
	settings, err := readJSONObject(path)
	if err != nil {
		return err
	}
	hooks, matchers := claudeHooks(settings)
	for _, m := range matchers {
		entry, ok := m.(map[string]any)
		if !ok {
			continue
		}
		if entry["matcher"] != claudeMatcher {
			continue
		}
		if claudeEntryRuns(entry, command) {
			fmt.Printf("%v: already configured\n", path)
			return nil
		}
		// A matcher for the same tool with other hooks on it: this one is
		// appended rather than replacing them, since the others are not this
		// command's to remove.
		entry["hooks"] = append(claudeHookList(entry), claudeHookSpec(command))
		return writeSettings(path, settings, dryRun)
	}
	hooks[claudeHookEvent] = append(matchers, map[string]any{
		"matcher": claudeMatcher,
		"hooks":   []any{claudeHookSpec(command)},
	})
	settings["hooks"] = hooks
	return writeSettings(path, settings, dryRun)
}

// claudeHooks returns the hooks object and the matchers already registered for
// the event, creating neither.
func claudeHooks(settings map[string]any) (map[string]any, []any) {
	hooks, _ := settings["hooks"].(map[string]any)
	if hooks == nil {
		hooks = map[string]any{}
	}
	matchers, _ := hooks[claudeHookEvent].([]any)
	return hooks, matchers
}

func claudeHookList(entry map[string]any) []any {
	list, _ := entry["hooks"].([]any)
	return list
}

func claudeHookSpec(command string) map[string]any {
	return map[string]any{"type": "command", "command": command}
}

// claudeEntryRuns reports whether a matcher entry already runs command.
func claudeEntryRuns(entry map[string]any, command string) bool {
	for _, h := range claudeHookList(entry) {
		spec, ok := h.(map[string]any)
		if !ok {
			continue
		}
		if spec["command"] == command {
			return true
		}
	}
	return false
}

// readJSONObject reads a JSON object from path, returning an empty one if the
// file does not exist. A file that exists and does not parse is an error: the
// alternative is replacing a settings file whose contents could not be read,
// which would discard everything else in it.
func readJSONObject(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return map[string]any{}, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, fmt.Errorf("%v: %w", path, err)
	}
	return obj, nil
}

// writeSettings writes the settings back, or reports what it would have
// written. The file is replaced through a temporary one in the same directory
// so that an interrupted write leaves the original rather than half of a new
// one: these are the settings of a running harness.
func writeSettings(path string, settings map[string]any, dryRun bool) error {
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if dryRun {
		fmt.Printf("%v: would write:\n%s", path, data)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	fmt.Printf("%v: installed\n", path)
	return nil
}
