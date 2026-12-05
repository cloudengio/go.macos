// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseTargets(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		list string
		want []target
	}{
		{"claude", []target{targetClaude}},
		{"agy", []target{targetAgy}},
		{"claude,agy", []target{targetClaude, targetAgy}},
		{" claude , agy ", []target{targetClaude, targetAgy}},
		// Naming one twice is not an error and does not install it twice.
		{"claude,claude", []target{targetClaude}},
		{"all", targets},
	} {
		got, err := parseTargets(tc.list)
		if err != nil {
			t.Errorf("%q: %v", tc.list, err)
			continue
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%q: got %v, want %v", tc.list, got, tc.want)
		}
	}
	// A name that is not a target is refused. Installing nothing while
	// reporting success is how a harness ends up unconfined.
	for _, list := range []string{"", "   ", "cluade", "claude,cluade", "claude,"} {
		if _, err := parseTargets(list); err == nil {
			t.Errorf("%q was accepted", list)
		}
	}
}

// claudeHooksIn reads back the hooks this command writes.
func claudeHooksIn(t *testing.T, path string) []any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatalf("%v: %v", path, err)
	}
	hooks, ok := settings["hooks"].(map[string]any)
	if !ok {
		t.Fatalf("no hooks in %s", data)
	}
	matchers, ok := hooks[claudeHookEvent].([]any)
	if !ok {
		t.Fatalf("no %v in %s", claudeHookEvent, data)
	}
	return matchers
}

// TestInstallClaude covers what installing into a live settings file has to
// get right: everything already in it survives, an entry is not added twice,
// and hooks that belong to something else are left alone.
func TestInstallClaude(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, claudeSettingsPath)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	// A settings file with the sort of thing a real one has: other top-level
	// keys, and a hook of someone else's on the same event and tool.
	existing := `{
  "model": "opus",
  "theme": "dark",
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "/usr/local/bin/other-guard"}]}
    ]
  }
}`
	if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}

	const command = "/usr/local/bin/seatbelt hook"
	if err := installClaude(command, false); err != nil {
		t.Fatal(err)
	}

	// Everything else in the file is still there.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	if settings["model"] != "opus" || settings["theme"] != "dark" {
		t.Errorf("unrelated settings were lost: %s", data)
	}

	assertAmendedInPlace(t, path, command)

	t.Run("installing again changes nothing", func(t *testing.T) {
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := installClaude(command, false); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(before) != string(after) {
			t.Errorf("the file changed on a second install:\nbefore %s\nafter %s", before, after)
		}
	})
}

// assertAmendedInPlace checks that the existing matcher entry was amended
// rather than replaced or duplicated, and that the hook already on it survived.
func assertAmendedInPlace(t *testing.T, path, command string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	matchers := claudeHooksIn(t, path)
	if len(matchers) != 1 {
		t.Fatalf("got %v matcher entries, want the existing one amended: %s", len(matchers), data)
	}
	entry, ok := matchers[0].(map[string]any)
	if !ok {
		t.Fatalf("got %T, want an object", matchers[0])
	}
	if list := claudeHookList(entry); len(list) != 2 {
		t.Fatalf("got %v hooks, want the other one kept and ours added: %s", len(list), data)
	}
	if got := string(data); !strings.Contains(got, "other-guard") || !strings.Contains(got, command) {
		t.Errorf("got %v, want both hooks", got)
	}
}

// TestInstallClaudeFromNothing covers the first install on a machine, where
// there is no settings file and no .claude directory.
func TestInstallClaudeFromNothing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	const command = "/usr/local/bin/seatbelt --config=/etc/seatbelt/config.yaml hook"
	if err := installClaude(command, false); err != nil {
		t.Fatal(err)
	}
	matchers := claudeHooksIn(t, filepath.Join(home, claudeSettingsPath))
	if len(matchers) != 1 {
		t.Fatalf("got %v matcher entries, want 1", len(matchers))
	}
	entry, _ := matchers[0].(map[string]any)
	if entry["matcher"] != claudeMatcher {
		t.Errorf("got matcher %v, want %v", entry["matcher"], claudeMatcher)
	}
	spec, _ := claudeHookList(entry)[0].(map[string]any)
	if spec["command"] != command {
		t.Errorf("got command %v, want %v", spec["command"], command)
	}
}

// TestInstallClaudeDryRun verifies that --dry-run does not touch the file,
// which is what makes it safe to point at a real settings file to see what
// would happen.
func TestInstallClaudeDryRun(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, claudeSettingsPath)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	const existing = `{"model":"opus"}`
	if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}
	if err := installClaude("/usr/local/bin/seatbelt hook", true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != existing {
		t.Errorf("--dry-run wrote to the file: %s", data)
	}
}

// TestInstallClaudeRefusesUnreadableSettings records that a settings file that
// does not parse is an error rather than something to overwrite: replacing it
// would discard every other setting in it.
func TestInstallClaudeRefusesUnreadableSettings(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, claudeSettingsPath)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	const broken = `{"model": "opus",`
	if err := os.WriteFile(path, []byte(broken), 0600); err != nil {
		t.Fatal(err)
	}
	if err := installClaude("/usr/local/bin/seatbelt hook", false); err == nil {
		t.Error("a settings file that does not parse was accepted")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != broken {
		t.Errorf("the file was modified: %s", data)
	}
}

// TestInstallAgyIsNotImplemented records that the Antigravity target refuses
// rather than writing a configuration from a guess at its schema. A hook
// registered in a shape the harness does not recognise leaves it unconfined
// while reporting that it was installed.
func TestInstallAgyIsNotImplemented(t *testing.T) {
	err := install(targetAgy, "/usr/local/bin/seatbelt hook", false)
	if err == nil {
		t.Fatal("the Antigravity target reported success")
	}
	// The command to add by hand is in the message, since that is all the user
	// can do with it today.
	if got := err.Error(); !strings.Contains(got, "/usr/local/bin/seatbelt hook") {
		t.Errorf("got %q, want it to name the command to add by hand", got)
	}
}

// TestInstallCmdAttemptsEveryTarget records that a target that cannot be
// installed does not prevent the others: without it the result would depend on
// the order the targets were named in.
func TestInstallCmdAttemptsEveryTarget(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	// agy is named first and is the one that fails.
	fl := &installFlags{Targets: "agy,claude", Self: "/usr/local/bin/seatbelt"}
	err := installCmd(context.Background(), fl, nil)
	if err == nil {
		t.Fatal("the failing target was not reported")
	}
	if got := err.Error(); !strings.Contains(got, string(targetAgy)) {
		t.Errorf("got %q, want it to name the target that failed", got)
	}
	// claude was installed regardless.
	matchers := claudeHooksIn(t, filepath.Join(home, claudeSettingsPath))
	if len(matchers) != 1 {
		t.Errorf("got %v matcher entries, want claude installed despite agy failing", len(matchers))
	}
}
