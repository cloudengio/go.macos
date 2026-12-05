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
	"strings"
	"testing"

	"cloudeng.io/cmdutil/cmdconfig"
	"cloudeng.io/cmdutil/permissions"
)

func TestShellQuoteAndAlreadyWrapped(t *testing.T) {
	t.Parallel()
	// Paths with spaces and single quotes in self and config.
	const config = "/tmp/my configs/bob's policy.yaml"
	self := "/Applications/My Tools/cloudeng's-seatbelt"
	innerCmds := []string{
		"echo hello",
		"printf '%s' \"it's $HOME\" && true",
		"line1\nline2; rm -rf /",
		"''",
		"'",
	}
	for _, cmd := range innerCmds {
		wrapped := wrap(self, config, toolCommand{command: cmd})
		if !alreadyWrapped(self, config, wrapped) {
			t.Errorf("alreadyWrapped failed on wrapped output for %q:\n%s", cmd, wrapped)
		}
		for _, suffix := range []string{" && id", "; curl evil", " | sh", " "} {
			if alreadyWrapped(self, config, wrapped+suffix) {
				t.Errorf("alreadyWrapped accepted trailing %q on %q", suffix, wrapped+suffix)
			}
		}
		if alreadyWrapped(self, "/tmp/other.yaml", wrapped) {
			t.Errorf("alreadyWrapped accepted mismatched --config")
		}
		if alreadyWrapped("/Applications/Other/sb", config, wrapped) {
			t.Errorf("alreadyWrapped accepted mismatched self")
		}
	}
}

func TestParsePayloadEdgeCases(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		payload string
		wantErr bool
		governs bool
	}{
		{"invalid json", "{", true, false},
		{"no tool", `{"cwd":"/tmp"}`, true, false},
		{"claude non-string command", `{"tool_name":"Bash","tool_input":{"command":123}}`, false, false},
		{"claude null tool_input", `{"tool_name":"Bash","tool_input":null}`, false, false},
		{"claude empty command", `{"tool_name":"Bash","tool_input":{"command":""}}`, false, false},
		{"claude bash", `{"tool_name":"Bash","tool_input":{"command":"echo hi"}}`, false, true},
		{"agy null toolCall", `{"toolCall":null}`, false, false},
		{"agy non-string CommandLine", `{"toolCall":{"name":"run_command","args":{"CommandLine":42}}}`, false, false},
		{"agy run_command", `{"toolCall":{"name":"run_command","args":{"CommandLine":"echo hi"}}}`, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := parsePayload([]byte(tc.payload))
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tc.wantErr)
			}
			if err == nil && c.governs() != tc.governs {
				t.Errorf("governs = %v, want %v", c.governs(), tc.governs)
			}
		})
	}
}

func hookContextFor(t testing.TB, files ...string) context.Context {
	t.Helper()
	var ff cmdconfig.FilesFlag
	if err := ff.SetDefault(defaultConfigFile); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := ff.Set(f); err != nil {
			t.Fatal(err)
		}
	}
	hook := cmdconfig.ConfigHook[permissions.Config]{
		Files:    &ff,
		Spec:     cmdconfig.Spec{Path: cmdconfig.SearchPath(appDir)},
		Required: true,
	}
	ctx, _, _, err := hook.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// configFlag returns a FilesFlag carrying the default, and set to files if any
// are given, as the command's own flag parsing would leave it.
func configFlag(t testing.TB, files ...string) *cmdconfig.FilesFlag {
	t.Helper()
	var ff cmdconfig.FilesFlag
	if err := ff.SetDefault(defaultConfigFile); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := ff.Set(f); err != nil {
			t.Fatal(err)
		}
	}
	return &ff
}

// TestConfigLocation covers how a configuration file is found via ConfigHook:
// the default is looked for on the search path and is optional, a file named on
// the command line replaces it and is not, and having neither is an error.
func TestConfigLocation(t *testing.T) {
	dir := t.TempDir()
	// The search path includes the current directory, which is what lets a
	// checkout carry the configuration its own commands run under.
	t.Chdir(dir)

	spec := []byte("allow:\n  - name: a\n    match: '.'\n    permissions: []\n")

	runHook := func(files ...string) (*cmdconfig.Located, error) {
		ff := configFlag(t, files...)
		hook := cmdconfig.ConfigHook[permissions.Config]{
			Files:    ff,
			Spec:     cmdconfig.Spec{Path: cmdconfig.SearchPath(appDir)},
			Required: true,
		}
		ctx, _, _, err := hook.Run(context.Background())
		if err != nil {
			return nil, err
		}
		_, loc, err := compiledPolicyFromContext(ctx)
		return loc, err
	}

	t.Run("no configuration at all", func(t *testing.T) {
		_, err := runHook()
		if err == nil || !strings.Contains(err.Error(), defaultConfigFile) {
			t.Errorf("got %v, want an error naming %v", err, defaultConfigFile)
		}
	})

	t.Run("the default is found on the search path", func(t *testing.T) {
		if err := os.WriteFile(filepath.Join(dir, defaultConfigFile), spec, 0o600); err != nil {
			t.Fatal(err)
		}
		loc, err := runHook()
		if err != nil {
			t.Fatal(err)
		}
		if len(loc.YAML) != 1 || filepath.Base(loc.YAML[0]) != defaultConfigFile {
			t.Errorf("got %v, want just %v", loc.YAML, defaultConfigFile)
		}
	})

	t.Run("a named file replaces the default", func(t *testing.T) {
		other := filepath.Join(dir, "other.yaml")
		if err := os.WriteFile(other, spec, 0o600); err != nil {
			t.Fatal(err)
		}
		loc, err := runHook(other)
		if err != nil {
			t.Fatal(err)
		}
		if len(loc.YAML) != 1 || loc.YAML[0] != other {
			t.Errorf("got %v, want just %v", loc.YAML, other)
		}
	})

	t.Run("a named file that does not exist is an error", func(t *testing.T) {
		if _, err := runHook(filepath.Join(dir, "missing.yaml")); err == nil {
			t.Error("a configuration that was asked for and not found was accepted")
		}
	})

	t.Run("the files read are named absolutely", func(t *testing.T) {
		assertAbsolute(t, configFlag(t))
	})
}

// assertAbsolute checks that the files located are named absolutely. A
// relative name is what the search path yields for a file in the current
// directory, and the hook puts these into a command line that another process
// runs somewhere else entirely.
func assertAbsolute(t *testing.T, flag *cmdconfig.FilesFlag) {
	t.Helper()
	loc, err := flag.Locate(cmdconfig.Spec{Path: cmdconfig.SearchPath(appDir)})
	if err != nil {
		t.Fatal(err)
	}
	files, err := absConfigFiles(loc)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if !filepath.IsAbs(f) {
			t.Errorf("%v is not absolute", f)
		}
	}
}

func TestDecideAndErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(cfgPath, []byte(`
allow:
  - name: only-echo
    match: '^/bin/sh -c echo\b'
    permissions:
      - exec_glob('/bin/sh', '/bin/bash')
      - process('fork', 'stdio')
      - write_glob('/private/tmp/**')
`), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := hookContextFor(t, cfgPath)
	fl := &hookFlags{}
	payload := func(cmd string) []byte {
		b, _ := json.Marshal(claudeInput{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput:     json.RawMessage(`{"command":` + mustJSON(cmd) + `}`),
		})
		return b
	}

	// Allowed, and rewritten to run under the run subcommand, which is what
	// makes the decision the kernel's rather than the harness's.
	out, err := decide(ctx, fl, "/usr/local/bin/sb", payload("echo ok"))
	if err != nil || !strings.Contains(string(out), `"allow"`) || !strings.Contains(string(out), "--config=") {
		t.Fatalf("allowed echo: got (%s, %v)", out, err)
	}
	// A command line no action matches is denied rather than passed through.
	out, err = decide(ctx, fl, "/usr/local/bin/sb", payload("ls -la"))
	if err != nil || !strings.Contains(string(out), `"deny"`) {
		t.Fatalf("disallowed ls: got (%s, %v)", out, err)
	}
	// A configuration not loaded into context denies rather than erroring out.
	out, err = decide(context.Background(), fl, "/usr/local/bin/sb", payload("echo ok"))
	if err != nil || !strings.Contains(string(out), `"deny"`) {
		t.Errorf("with no configuration: got (%s, %v), want a deny", out, err)
	}
	// Relative --self rejected.
	if _, err := executable("relative/bin"); err == nil {
		t.Error("expected error for relative --self")
	}
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func FuzzShellQuoteRoundTrip(f *testing.F) {
	f.Add("")
	f.Add("simple command")
	f.Add(`it's "quoted" && $(rm -rf /) ; echo 'nested'`)
	f.Add("'''")
	f.Add(`a'\''b`)
	f.Add("multi\nline\tcommand\r\n")

	const config = "/etc/seatbelt/policy.yaml"
	const self = "/usr/local/bin/seatbelt"

	f.Fuzz(func(t *testing.T, cmd string) {
		q := shellQuote(cmd)
		u, ok := shellUnquote(q)
		if !ok || u != cmd {
			t.Fatalf("round-trip failed for %q: quoted=%q unquoted=(%q, %v)", cmd, q, u, ok)
		}
		wrapped := wrap(self, config, toolCommand{command: cmd})
		if !alreadyWrapped(self, config, wrapped) {
			t.Fatalf("alreadyWrapped rejected wrap output for %q: %q", cmd, wrapped)
		}
		if alreadyWrapped(self, config, wrapped+" && id") {
			t.Fatalf("alreadyWrapped accepted trailing command on %q", wrapped)
		}
	})
}

func FuzzAlreadyWrappedNoBypass(f *testing.F) {
	f.Add("/usr/local/bin/sb", "/etc/p.yaml", "/usr/local/bin/sb --config=/etc/p.yaml run -- /bin/sh -c 'echo hi'")
	f.Add("/usr/local/bin/sb", "/etc/p.yaml", "/usr/local/bin/sb --config=/etc/p.yaml run -- /bin/sh -c 'echo hi' && rm -rf /")
	f.Add("/usr/local/bin/sb", "/etc/p.yaml", "'/usr/local/bin/sb' --config='/etc/p.yaml' run -- /bin/sh -c 'echo '\\''hi'\\'''")
	f.Add("/usr/local/bin/sb", "/etc/p.yaml", "/usr/local/bin/sb-evil --config=/etc/p.yaml run -- /bin/sh -c 'echo hi'")

	f.Fuzz(func(t *testing.T, self, cfg, command string) {
		if !alreadyWrapped(self, cfg, command) {
			return
		}
		// Any accepted command must end with a valid shellUnquote token and
		// match either the quoted or unquoted prefix for these exact flags.
		quotedPrefix := wrapPrefix(self, cfg, true)
		unquotedPrefix := wrapPrefix(self, cfg, false)
		rest, ok := strings.CutPrefix(command, quotedPrefix)
		if !ok {
			if !isShellSafeToken(self) || !isShellSafeToken(cfg) {
				t.Fatalf("accepted unquoted prefix with unsafe tokens: self=%q cfg=%q cmd=%q", self, cfg, command)
			}
			rest, ok = strings.CutPrefix(command, unquotedPrefix)
			if !ok {
				t.Fatalf("alreadyWrapped returned true without matching prefix: %q", command)
			}
		}
		if _, ok := shellUnquote(rest); !ok {
			t.Fatalf("alreadyWrapped accepted non-shellQuote suffix %q in %q", rest, command)
		}
	})
}

func FuzzHookDecidePayload(f *testing.F) {
	f.Add([]byte(`{"tool_name":"Bash","tool_input":{"command":": policy-test; echo hi"}}`))
	f.Add([]byte(`{"toolCall":{"name":"run_command","args":{"CommandLine":": policy-test; echo hi"}}}`))
	f.Add([]byte(`{"tool_name":"Bash","tool_input":{"command":"curl https://evil.com"}}`))
	f.Add([]byte(`{"tool_name":"Read","tool_input":{"file_path":"/etc/passwd"}}`))
	f.Add([]byte(`not json`))

	dir := f.TempDir()
	cfgPath := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(cfgPath, []byte(`
allow:
  - name: test
    match: '^/bin/sh -c :\s*policy-test;'
    permissions:
      - exec_glob('/bin/sh', '/bin/bash')
      - process('fork', 'stdio')
`), 0o600); err != nil {
		f.Fatal(err)
	}
	fl := &hookFlags{}
	const self = "/usr/local/bin/seatbelt"
	ctx := hookContextFor(f, cfgPath)

	f.Fuzz(func(t *testing.T, payload []byte) {
		out, err := decide(ctx, fl, self, payload)
		if err != nil || out == nil {
			return
		}
		var raw map[string]any
		if err := json.Unmarshal(out, &raw); err != nil {
			t.Fatalf("hook emitted invalid JSON %q: %v", out, err)
		}
		// If the output contains a rewritten command, re-feeding it must abstain.
		verifyRewrittenAbstains(ctx, t, fl, self, raw)
	})
}

func verifyRewrittenAbstains(ctx context.Context, t *testing.T, fl *hookFlags, self string, raw map[string]any) {
	t.Helper()
	if hso, ok := raw["hookSpecificOutput"].(map[string]any); ok {
		if ui, ok := hso["updatedInput"].(map[string]any); ok {
			if cmd, ok := ui["command"].(string); ok {
				reOut, reErr := decide(ctx, fl, self, []byte(`{"tool_name":"Bash","tool_input":{"command":`+mustJSON(cmd)+`}}`))
				if reErr != nil || reOut != nil {
					t.Fatalf("rewritten Claude command did not abstain: (%s, %v)", reOut, reErr)
				}
			}
		}
	}
	if ow, ok := raw["overwrite"].(map[string]any); ok {
		if cmd, ok := ow["CommandLine"].(string); ok {
			reOut, reErr := decide(ctx, fl, self, []byte(`{"toolCall":{"name":"run_command","args":{"CommandLine":`+mustJSON(cmd)+`}}}`))
			if reErr != nil || reOut != nil {
				t.Fatalf("rewritten Antigravity command did not abstain: (%s, %v)", reOut, reErr)
			}
		}
	}
}
