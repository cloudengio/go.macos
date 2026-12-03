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
)

func TestShellQuoteAndAlreadyWrapped(t *testing.T) {
	t.Parallel()
	// Paths with spaces and single quotes in self, config, and bound.
	fl := &hookFlags{
		Config: "/tmp/my configs/bob's policy.yaml",
		Bound:  "/tmp/bounds/strict's.yaml",
	}
	self := "/Applications/My Tools/cloudeng's-seatbelt"
	innerCmds := []string{
		"echo hello",
		"printf '%s' \"it's $HOME\" && true",
		"line1\nline2; rm -rf /",
		"''",
		"'",
	}
	for _, cmd := range innerCmds {
		wrapped := wrap(self, fl, toolCommand{command: cmd})
		if !alreadyWrapped(self, fl, wrapped) {
			t.Errorf("alreadyWrapped failed on wrapped output for %q:\n%s", cmd, wrapped)
		}
		for _, suffix := range []string{" && id", "; curl evil", " | sh", " "} {
			if alreadyWrapped(self, fl, wrapped+suffix) {
				t.Errorf("alreadyWrapped accepted trailing %q on %q", suffix, wrapped+suffix)
			}
		}
		if alreadyWrapped(self, &hookFlags{Config: "/tmp/other.yaml", Bound: fl.Bound}, wrapped) {
			t.Errorf("alreadyWrapped accepted mismatched --config")
		}
		if alreadyWrapped(self, &hookFlags{Config: fl.Config}, wrapped) {
			t.Errorf("alreadyWrapped accepted mismatched --bound")
		}
		if alreadyWrapped("/Applications/Other/sb", fl, wrapped) {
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

func TestSplitAndAbsConfigList(t *testing.T) {
	t.Parallel()
	if _, err := splitConfigFiles("a.yaml, "); err == nil {
		t.Error("expected error for empty element in config list")
	}
	if _, err := splitConfigFiles(""); err == nil {
		t.Error("expected error for empty config list")
	}
	got, err := absConfigList("")
	if err != nil || got != "" {
		t.Fatalf("absConfigList(\"\") = (%q, %v), want (\"\", nil)", got, err)
	}
	got, err = absConfigList("a.yaml, b.yaml")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(got, ",")
	if len(parts) != 2 || !filepath.IsAbs(parts[0]) || !filepath.IsAbs(parts[1]) {
		t.Errorf("absConfigList did not produce absolute paths: %q", got)
	}
}

func TestDecideWithBoundAndErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "policy.yaml")
	boundPath := filepath.Join(dir, "bound.yaml")
	if err := os.WriteFile(cfgPath, []byte(`
actions:
  allow:
    - name: all
      match: '.*'
      permissions:
        - exec_file('/bin/sh', '/bin/bash')
        - process('fork', 'stdio')
        - write_fs('/private/tmp')
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(boundPath, []byte(`
actions:
  allow:
    - name: only-echo
      match: '^echo\b'
      permissions:
        - exec_file('/bin/sh', '/bin/bash')
        - process('fork', 'stdio')
`), 0o600); err != nil {
		t.Fatal(err)
	}

	fl := &hookFlags{Config: cfgPath, Bound: boundPath}
	payload := func(cmd string) []byte {
		b, _ := json.Marshal(claudeInput{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput:     json.RawMessage(`{"command":` + mustJSON(cmd) + `}`),
		})
		return b
	}

	// Allowed by both config and bound.
	out, err := decide(context.Background(), fl, "/usr/local/bin/sb", payload("echo ok"))
	if err != nil || !strings.Contains(string(out), `"allow"`) || !strings.Contains(string(out), "--bound=") {
		t.Fatalf("allowed echo: got (%s, %v)", out, err)
	}
	// Denied by bound even though config allows it.
	out, err = decide(context.Background(), fl, "/usr/local/bin/sb", payload("ls -la"))
	if err != nil || !strings.Contains(string(out), `"deny"`) {
		t.Fatalf("disallowed ls: got (%s, %v)", out, err)
	}
	// Missing --config fails rather than allowing.
	if _, err := decide(context.Background(), &hookFlags{}, "/usr/local/bin/sb", payload("echo ok")); err == nil {
		t.Error("expected error when --config is empty")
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

	fl := &hookFlags{Config: "/etc/seatbelt/policy.yaml", Bound: "/etc/seatbelt/bound.yaml"}
	const self = "/usr/local/bin/cloudeng-seatbelt"

	f.Fuzz(func(t *testing.T, cmd string) {
		q := shellQuote(cmd)
		u, ok := shellUnquote(q)
		if !ok || u != cmd {
			t.Fatalf("round-trip failed for %q: quoted=%q unquoted=(%q, %v)", cmd, q, u, ok)
		}
		wrapped := wrap(self, fl, toolCommand{command: cmd})
		if !alreadyWrapped(self, fl, wrapped) {
			t.Fatalf("alreadyWrapped rejected wrap output for %q: %q", cmd, wrapped)
		}
		if alreadyWrapped(self, fl, wrapped+" && id") {
			t.Fatalf("alreadyWrapped accepted trailing command on %q", wrapped)
		}
	})
}

func FuzzAlreadyWrappedNoBypass(f *testing.F) {
	f.Add("/usr/local/bin/sb", "/etc/p.yaml", "/etc/b.yaml", "/usr/local/bin/sb run --config=/etc/p.yaml --bound=/etc/b.yaml --shell -- 'echo hi'")
	f.Add("/usr/local/bin/sb", "/etc/p.yaml", "", "/usr/local/bin/sb run --config=/etc/p.yaml --shell -- 'echo hi' && rm -rf /")
	f.Add("/usr/local/bin/sb", "/etc/p.yaml", "", "'/usr/local/bin/sb' run --config='/etc/p.yaml' --shell -- 'echo '\\''hi'\\'''")
	f.Add("/usr/local/bin/sb", "/etc/p.yaml", "", "/usr/local/bin/sb-evil run --config=/etc/p.yaml --shell -- 'echo hi'")

	f.Fuzz(func(t *testing.T, self, cfg, bound, command string) {
		fl := &hookFlags{Config: cfg, Bound: bound}
		if !alreadyWrapped(self, fl, command) {
			return
		}
		// Any accepted command must end with a valid shellUnquote token and
		// match either the quoted or unquoted prefix for these exact flags.
		quotedPrefix := wrapPrefix(self, fl, true)
		unquotedPrefix := wrapPrefix(self, fl, false)
		rest, ok := strings.CutPrefix(command, quotedPrefix)
		if !ok {
			if !isShellSafeToken(self) || !isShellSafeToken(cfg) || (bound != "" && !isShellSafeToken(bound)) {
				t.Fatalf("accepted unquoted prefix with unsafe tokens: self=%q cfg=%q bound=%q cmd=%q", self, cfg, bound, command)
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
actions:
  allow:
    - name: test
      match: '^:\s*policy-test;'
      permissions:
        - exec_file('/bin/sh', '/bin/bash')
        - process('fork', 'stdio')
`), 0o600); err != nil {
		f.Fatal(err)
	}
	fl := &hookFlags{Config: cfgPath}
	const self = "/usr/local/bin/cloudeng-seatbelt"
	ctx := context.Background()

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
		verifyRewrittenAbstains(t, fl, self, raw)
	})
}

func verifyRewrittenAbstains(t *testing.T, fl *hookFlags, self string, raw map[string]any) {
	t.Helper()
	ctx := t.Context()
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
