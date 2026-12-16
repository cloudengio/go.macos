// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package main_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"cloudeng.io/os/executil"
)

var binary string

// marker begins every command line the tests expect to be allowed. It has to
// be something a shell will run, since the command line is both what the
// configuration matches and what is executed; ":" is a builtin that does
// nothing and so needs no exec permission of its own.
const marker = ": policy-test;"

func TestMain(m *testing.M) {
	tmpDir, err := os.MkdirTemp("", "seatbelt-test")
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	bin, err := executil.GoBuild(context.Background(), filepath.Join(tmpDir, "seatbelt"), ".")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to build the command: %v\n", err)
		os.RemoveAll(tmpDir)
		os.Exit(1)
	}
	binary = bin
	code := m.Run()
	os.RemoveAll(tmpDir)
	os.Exit(code)
}

// workspace writes a configuration permitting writes under one directory of a
// temporary workspace and nothing else, and returns the workspace, the
// writable directory and the configuration file.
func workspace(t *testing.T) (dir, writable, config string) {
	t.Helper()
	dir = t.TempDir()
	writable = filepath.Join(dir, "out")
	if err := os.Mkdir(writable, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "credentials"), []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	spec := fmt.Sprintf(`
permissions:
  shell:
    # The shell re-execs itself as /bin/bash, so a profile naming only the
    # binary that was asked for aborts it during exec.
    - exec_glob('/bin/sh', '/bin/bash')
    # What a shell needs to read, none of it guessable: /private/var/select is
    # where it looks up which shell to become, and /bin and /usr/bin are how it
    # finds a command on PATH - exec permits running one but not the stat that
    # locates it.
    - read_glob('/private/var/select/**', '/bin/**', '/usr/bin/**')
    - process('fork', 'stdio')
    - env_new()
    - env_allow('^PATH$', '^HOME$')

deny:
  - name: no-push
    match: '^/bin/sh -c git\s+push\b'
allow:
  - name: build
    match: '^/bin/sh -c :\s*policy-test;'
    permissions:
      - use('shell')
      # The workspace is readable and one file in it is not, which is what
      # makes the exclusion below the thing being tested rather than the
      # absence of a grant.
      - read_glob('%v/**')
      - write_glob('%v/**')
      - '!read_glob("%v")'
`, dir, writable, filepath.Join(dir, "credentials"))
	config = filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(config, []byte(spec), 0600); err != nil {
		t.Fatal(err)
	}
	return dir, writable, config
}

func run(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd := exec.Command(binary, args...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	return out.String(), errOut.String(), err
}

// TestRun verifies that a command runs under the profile its action
// describes: the write the configuration permitted succeeds, the one it did
// not is refused, and the file it withheld cannot be read even though the
// directory holding it is granted.
func TestRun(t *testing.T) {
	dir, writable, config := workspace(t)
	script := fmt.Sprintf(
		`: > %v/w && echo wrote-inside; `+
			`: > %v/w 2>/dev/null || echo blocked-outside; `+
			`cat %v/credentials >/dev/null 2>&1 || echo blocked-credentials`,
		writable, dir, dir)

	stdout, stderr, err := run(t, "--config="+config, "run", "--", "/bin/sh", "-c", marker+" "+script)
	if err != nil {
		t.Fatalf("%v (stderr: %v)", err, stderr)
	}
	for _, want := range []string{"wrote-inside", "blocked-outside", "blocked-credentials"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("got %q, want it to contain %q (stderr: %v)", stdout, want, stderr)
		}
	}
}

// TestRunRefusals verifies that every way a command can fail to be permitted
// stops it before it runs, rather than running it unconfined.
func TestRunRefusals(t *testing.T) {
	t.Chdir(t.TempDir())
	_, _, config := workspace(t)
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"a command line matched by a deny action",
			[]string{"--config=" + config, "run", "--", "/bin/sh", "-c", "git push origin"},
			`denied by action "no-push"`},
		{"a command line no action matches",
			[]string{"--config=" + config, "run", "--", "/bin/sh", "-c", "curl https://example.com"},
			"no matching allow action"},
		{"no configuration at all",
			[]string{"run", "--", "/bin/sh", "-c", "build echo hi"},
			"no configuration file"},
		{"a configuration that does not exist",
			[]string{"--config=/nonexistent.yaml", "run", "--", "/bin/sh", "-c", "build echo hi"},
			"not found in any of"},
	} {
		stdout, stderr, err := run(t, tc.args...)
		if err == nil {
			t.Errorf("%v: expected a failure, got stdout %q", tc.name, stdout)
		}
		if !strings.Contains(stderr, tc.want) {
			t.Errorf("%v: got stderr %q, want it to mention %q", tc.name, stderr, tc.want)
		}
		if stdout != "" {
			t.Errorf("%v: got stdout %q, want nothing to have run", tc.name, stdout)
		}
	}
}

// TestRunUnderAConfigurationGrantingNoExec records what a configuration that
// names no exec permission at all now does. The loader fragment permits
// executing the command the request named, so the command itself runs; what it
// does not permit is anything that command goes on to exec.
//
// /bin/sh is the case that shows it, because it re-execs itself as /bin/bash.
// Nothing can predict that from a configuration, so the shell's own message is
// the diagnostic - which is the reason to assert that it reaches stderr rather
// than that the failure is explained in advance.
func TestRunUnderAConfigurationGrantingNoExec(t *testing.T) {
	dir := t.TempDir()
	spec := `
allow:
  - name: build
    match: '^/bin/sh -c build\b'
    permissions:
      - process('fork', 'stdio')
      - write_glob('/private/tmp/**')
`
	config := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(config, []byte(spec), 0600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := run(t, "--config="+config, "run", "--", "/bin/sh", "-c", "build echo hi")
	if err == nil {
		t.Fatalf("expected a failure, got stdout %q", stdout)
	}
	// The binary the shell could not reach, and the reason, both named.
	for _, want := range []string{"/bin/bash", "not permitted"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("got stderr %q, want it to mention %q", stderr, want)
		}
	}
}

// TestProfile verifies that the profile a command would run under can be
// printed without running it, together with the configuration it came from.
func TestProfile(t *testing.T) {
	_, writable, config := workspace(t)
	stdout, stderr, err := run(t, "--config="+config, "profile", "--", "/bin/sh", "-c", marker+" echo hi")
	if err != nil {
		t.Fatalf("%v (stderr: %v)", err, stderr)
	}
	resolved, err := filepath.EvalSymlinks(writable)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"; action: build",
		"; env: PATH",
		"(deny default)",
		fmt.Sprintf(`(allow file-write* (regex #"^%s(/[^/]*)*$")`, resolved),
		"(deny file-read* file-map-executable",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("got\n%v\nwant it to contain %q", stdout, want)
		}
	}
}

// hookReply runs the hook with payload on stdin and returns what it wrote.
func hookReply(t *testing.T, config string, payload any, args ...string) string {
	t.Helper()
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	//nolint:gosec // G204: the binary is the one this test built and the arguments are its own.
	cmd := exec.Command(binary, append([]string{"--config=" + config, "hook",
		"--self=" + binary}, args...)...)
	cmd.Stdin = bytes.NewReader(encoded)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		t.Fatalf("%v (stderr: %v)", err, errOut.String())
	}
	return out.String()
}

// claudePayload is a Claude Code PreToolUse payload for a Bash command.
func claudePayload(command string) map[string]any {
	return map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "Bash",
		"tool_input":      map[string]any{"command": command, "description": "a command"},
		"cwd":             "/private/tmp",
	}
}

// agyPayload is an Antigravity PreToolUse payload for a run_command call.
func agyPayload(command string) map[string]any {
	return map[string]any{
		"hookEventName": "PreToolUse",
		"toolCall": map[string]any{
			"id":   "toolu_01",
			"name": "run_command",
			"args": map[string]any{"CommandLine": command},
		},
		"cwd": "/private/tmp",
	}
}

// TestHookClaudeCode verifies the reply Claude Code reads: the command is
// allowed and its input is replaced by one that runs it under this program, so
// that what the harness goes on to run is confined.
func TestHookClaudeCode(t *testing.T) {
	_, _, config := workspace(t)
	var reply struct {
		HookSpecificOutput struct {
			HookEventName            string            `json:"hookEventName"`
			PermissionDecision       string            `json:"permissionDecision"`
			PermissionDecisionReason string            `json:"permissionDecisionReason"`
			UpdatedInput             map[string]string `json:"updatedInput"`
		} `json:"hookSpecificOutput"`
	}
	out := hookReply(t, config, claudePayload(marker+" echo hi"))
	if err := json.Unmarshal([]byte(out), &reply); err != nil {
		t.Fatalf("%v: %v", err, out)
	}
	got := reply.HookSpecificOutput
	if got.HookEventName != "PreToolUse" || got.PermissionDecision != "allow" {
		t.Errorf("got %+v, want a PreToolUse allow", got)
	}
	if !strings.Contains(got.PermissionDecisionReason, `action "build"`) {
		t.Errorf("got reason %q, want it to name the action", got.PermissionDecisionReason)
	}
	rewritten := got.UpdatedInput["command"]
	for _, want := range []string{binary, "--config=", " run ", "-- /bin/sh -c", "'" + marker + " echo hi'"} {
		if !strings.Contains(rewritten, want) {
			t.Errorf("got %q, want it to contain %q", rewritten, want)
		}
	}

	t.Run("the rewritten command is confined", func(t *testing.T) {
		// What the harness would run. The original command line has to
		// survive the rewrite intact, or the action that matched here is not
		// the action that will be enforced there.
		dir, writable, config := workspace(t)
		script := fmt.Sprintf(
			`%v : > %v/w && echo wrote-inside; : > %v/w 2>/dev/null || echo blocked-outside`,
			marker, writable, dir)
		out := hookReply(t, config, claudePayload(script))
		if err := json.Unmarshal([]byte(out), &reply); err != nil {
			t.Fatalf("%v: %v", err, out)
		}
		// G204: running the command the hook asked for is the thing being
		// tested; a harness would run exactly this.
		cmd := exec.Command("/bin/sh", "-c", reply.HookSpecificOutput.UpdatedInput["command"]) //nolint:gosec
		stdout, err := cmd.Output()
		if err != nil {
			t.Fatalf("running the rewritten command: %v", err)
		}
		for _, want := range []string{"wrote-inside", "blocked-outside"} {
			if !strings.Contains(string(stdout), want) {
				t.Errorf("got %q, want it to contain %q", stdout, want)
			}
		}
	})
}

// TestHookAntigravity verifies the reply Antigravity reads, which carries the
// same decision and the same rewrite under different names.
func TestHookAntigravity(t *testing.T) {
	_, _, config := workspace(t)
	var reply struct {
		Decision  string            `json:"decision"`
		Reason    string            `json:"reason"`
		Overwrite map[string]string `json:"overwrite"`
	}
	out := hookReply(t, config, agyPayload(marker+" echo hi"))
	if err := json.Unmarshal([]byte(out), &reply); err != nil {
		t.Fatalf("%v: %v", err, out)
	}
	if reply.Decision != "allow" {
		t.Errorf("got %q, want allow (%v)", reply.Decision, reply.Reason)
	}
	rewritten := reply.Overwrite["CommandLine"]
	for _, want := range []string{binary, " run ", "-- /bin/sh -c", "'" + marker + " echo hi'"} {
		if !strings.Contains(rewritten, want) {
			t.Errorf("got %q, want it to contain %q", rewritten, want)
		}
	}
}

// TestHookDenials verifies that a command the configuration refuses is denied
// rather than rewritten, in both dialects, and that a configuration which
// cannot be compiled denies too: running unconfined because the policy could
// not be worked out is the one outcome to design against.
func TestHookDenials(t *testing.T) {
	_, _, config := workspace(t)
	broken := filepath.Join(t.TempDir(), "broken.yaml")
	if err := os.WriteFile(broken, []byte("allow:\n  - match: '('\n"), 0600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		config  string
		command string
		want    string
	}{
		{"a command line matched by a deny action", config, "git push origin", "no-push"},
		{"a command line no action matches", config, "curl https://example.com", "no matching allow action"},
		{"a configuration that cannot be compiled", broken, marker + " echo hi", "error parsing regexp"},
	} {
		var claude struct {
			HookSpecificOutput struct {
				PermissionDecision       string         `json:"permissionDecision"`
				PermissionDecisionReason string         `json:"permissionDecisionReason"`
				UpdatedInput             map[string]any `json:"updatedInput"`
			} `json:"hookSpecificOutput"`
		}
		out := hookReply(t, tc.config, claudePayload(tc.command))
		if err := json.Unmarshal([]byte(out), &claude); err != nil {
			t.Fatalf("%v: %v", err, out)
		}
		if got := claude.HookSpecificOutput.PermissionDecision; got != "deny" {
			t.Errorf("%v: got %q, want deny", tc.name, got)
		}
		if got := claude.HookSpecificOutput.PermissionDecisionReason; !strings.Contains(got, tc.want) {
			t.Errorf("%v: got reason %q, want it to mention %q", tc.name, got, tc.want)
		}
		if claude.HookSpecificOutput.UpdatedInput != nil {
			t.Errorf("%v: got a rewritten command for a denial", tc.name)
		}

		var agy struct {
			Decision  string         `json:"decision"`
			Reason    string         `json:"reason"`
			Overwrite map[string]any `json:"overwrite"`
		}
		out = hookReply(t, tc.config, agyPayload(tc.command))
		if err := json.Unmarshal([]byte(out), &agy); err != nil {
			t.Fatalf("%v: %v", err, out)
		}
		if agy.Decision != "deny" {
			t.Errorf("%v: got %q, want deny", tc.name, agy.Decision)
		}
		if agy.Overwrite != nil {
			t.Errorf("%v: got a rewritten command for a denial", tc.name)
		}
	}
}

// TestHookAbstains verifies that the hook says nothing about what it does not
// govern. A tool that does not run a command line is the harness's own
// business, and a command this hook already rewrote must not be rewritten
// again: the rewritten command arrives back as a tool call of its own, so
// without that it would wrap its own wrapper indefinitely.
func TestHookAbstains(t *testing.T) {
	_, _, config := workspace(t)
	for _, tc := range []struct {
		name    string
		payload any
	}{
		{"a tool that is not a shell", map[string]any{
			"hook_event_name": "PreToolUse",
			"tool_name":       "Read",
			"tool_input":      map[string]any{"file_path": "/private/tmp/x"},
		}},
		{"another harness's tool that is not a shell", map[string]any{
			"hookEventName": "PreToolUse",
			"toolCall": map[string]any{
				"name": "edit_file",
				"args": map[string]any{"Path": "/private/tmp/x"},
			},
		}},
		{"a command already rewritten by this hook",
			claudePayload(binary + " --config=" + config + " run -- /bin/sh -c '" + marker + " echo hi'")},
		{"a quoted command already rewritten by this hook",
			claudePayload("'" + binary + "' --config='" + config + "' run -- /bin/sh -c '" + marker + " echo '\\''hi'\\'''")},
	} {
		if got := hookReply(t, config, tc.payload, "--self="+binary); got != "" {
			t.Errorf("%v: got %q, want no answer at all", tc.name, got)
		}
	}

	// Commands crafted to look like a wrapped invocation must not trigger
	// abstention: they must be evaluated (and here denied).
	for _, tc := range []struct {
		name    string
		command string
	}{
		{"a wrapped command naming a different config",
			binary + " --config=/tmp/other.yaml run -- /bin/sh -c '" + marker + " echo hi'"},
		{"a wrapped command with trailing shell operators",
			binary + " --config=" + config + " run -- /bin/sh -c '" + marker + " echo hi' && echo pwned"},
		{"a command sharing only a binary path prefix",
			binary + "-evil --config=" + config + " run -- /bin/sh -c '" + marker + " echo hi'"},
	} {
		var reply struct {
			HookSpecificOutput struct {
				PermissionDecision string `json:"permissionDecision"`
			} `json:"hookSpecificOutput"`
		}
		out := hookReply(t, config, claudePayload(tc.command), "--self="+binary)
		if err := json.Unmarshal([]byte(out), &reply); err != nil {
			t.Fatalf("%v: %v: %q", tc.name, err, out)
		}
		if got := reply.HookSpecificOutput.PermissionDecision; got != "deny" {
			t.Errorf("%v: got decision %q, want deny", tc.name, got)
		}
	}
}

// TestProfileMultiConfigAndJSON verifies comma-separated config files, JSON
// configs, and direct command resolution.
func TestProfileMultiConfigAndJSON(t *testing.T) {
	t.Chdir(t.TempDir())
	dir, _, config := workspace(t)
	extra := filepath.Join(dir, "extra.yaml")
	if err := os.WriteFile(extra, []byte(`
allow:
  - name: extra-echo
    match: '^/bin/echo\b'
    permissions:
      - exec_glob('/bin/echo')
      - write_glob('`+dir+`/**')
`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Direct invocation of a binary (no shell) with comma-separated configs. The second
	// file adds an action the first does not have, which is what reading them
	// in order is for.
	stdout, stderr, err := run(t, "--config="+config+","+extra, "profile",
		"/bin/echo", "hi")
	if err != nil {
		t.Fatalf("%v (stderr: %s)", err, stderr)
	}
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, fmt.Sprintf(`(allow file-write* (regex #"^%s(/[^/]*)*$")`, resolvedDir)) {
		t.Errorf("the write grant from the second config file is missing:\n%s", stdout)
	}
	// The loader fragment is always emitted: a profile without it aborts the
	// command during exec with no output and nothing to attribute it to.
	if !strings.Contains(stdout, "(allow sysctl-read)") {
		t.Errorf("the loader fragment is missing:\n%s", stdout)
	}

	// JSON configuration file.
	jsonCfg := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(jsonCfg, []byte(`{
  "allow": [
    {
      "name": "json-echo",
      "match": "^/bin/echo\\b",
      "permissions": ["exec_glob('/bin/echo')"]
    }
  ]
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err = run(t, "--config="+jsonCfg, "profile", "/bin/echo", "hi")
	if err != nil {
		t.Fatalf("JSON config: %v (stderr: %s)", err, stderr)
	}
	if !strings.Contains(stdout, `; action: json-echo`) {
		t.Errorf("got\n%s\nwant action json-echo", stdout)
	}
}

// TestHookDecideOnly verifies that the decision can be made without the
// rewrite, which is how the policy is compared against a harness's own
// permission model. Nothing is enforced in that mode and the reason says so.
func TestHookDecideOnly(t *testing.T) {
	_, _, config := workspace(t)
	var reply struct {
		HookSpecificOutput struct {
			PermissionDecision       string         `json:"permissionDecision"`
			PermissionDecisionReason string         `json:"permissionDecisionReason"`
			UpdatedInput             map[string]any `json:"updatedInput"`
		} `json:"hookSpecificOutput"`
	}
	out := hookReply(t, config, claudePayload(marker+" echo hi"), "--decide-only")
	if err := json.Unmarshal([]byte(out), &reply); err != nil {
		t.Fatalf("%v: %v", err, out)
	}
	if got := reply.HookSpecificOutput.PermissionDecision; got != "allow" {
		t.Errorf("got %q, want allow", got)
	}
	if reply.HookSpecificOutput.UpdatedInput != nil {
		t.Errorf("got a rewritten command, want none")
	}
	if got := reply.HookSpecificOutput.PermissionDecisionReason; !strings.Contains(got, "not enforced") {
		t.Errorf("got %q, want it to say that nothing is enforced", got)
	}
}

// TestHookQuoting verifies that a command line survives the rewrite whatever
// it contains. The rewritten command is parsed by the harness's shell, so a
// quote in the original has to arrive at this program as a quote rather than
// as the end of an argument.
func TestHookQuoting(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "written")
	spec := fmt.Sprintf(`
allow:
  - name: build
    match: '^/bin/sh -c :\s*policy-test;'
    permissions:
      - exec_glob('/bin/sh', '/bin/bash')
      - process('fork', 'stdio')
      - env_new()
      - env_allow('^PATH$')
      - write_glob('%v/**')
`, dir)
	config := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(config, []byte(spec), 0600); err != nil {
		t.Fatal(err)
	}

	// Single quotes, double quotes and a dollar sign, each of which the
	// harness's shell would otherwise act on.
	command := fmt.Sprintf(`%v printf '%%s' "it's $PWD" > %v`, marker, target)
	var reply struct {
		HookSpecificOutput struct {
			UpdatedInput map[string]string `json:"updatedInput"`
		} `json:"hookSpecificOutput"`
	}
	out := hookReply(t, config, claudePayload(command))
	if err := json.Unmarshal([]byte(out), &reply); err != nil {
		t.Fatalf("%v: %v", err, out)
	}
	// G204: as above, running what the hook asked for is the point.
	cmd := exec.Command("/bin/sh", "-c", reply.HookSpecificOutput.UpdatedInput["command"]) //nolint:gosec
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("running the rewritten command: %v: %s", err, out)
	}
	written, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(written), "it's "; !strings.HasPrefix(got, want) {
		t.Errorf("got %q, want it to start with %q", got, want)
	}
}

func TestProfileGlobFlags(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}

	cfg := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(cfg, []byte(`
allow:
  - name: ls
    match: '^/bin/ls\b'
`), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, err := run(t, "--config="+cfg, "profile",
		"--read=./**",
		"--read=*.go",
		"--write=out/**",
		"--read-write=data/**",
		"--exec=bin/*",
		"--", "/bin/ls")
	if err != nil {
		t.Fatalf("profile with --read/--write/--read-write/--exec: %v (stderr: %s)", err, stderr)
	}
	for _, want := range []string{
		fmt.Sprintf(`(allow file-read* file-map-executable (regex #"^%s(/[^/]*)*$")`, resolvedDir),
		fmt.Sprintf(`(regex #"^%s/[^/]*\.go$")`, resolvedDir),
		fmt.Sprintf(`(allow file-write* (regex #"^%s/out(/[^/]*)*$")`, resolvedDir),
		fmt.Sprintf(`(allow file-read* file-map-executable (regex #"^%s/data(/[^/]*)*$")`, resolvedDir),
		fmt.Sprintf(`(allow file-write* (regex #"^%s/data(/[^/]*)*$")`, resolvedDir),
		fmt.Sprintf(`(allow process-exec (regex #"^%s/bin/[^/]*$")`, resolvedDir),
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("missing %q in profile:\n%s", want, stdout)
		}
	}

	for _, bad := range []string{"", "a/**/b"} {
		if _, _, err := run(t, "--config="+cfg, "profile", "--read="+bad, "--", "/bin/ls"); err == nil {
			t.Errorf("expected error for invalid --read=%q", bad)
		}
		if _, _, err := run(t, "--config="+cfg, "profile", "--read-write="+bad, "--", "/bin/ls"); err == nil {
			t.Errorf("expected error for invalid --read-write=%q", bad)
		}
		if _, _, err := run(t, "--config="+cfg, "profile", "--exec="+bad, "--", "/bin/ls"); err == nil {
			t.Errorf("expected error for invalid --exec=%q", bad)
		}
	}
}

func TestProfileActionScoping(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(cfg, []byte(`
allow:
  - name: parent
    match: '^/bin/sh\b'
    permissions:
      - read_glob('/tmp/**')
      - action('echo-only')
  - name: echo-only
    match: '^/bin/echo\b'
    permissions:
      - read_glob('/tmp/**')
  - name: other
    match: '^/bin/ls\b'
    permissions:
      - read_glob('/tmp/**')
`), 0o600); err != nil {
		t.Fatal(err)
	}

	// --action selects echo-only and rejects /bin/ls.
	stdout, stderr, err := run(t, "--config="+cfg, "profile", "--action=echo-only", "--", "/bin/echo", "hi")
	if err != nil || !strings.Contains(stdout, "; action: echo-only") {
		t.Fatalf("profile --action=echo-only: err=%v stderr=%s stdout=%s", err, stderr, stdout)
	}
	if _, _, err := run(t, "--config="+cfg, "profile", "--action=echo-only", "--", "/bin/ls"); err == nil {
		t.Fatal("expected /bin/ls to be denied under --action=echo-only")
	}

	// --parent-action selects only echo-only, rejecting parent and other.
	stdout, stderr, err = run(t, "--config="+cfg, "profile", "--parent-action=parent", "--", "/bin/echo", "hi")
	if err != nil || !strings.Contains(stdout, "; action: echo-only") {
		t.Fatalf("profile --parent-action=parent: err=%v stderr=%s stdout=%s", err, stderr, stdout)
	}
	if _, _, err := run(t, "--config="+cfg, "profile", "--parent-action=parent", "--", "/bin/ls"); err == nil {
		t.Fatal("expected /bin/ls to be denied under --parent-action=parent")
	}
}

func TestExecRefusals(t *testing.T) {
	t.Chdir(t.TempDir())
	_, _, config := workspace(t)
	if _, stderr, err := run(t, "--config="+config, "exec", "--", "/bin/sh", "-c", "git push origin"); err == nil || !strings.Contains(stderr, `denied by action "no-push"`) {
		t.Fatalf("expected deny error for exec, got err=%v stderr=%q", err, stderr)
	}
	if _, stderr, err := run(t, "--config="+config, "run", "--no-proxy", "--action=missing", "--", "/bin/sh", "-c", "echo hi"); err == nil || !strings.Contains(stderr, `unknown allow action "missing"`) {
		t.Fatalf("expected unknown action error for run, got err=%v stderr=%q", err, stderr)
	}
}

// netaclWorkspace writes a configuration whose allow action carries a network
// ACL permitting one loopback port, which is what makes run start a proxy.
func netaclWorkspace(t *testing.T, upstreamPort int) string {
	t.Helper()
	dir := t.TempDir()
	spec := fmt.Sprintf(`
network:
  upstream:
    domains:
      allow: ['upstream.example.com']
    ips:
      allow_private: true
    ports:
      allow: [%d]
allow:
  - name: fetch
    match: '^/bin/echo\b'
    permissions:
      - exec_glob('/bin/echo')
      - env_new()
      - env_allow('^PATH$')
      - netacl('upstream')
`, upstreamPort)
	config := filepath.Join(dir, "netacl.yaml")
	if err := os.WriteFile(config, []byte(spec), 0600); err != nil {
		t.Fatal(err)
	}
	return config
}

// TestRunStartsTheProxy covers the whole of what run adds over exec: a matched
// action carrying network ACLs gets a local proxy, the profile gets the grant
// that reaches it, the command gets the proxy variables, and the command runs.
//
// It is also the regression test for a panic that made every run invocation
// fail: permissions.Decision's accessors are single-use, and run rendered the
// profile with cmdperms.SBPL - which spends the one read of Argv - and then
// read Argv again to build the command.
func TestRunStartsTheProxy(t *testing.T) {
	config := netaclWorkspace(t, 9999)
	stdout, stderr, err := run(t, "--config="+config, "run", "--print-profile", "--", "/bin/echo", "ran")
	if err != nil {
		t.Fatalf("%v (stderr: %v)", err, stderr)
	}
	if got := strings.TrimSpace(stdout); got != "ran" {
		t.Errorf("got stdout %q, want %q", got, "ran")
	}
	// The profile grants outbound TCP to a loopback port, and to nothing else.
	if !strings.Contains(stderr, "network-outbound") {
		t.Errorf("no network grant in the profile:\n%s", stderr)
	}
	if !strings.Contains(stderr, `(remote tcp "localhost:`) {
		t.Errorf("the network grant is not scoped to a loopback port:\n%s", stderr)
	}

	// --no-proxy is the way to run the same action unproxied, and then there is
	// no network grant at all rather than an unreachable one.
	_, noProxyStderr, err := run(t, "--config="+config, "run", "--no-proxy", "--print-profile", "--", "/bin/echo", "ran")
	if err != nil {
		t.Fatalf("--no-proxy: %v (stderr: %v)", err, noProxyStderr)
	}
	if strings.Contains(noProxyStderr, "network-outbound") {
		t.Errorf("--no-proxy still granted network:\n%s", noProxyStderr)
	}
}

// TestRunAndExecAgree checks that the two forms decide the same thing for the
// same command line. They render the profile by different routes - exec through
// Matcher.Eval, run through cmdperms.Check and cmdperms.Profile - and a
// divergence would mean a command confined one way and not the other.
func TestRunAndExecAgree(t *testing.T) {
	dir, writable, config := workspace(t)
	script := fmt.Sprintf(`: > %v/w && echo wrote-inside; : > %v/w 2>/dev/null || echo blocked-outside`,
		writable, dir)
	for _, subcmd := range []string{"run", "exec"} {
		stdout, stderr, err := run(t, "--config="+config, subcmd, "--", "/bin/sh", "-c", marker+" "+script)
		if err != nil {
			t.Fatalf("%v: %v (stderr: %v)", subcmd, err, stderr)
		}
		for _, want := range []string{"wrote-inside", "blocked-outside"} {
			if !strings.Contains(stdout, want) {
				t.Errorf("%v: got %q, want it to contain %q", subcmd, stdout, want)
			}
		}
	}
}
