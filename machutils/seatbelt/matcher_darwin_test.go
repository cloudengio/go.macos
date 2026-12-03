// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin && cgo

package seatbelt_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt"
)

// TestEvalConfines runs a command under what Eval rendered and checks that the
// kernel agrees with the configuration: the granted read works, the withheld
// one does not, and a file the configuration never named does not either.
//
// It uses [seatbelt.Matcher.Run] rather than [seatbelt.Matcher.Exec] because
// Exec replaces this process, which a test cannot survive. The two differ only
// in that, so this covers what can be observed of both.
func TestEvalConfines(t *testing.T) {
	dir := t.TempDir()
	notes := filepath.Join(dir, "notes.txt")
	secret := filepath.Join(dir, "secret.txt")
	for path, content := range map[string]string{notes: "visible", secret: "classified"} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// t.TempDir is under /var, which resolves to /private/var. The spelling
	// here does not matter because the rules name resolved paths and sbpl
	// resolves them, which is the point of resolving at render time.
	spec := fmt.Sprintf(`
actions:
  allow:
    - name: cat
      match: '^/bin/cat'
      permissions:
        - "exec_file('/bin/cat')"
        - "read_fs('%v')"
        - "!read_file('%v')"
        - "process('runtime', 'stdio')"
`, dir, secret)

	m := compileMatcher(t, spec)
	ctx := context.Background()
	if profile, _, err := m.Eval(ctx,
		permissions.ActionRequest{Argv: []string{"/bin/cat", notes}}); err != nil {
		t.Fatalf("Eval: %v", err)
	} else {
		t.Logf("profile:\n%v", profile)
	}

	// Stdout is a bytes.Buffer, so os/exec gives the command a pipe. A regular
	// file would need a read-metadata grant of its own, because cat calls
	// fstat on its output to size its buffer.
	read := func(path string) (string, error) {
		argv := []string{"/bin/cat", path}
		// The argv is this test's own, and running it confined is the point.
		cmd := exec.Command(argv[0], argv[1:]...) //nolint:gosec // see above
		var stdout bytes.Buffer
		cmd.Stdout = &stdout
		err := m.Run(ctx, permissions.ActionRequest{Argv: argv}, cmd)
		return strings.TrimSpace(stdout.String()), err
	}

	if got, err := read(notes); err != nil || got != "visible" {
		t.Errorf("reading the granted file: got %q, %v; want %q", got, err, "visible")
	}
	if got, err := read(secret); err == nil {
		t.Errorf("the withheld file was readable: %q", got)
	}
	if got, err := read("/private/etc/hosts"); err == nil {
		t.Errorf("a file the configuration never named was readable: %q", got)
	}
}

// TestRunRefusesACallerEnv records that Run will not replace an environment
// the caller set. The configuration decides what the command is given, so the
// two cannot both be honoured and the conflict is reported rather than
// resolved in silence.
func TestRunRefusesACallerEnv(t *testing.T) {
	m := compileMatcher(t, matcherSpec)
	cmd := exec.Command("/bin/cat", "/private/tmp/notes/x")
	cmd.Env = []string{"PATH=/usr/bin"}
	err := m.Run(context.Background(),
		permissions.ActionRequest{Argv: []string{"/bin/cat", "/private/tmp/notes/x"}}, cmd)
	if !errors.Is(err, seatbelt.ErrEnvNotFromPolicy) {
		t.Errorf("got %v, want ErrEnvNotFromPolicy", err)
	}
	if cmd.Process != nil {
		t.Error("the command was started despite the refusal")
	}
}
