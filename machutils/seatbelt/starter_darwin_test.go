// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin && cgo

package seatbelt_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cloudeng.io/cmdutil/cmdrunner"
	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt"
)

// TestStarterConfines runs commands through a cmdrunner.ProcessRunner whose
// starter is the matcher's, and checks that the kernel enforces the profile,
// that the Chain's environment is subject to the policy's filters, and that a
// hook's adjustment is applied and finished.
func TestStarterConfines(t *testing.T) {
	dir := t.TempDir()
	notes := filepath.Join(dir, "notes.txt")
	secret := filepath.Join(dir, "secret.txt")
	for path, content := range map[string]string{notes: "visible", secret: "classified"} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	spec := fmt.Sprintf(`
allow:
  - name: cat
    match: '^/bin/cat'
    permissions:
      - "exec_glob('/bin/cat')"
      - "read_glob('%v/**')"
      - "!read_glob('%v')"
      - "process('runtime', 'stdio')"
  - name: env
    match: '^/usr/bin/env$'
    permissions:
      - "exec_glob('/usr/bin/env')"
      - "process('runtime', 'stdio')"
      - "env_new()"
      - "env_allow('^PATH$', '^KEPT$')"
`, dir, secret)
	m := compileMatcher(t, spec)

	done := 0
	hook := func(_ context.Context, _ *permissions.Decision) (seatbelt.Adjustment, error) {
		return seatbelt.Adjustment{
			Env:  func(env []string) []string { return append(env, "ADDED=1") },
			Done: func() { done++ },
		}, nil
	}
	r := cmdrunner.NewProcessRunner(cmdrunner.WithProcessStarter(m.Starter(seatbelt.WithDecisionHook(hook))))
	run := func(name string, args ...string) (string, error) {
		c := cmdrunner.New(cmdrunner.WithExecutor(r), cmdrunner.WithEnv("KEPT=yes", "DROPPED=no")).
			Run(t.Context(), name, args...)
		return strings.TrimSpace(c.Results().Last().Output()), c.Err()
	}

	if got, err := run("/bin/cat", notes); err != nil || got != "visible" {
		t.Errorf("granted file: got %q, %v", got, err)
	}
	if got, err := run("/bin/cat", secret); err == nil {
		t.Errorf("withheld file was readable: %q", got)
	}
	out, err := run("/usr/bin/env")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "KEPT=yes") || !strings.Contains(out, "ADDED=1") || strings.Contains(out, "DROPPED") {
		t.Errorf("unexpected environment:\n%v", out)
	}
	if done != 3 {
		t.Errorf("hook Done called %v times, want 3", done)
	}
}
