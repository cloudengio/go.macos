// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package seatbelt_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt"
	"cloudeng.io/macos/machutils/seatbelt/cmdperms"
)

const matcherSpec = `
actions:
  deny:
    - name: no-shell
      match: '^/bin/sh'
  allow:
    - name: read-notes
      match: '^/bin/cat'
      permissions:
        - "exec_file('/bin/cat')"
        - "read_fs('/private/tmp/notes')"
        - "!read_file('/private/tmp/notes/.secret')"
        - "process('runtime', 'stdio')"
        - "env_allow('^PATH$')"
`

func compileMatcher(t *testing.T, spec string) *seatbelt.Matcher {
	t.Helper()
	cfg, err := permissions.ParseYAML([]byte(spec))
	if err != nil {
		t.Fatalf("parsing: %v", err)
	}
	m, err := seatbelt.Compile(context.Background(), cfg)
	if err != nil {
		t.Fatalf("compiling: %v", err)
	}
	return m
}

// TestCompile records that Compile needs no registries from its caller: the
// two it uses satisfy the essential vocabulary between them, which
// Config.Compile checks before compiling anything.
func TestCompile(t *testing.T) {
	if m := compileMatcher(t, matcherSpec); m.Policy == nil {
		t.Fatal("Compile returned a Matcher with no Policy")
	}
}

func TestEval(t *testing.T) {
	m := compileMatcher(t, matcherSpec)
	profile, dec, err := m.Eval(context.Background(),
		permissions.ActionRequest{Argv: []string{"/bin/cat", "notes.txt"}})
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	if !dec.Allowed || dec.Action != "read-notes" {
		t.Errorf("decision: allowed=%v action=%q", dec.Allowed, dec.Action)
	}
	// The preamble is the composer's, emitted once and first.
	if !strings.HasPrefix(profile, "(version 1)\n(deny default)\n") {
		t.Errorf("profile does not begin with the preamble:\n%v", profile)
	}
	if n := strings.Count(profile, "(deny default)"); n != 1 {
		t.Errorf("got %v (deny default) lines, want 1", n)
	}
	for _, want := range []string{
		`(allow process-exec (literal "/bin/cat"))`,
		`(allow file-read* file-map-executable (subpath "/private/tmp/notes"))`,
		`(allow sysctl-read)`,
	} {
		if !strings.Contains(profile, want) {
			t.Errorf("profile is missing %v:\n%v", want, profile)
		}
	}
	// The exclusion has to follow the grant it subtracts from.
	allow := strings.Index(profile, `(subpath "/private/tmp/notes")`)
	deny := strings.Index(profile, `(deny file-read* file-map-executable (literal "/private/tmp/notes/.secret")`)
	if deny < 0 || deny < allow {
		t.Errorf("the exclusion is missing or precedes its grant:\n%v", profile)
	}
	// The environment is what the configuration's filters made of this
	// process's, not this process's. Note that env_allow takes a regular
	// expression rather than a name, and an unanchored one matches GOPATH and
	// FPATH as readily as PATH.
	if len(dec.Env) != 1 || !strings.HasPrefix(dec.Env[0], "PATH=") {
		t.Errorf("env is %q, want only PATH", dec.Env)
	}
}

func TestEvalRefusals(t *testing.T) {
	m := compileMatcher(t, matcherSpec)
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		req  permissions.Request
		want error
	}{
		{"denied action", permissions.ActionRequest{Argv: []string{"/bin/sh", "-c", "x"}}, cmdperms.ErrNotAllowed},
		{"unmatched action", permissions.ActionRequest{Argv: []string{"/usr/bin/git", "push"}}, cmdperms.ErrNotAllowed},
		{"no command", permissions.ActionRequest{}, cmdperms.ErrNoCommand},
		{"wrong request kind", permissions.EnvRequest{Name: "PATH"}, cmdperms.ErrUnsupportedRequest},
		{"file request", permissions.FileRequest{Op: permissions.KindFileRead, Path: "/x"}, cmdperms.ErrUnsupportedRequest},
	} {
		profile, _, err := m.Eval(ctx, tc.req)
		if !errors.Is(err, tc.want) {
			t.Errorf("%v: got %v, want %v", tc.name, err, tc.want)
		}
		if profile != "" {
			t.Errorf("%v: returned a profile despite the error", tc.name)
		}
	}
}
