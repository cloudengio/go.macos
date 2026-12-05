// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin && cgo

package sbexec_test

import (
	"errors"
	"testing"

	"cloudeng.io/macos/machutils/seatbelt/sbexec"
)

// TestApplyValidation verifies the preflight validation Apply does before
// reaching libsandbox. It is the only thing about Apply that can be tested in
// process: a profile that compiles would confine the rest of this test binary
// and could not be undone, which is why every other case here runs in a
// subprocess.
func TestApplyValidation(t *testing.T) {
	if err := sbexec.Apply("(version 1)\x00(deny default)"); !errors.Is(err, sbexec.ErrApplyFailed) {
		t.Errorf("Apply with a NUL byte: got %v, want %v", err, sbexec.ErrApplyFailed)
	}
}

// TestExecValidation verifies that Exec refuses a command it cannot attach a
// policy to, before applying anything. Applying first and failing afterwards
// would leave this process confined for nothing.
func TestExecValidation(t *testing.T) {
	for _, argv := range [][]string{nil, {}, {"sh"}, {"./sh"}} {
		if err := sbexec.Exec("(version 1)\n(deny default)\n", argv, nil); !errors.Is(err, sbexec.ErrNoCommand) {
			t.Errorf("Exec(%q): got %v, want %v", argv, err, sbexec.ErrNoCommand)
		}
	}
}
