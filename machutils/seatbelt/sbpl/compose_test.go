// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package sbpl_test

import (
	"errors"
	"strings"
	"testing"

	"cloudeng.io/macos/machutils/seatbelt/sbpl"
)

func TestComposeOrderingAndPreamble(t *testing.T) {
	t.Parallel()
	loader, err := sbpl.Loader("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	inv, err := sbpl.Invocations(true, "/bin/bash")
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sbpl.Signals(sbpl.SignalProcessGroup)
	if err != nil {
		t.Fatal(err)
	}
	deny, err := sbpl.DenyRead(sbpl.Subtree("/private/tmp/secrets")...)
	if err != nil {
		t.Fatal(err)
	}

	got, err := sbpl.Compose(loader, "", inv, sig, deny)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, sbpl.Preamble) {
		t.Fatalf("missing preamble:\n%s", got)
	}
	loaderIdx := strings.Index(got, `(allow process-exec`+"\n"+`  (literal "/bin/sh"))`)
	invIdx := strings.Index(got, `(allow process-fork)`)
	sigIdx := strings.Index(got, `(allow signal (target pgrp))`)
	denyIdx := strings.Index(got, `(deny file-read* file-map-executable`)
	if loaderIdx < 0 || invIdx <= loaderIdx || sigIdx <= invIdx || denyIdx <= sigIdx {
		t.Fatalf("unexpected ordering (loader=%d inv=%d sig=%d deny=%d):\n%s",
			loaderIdx, invIdx, sigIdx, denyIdx, got)
	}
}

func TestComposeCommentIsolation(t *testing.T) {
	t.Parallel()
	// A trailing ; comment without a newline must not swallow the next fragment,
	// and a ; comment mentioning (deny default) or (version 1) must be allowed.
	f1 := ";; mentions (version 1) and (deny default)\n(allow sysctl-read) ;; trailing comment"
	f2 := "(allow process-fork)"
	got, err := sbpl.Compose(f1, f2)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, ";; trailing comment\n(allow process-fork)\n") {
		t.Errorf("comment swallowed next fragment:\n%s", got)
	}
}

func TestComposeRejectsUnsafeFragments(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		frag string
	}{
		{"NUL byte", "(allow sysctl-read)\x00"},
		{"version directive", "(version 1)"},
		{"whitespace version directive", "( version\n 1 )"},
		{"deny default", "(deny default)"},
		{"whitespace deny default", "( deny\tdefault )"},
		{"allow default", "(allow default)"},
		{"unclosed paren", "(allow sysctl-read"},
		{"extra closing paren", "(allow sysctl-read))"},
		{"unclosed string", `(allow file-read* (literal "/tmp`},
		{"unclosed regex literal", `(allow file-ioctl (regex #"^/dev/tty))`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := sbpl.Compose("", tc.frag); !errors.Is(err, sbpl.ErrInvalidFragment) {
				t.Errorf("Compose(_, %q): got %v, want %v", tc.frag, err, sbpl.ErrInvalidFragment)
			}
			if _, err := sbpl.Compose(tc.frag); !errors.Is(err, sbpl.ErrInvalidFragment) {
				t.Errorf("Compose(%q): got %v, want %v", tc.frag, err, sbpl.ErrInvalidFragment)
			}
		})
	}

	// Literal string containing "(deny default)" and escaped quotes/backslashes.
	okFrag := `(allow file-read* (literal "/tmp/(deny default)") (regex #"^/tmp/\"a\\b$"))`
	if _, err := sbpl.Compose(okFrag); err != nil {
		t.Errorf("string literal wrongly rejected: %v", err)
	}
}

func FuzzComposeAndValidateFragment(f *testing.F) {
	f.Add("(allow sysctl-read)", "(allow process-fork)")
	f.Add(";; comment", `(allow file-read* (literal "/tmp/x"))`)
	f.Add("(deny default)", "(version 1)")
	f.Add(`(allow file-ioctl (regex #"^/dev/ttys[0-9]+$"))`, ";; end")

	f.Fuzz(func(t *testing.T, loader, frag string) {
		out, err := sbpl.Compose(loader, frag)
		if err != nil {
			return
		}
		if !strings.HasPrefix(out, sbpl.Preamble) {
			t.Fatalf("composed policy missing preamble: %q", out)
		}
		if strings.IndexByte(out, 0) >= 0 {
			t.Fatalf("composed policy contains NUL byte: %q", out)
		}
		body := strings.TrimPrefix(out, sbpl.Preamble)
		if err := sbpl.ValidateFragment(body); err != nil {
			t.Fatalf("composed body failed ValidateFragment: %v\nbody:\n%s", err, body)
		}
	})
}

func FuzzFragments(f *testing.F) {
	f.Add("/bin/sh", "/tmp/a", "com.apple.a", "127.0.0.1:8080", true, 3)
	f.Add(`/tmp/bad"path`, `/tmp/x\y`, "bad name", "10.0.0.1:443", false, 99)

	f.Fuzz(func(t *testing.T, execPath, fsPath, mach, ep string, fork bool, sig int) {
		var frags []string
		if f1, err := sbpl.Invocations(fork, execPath); err == nil {
			frags = append(frags, f1)
		}
		if f2, err := sbpl.AllowWrite(sbpl.Subtree(fsPath)...); err == nil {
			frags = append(frags, f2)
		}
		if f3, err := sbpl.DenyRead(sbpl.Literal(fsPath)...); err == nil {
			frags = append(frags, f3)
		}
		if f4, err := sbpl.MachLookup(mach); err == nil {
			frags = append(frags, f4)
		}
		if f5, err := sbpl.NetworkOutboundTCP(ep); err == nil {
			frags = append(frags, f5)
		}
		if f6, err := sbpl.Signals(sbpl.SignalTarget(sig)); err == nil {
			frags = append(frags, f6)
		}
		if _, err := sbpl.Compose("", frags...); err != nil {
			t.Fatalf("Compose failed on generated fragments: %v\nfrags:\n%s", err, strings.Join(frags, "\n"))
		}
	})
}
