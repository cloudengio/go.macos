// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package sbpl_test

import (
	"errors"
	"testing"

	"cloudeng.io/macos/machutils/seatbelt/sbpl"
)

func TestCovers(t *testing.T) {
	for _, tc := range []struct {
		paths []sbpl.Path
		query string
		want  bool
	}{
		{sbpl.Subtree("/private/etc"), "/private/etc/hosts", true},
		{sbpl.Subtree("/private/etc"), "/private/etc", true},
		{sbpl.Subtree("/private/etc"), "/private/etcetera", false},
		{sbpl.Literal("/private/etc/hosts"), "/private/etc/hosts", true},
		{sbpl.Literal("/private/etc"), "/private/etc/hosts", false},
		{sbpl.Literal("/private/etc/hosts", "/dev/null"), "/dev/null", true},
		{nil, "/dev/null", false},
		// Both sides are resolved, so a rule naming one spelling covers a
		// request naming the other: /tmp is /private/tmp.
		{sbpl.Subtree("/tmp"), "/private/tmp", true},
		{sbpl.Subtree("/private/tmp"), "/tmp", true},
	} {
		got, err := sbpl.Covers(tc.paths, tc.query)
		if err != nil {
			t.Errorf("%v covers %v: %v", tc.paths, tc.query, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%v covers %v: got %v, want %v", tc.paths, tc.query, got, tc.want)
		}
	}
}

func TestCoversRejectsRelative(t *testing.T) {
	if _, err := sbpl.Covers(sbpl.Subtree("/private/etc"), "etc/hosts"); !errors.Is(err, sbpl.ErrPathNotAbsolute) {
		t.Errorf("got %v, want ErrPathNotAbsolute", err)
	}
}
