// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package sbpl_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cloudeng.io/macos/machutils/seatbelt/sbpl"
)

func TestLoader(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	bin := filepath.Join(dir, "mybin")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(bin)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "linkbin")
	if err := os.Symlink(bin, link); err != nil {
		t.Fatal(err)
	}

	t.Run("resolved binary", func(t *testing.T) {
		frag, err := sbpl.Loader(resolved)
		if err != nil {
			t.Fatal(err)
		}
		if err := sbpl.ValidateFragment(frag); err != nil {
			t.Fatalf("Loader returned invalid fragment: %v", err)
		}
		for _, want := range []string{
			`(literal "` + resolved + `")`,
			`(path-ancestors "` + resolved + `")`,
			`(allow file-read*` + "\n" + `  (literal "/"))`,
			`(allow sysctl-read)`,
			`(regex #"^/dev/ttys[0-9]+$")`,
		} {
			if !strings.Contains(frag, want) {
				t.Errorf("fragment missing %q:\n%s", want, frag)
			}
		}
		if strings.Contains(frag, "(version 1)") || strings.Contains(frag, "(deny default)") {
			t.Errorf("Loader must return rules only without preamble:\n%s", frag)
		}
	})

	t.Run("symlinked binary emits both resolved and given", func(t *testing.T) {
		frag, err := sbpl.Loader(link)
		if err != nil {
			t.Fatal(err)
		}
		cleanedLink := filepath.Clean(link)
		for _, want := range []string{
			`(literal "` + resolved + `")`,
			`(path-ancestors "` + cleanedLink + `")`,
			`(literal "` + cleanedLink + `")`,
		} {
			if !strings.Contains(frag, want) {
				t.Errorf("symlink loader missing %q:\n%s", want, frag)
			}
		}
	})
}

func TestLoaderErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Symlink pointing to a filename with a double-quote.
	badTarget := filepath.Join(dir, `bad"bin`)
	if err := os.WriteFile(badTarget, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	badLink := filepath.Join(dir, "clean-link")
	if err := os.Symlink(badTarget, badLink); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		path string
		want error
	}{
		{"empty path", "", sbpl.ErrPathNotAbsolute},
		{"relative path", "bin/sh", sbpl.ErrPathNotAbsolute},
		{"quote in path", `/tmp/a"b`, sbpl.ErrPathNotRepresentable},
		{"backslash in path", `/tmp/a\b`, sbpl.ErrPathNotRepresentable},
		{"newline in path", "/tmp/a\nb", sbpl.ErrPathNotRepresentable},
		{"NUL in path", "/tmp/a\x00b", sbpl.ErrPathNotRepresentable},
		{"symlink to unrepresentable target", badLink, sbpl.ErrPathNotRepresentable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := sbpl.Loader(tc.path); !errors.Is(err, tc.want) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}

	if _, err := sbpl.Loader(filepath.Join(dir, "does-not-exist")); err == nil {
		t.Error("expected error for non-existent binary")
	}
}

func TestEmbeddedStaticFragments(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		fn   func() (string, error)
		want string
	}{
		{"Stdio", sbpl.Stdio, `(literal "/dev/null")`},
		{"ProcessRuntime", sbpl.ProcessRuntime, `(allow sysctl-read)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frag, err := tc.fn()
			if err != nil {
				t.Fatal(err)
			}
			if err := sbpl.ValidateFragment(frag); err != nil {
				t.Fatalf("invalid fragment: %v", err)
			}
			if !strings.Contains(frag, tc.want) {
				t.Errorf("got\n%s\nwant %q", frag, tc.want)
			}
		})
	}
}
