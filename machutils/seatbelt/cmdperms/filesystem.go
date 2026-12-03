// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package cmdperms

import (
	"context"
	"fmt"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/cmdutil/registry"
	"cloudeng.io/macos/machutils/seatbelt/sbpl"
)

// filePermission is the compiled form of the six filesystem permission
// functions named by [permissions.FileFuncs]: a set of paths in one of the three
// filesystem dimensions, named either exactly (the _file forms) or as a tree
// (the _fs forms).
//
// The paths are held as written and resolved on use, by [sbpl.AllowRead] and
// friends when rendering and by [sbpl.Covers] when matching, because the
// kernel matches the paths it resolves rather than the ones a configuration
// spells.
type filePermission struct {
	op      string
	fn      string
	args    []string
	subtree bool
	paths   []sbpl.Path
}

// Kind returns the kind of filesystem access this permission governs, which is
// one of [permissions.KindFileRead], [permissions.KindFileWrite] or
// [permissions.KindFileExec].
func (p *filePermission) Kind() string { return p.op }

// String renders the permission as the expression it was written as.
func (p *filePermission) String() string { return expr(p.fn, p.args) }

// Match reports whether req names a path this permission covers.
func (p *filePermission) Match(_ context.Context, req permissions.Request) (bool, string, error) {
	r, ok := req.(permissions.FileRequest)
	if !ok || r.Op != p.op {
		return false, "", nil
	}
	covered, err := sbpl.Covers(p.paths, r.Path)
	if err != nil || !covered {
		return false, "", err
	}
	return true, p.String(), nil
}

// Allow renders the rules permitting this access.
//
// Read grants carry file-map-executable alongside file-read*, because loading
// a library is a read in the essential vocabulary and two separate SBPL
// operations here; a read grant that omitted the mapping would let a program
// open a dylib and not link it.
func (p *filePermission) Allow() (string, error) {
	switch p.op {
	case permissions.KindFileRead:
		return sbpl.AllowRead(p.paths...)
	case permissions.KindFileWrite:
		return sbpl.AllowWrite(p.paths...)
	case permissions.KindFileExec:
		if p.subtree {
			// See ErrCannotEnforce. The rule this needs is process-exec over a
			// (subpath ...) filter, which SBPL accepts and sbpl.Invocations
			// does not emit - it takes exact paths only.
			return "", fmt.Errorf("%v: %w: %v: a profile names the executables it permits one at a time",
				p.fn, ErrCannotEnforce, p)
		}
		return sbpl.Invocations(false, p.args...)
	}
	return "", fmt.Errorf("%v: unknown filesystem kind %q", p.fn, p.op)
}

// Deny renders the rules withholding this access. Every filesystem
// dimension can be withheld, including the exec subtree that cannot be
// granted, because an exclusion names paths and SBPL's deny filters accept a
// subpath as readily as a literal.
func (p *filePermission) Deny() (string, error) {
	rules, err := denyFragment(p.op, p.paths)
	if err != nil {
		return "", fmt.Errorf("%v: %w", p.fn, err)
	}
	return rules, nil
}

// denyFragment renders the exclusion for one filesystem dimension. It is
// shared with fileFactory, which uses it to validate paths.
func denyFragment(kind string, paths []sbpl.Path) (string, error) {
	switch kind {
	case permissions.KindFileRead:
		return sbpl.DenyRead(paths...)
	case permissions.KindFileWrite:
		return sbpl.DenyWrite(paths...)
	case permissions.KindFileExec:
		return sbpl.DenyExec(paths...)
	}
	return "", fmt.Errorf("unknown filesystem kind %q", kind)
}

// fileFactory returns a factory for one of the filesystem permission
// functions. It is built from a [permissions.EssentialFunc] rather than from
// literals so that a function added to the essential vocabulary is either
// provided here or fails this package's own tests.
func fileFactory(f permissions.EssentialFunc) registry.New[*filePermission] {
	return func(_ context.Context, args ...any) (*filePermission, error) {
		paths, err := stringArgs(f.Name, args)
		if err != nil {
			return nil, err
		}
		fragments := sbpl.Literal(paths...)
		if f.Subtree {
			fragments = sbpl.Subtree(paths...)
		}
		// Validated here, while the configuration is still in hand and there
		// is somewhere to print the answer, rather than when a command is
		// about to run. Through the deny builder because that is the one
		// which accepts every shape this function can be given, a subtree of
		// executables included.
		if _, err := denyFragment(f.Kind, fragments); err != nil {
			return nil, fmt.Errorf("%v: %w", f.Name, err)
		}
		return &filePermission{
			op:      f.Kind,
			fn:      f.Name,
			args:    paths,
			subtree: f.Subtree,
			paths:   fragments,
		}, nil
	}
}
