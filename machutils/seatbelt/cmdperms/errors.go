// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package cmdperms

import "errors"

var (
	// ErrCannotEnforce is returned for a permission whose argument says more
	// than SBPL can express: outbound access to a host that is not the
	// loopback interface, for instance, or a subtree of executables.
	//
	// It is an error rather than a narrowing because a configuration is only
	// portable if what it names is either enforced as written or refused.
	//
	// Two functions carry it today. net_connect refuses any target that is not
	// a named TCP port on the loopback interface, because the host part of an
	// SBPL network address can only be written as * or localhost and there are
	// no port ranges. exec_fs is refused on every input: the operation needed
	// is process-exec over a subpath filter, which SBPL supports and the sbpl
	// package does not yet emit, so an exec_fs grant has nothing to render. It
	// still compiles, because the ! form renders through DenyExec, which does
	// accept subtrees - so exec_fs can be withheld but not granted, and the
	// error arrives when a decision tries to grant it.
	ErrCannotEnforce = errors.New("permission cannot be enforced by an SBPL profile")

	// ErrCannotWithhold is returned for a permission written with the ! form
	// that SBPL has no way to express as an exclusion. A profile can withhold
	// a path from what it grants, but it cannot grant every Mach service
	// except one, or every port except one: those dimensions are allow-lists
	// with nothing to subtract from.
	//
	// It is an error rather than a warning because the alternative is a
	// configuration that states a restriction and a profile that does not
	// carry it, which is the one outcome worth refusing to produce.
	ErrCannotWithhold = errors.New("permission cannot be withheld by an SBPL profile")

	// ErrUnknownCapability is returned for a process capability that is not
	// one of those listed by Capabilities.
	//
	// Granting nothing for a misspelled capability would produce a profile
	// that aborts the command during exec with no output and nothing to
	// attribute it to, so the name is checked when the configuration is
	// compiled.
	ErrUnknownCapability = errors.New("unknown process capability")

	// ErrNoArguments is returned by a permission function called with no
	// arguments, which never means what it would have to mean to be useful:
	// read_fs() names no tree, process() names no capability.
	ErrNoArguments = errors.New("at least one argument is required")

	// ErrNotAllowed is returned by [Eval] for a request the configuration
	// denies, since there is no profile for a command that is not permitted to
	// run at all. A caller that treated a denial as a profile would run the
	// command confined rather than not running it.
	ErrNotAllowed = errors.New("the request is not allowed")

	// ErrUnsupportedRequest is returned by [Eval] for a request that names no
	// command line, and so nothing a profile can be rendered for. The other
	// request kinds are questions about a decision already taken; ask them
	// with [permissions.Decision.Check].
	ErrUnsupportedRequest = errors.New("no SBPL can be rendered for this request kind")

	// ErrNoCommand is returned by [Eval] and [SBPL] when the request or
	// decision carries an empty Argv.
	ErrNoCommand = errors.New("the request names no command")
)
