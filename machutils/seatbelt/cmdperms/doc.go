// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Package cmdperms implements the [cloudeng.io/cmdutil/permissions]
// permission functions for macOS seatbelt, compiling each one to the SBPL
// fragment that enforces it.
//
// It provides two things:
//
//   - every function in [permissions.EssentialFuncs] that is not built in to
//     the permissions package itself: net_connect and signal, plus seatbelt
//     implementations of read_regex, write_regex, exec_regex (and via them
//     read_glob, write_glob, exec_glob and the read_write_glob and
//     read_write_regex shorthands, which the permissions package expands),
//     and action ahead of
//     [permissions.DefaultRegistry] so they render as SBPL rules. [Compile]
//     also exposes named allow actions to use('action-name') and enforces that
//     subcommands permitted via action(...) run with the same permissions as
//     the parent.
//   - the functions implied by what [cloudeng.io/macos/machutils/seatbelt/sbpl]
//     can express but the essential vocabulary does not name: mach_lookup and
//     process. Mach is a macOS mechanism with no counterpart elsewhere, and
//     process control is described differently by every mechanism that has it,
//     so a configuration using either is naming the platform it needs.
//
// # What a permission compiles to
//
// Each permission renders SBPL text through the sbpl package rather than
// mutating a profile value. [Fragment] is the interface they all satisfy:
// Allow returns the rules permitting what the permission names, Deny the
// rules withholding it. Both return rules only, with no preamble, so the
// results compose in the order a caller emits them and are assembled by
// [sbpl.Compose].
//
// Rendering through one package means the rules are written and reviewed in
// one place, and that this package holds no SBPL text of its own.
//
// # What is refused rather than approximated
//
// A permission function says something a configuration author meant. Where
// SBPL cannot carry it, the configuration is refused with [ErrCannotEnforce]
// when it is compiled, rather than enforced as something narrower or wider. A
// rule quietly narrowed confines less than it says; one quietly widened grants
// what was never written. Neither is worth the convenience, because the whole
// value of a configuration is that reading it tells you what a command can do.
//
// # Usage
//
// This package is where everything to do with the permissions package lives:
// [Compile] wires the registries a seatbelt policy needs, [Eval] matches a
// request against a compiled policy and renders the profile for it, and
// [SBPL] renders a decision on its own. [Registry] is the registry itself,
// for a caller assembling its own set.
//
//	pol, err := cmdperms.Compile(ctx, cfg)
//	profile, dec, err := cmdperms.Eval(ctx, pol, argv, os.Environ())
//
// cloudeng.io/macos/machutils/seatbelt wraps those two in a Matcher and adds
// running the command, and is what a caller starting from a configuration
// wants.
package cmdperms
