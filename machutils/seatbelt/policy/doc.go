// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Package policy expresses seatbelt profiles as cloudeng.io/cmdutil/permissions
// configuration, so that the policy a command runs under is written in the
// same YAML, matched the same way, and extended through the same registry as
// every other permission a command is given.
//
// A config names actions and the permissions each one is granted. The
// permission functions registered here describe a
// [cloudeng.io/macos/machutils/seatbelt.Profile].
//
// [Policy] is the whole of the intended use: a compiled configuration that
// answers, for one command line, what profile it should run under. [Compile]
// builds one from a configuration the permissions package has already parsed.
//
//	cfg, err := permissions.ParseYAMLFiles(ctx, []string{"policy.yaml"},
//		cmdyaml.WithExpandMapping(os.Getenv))
//	loader, err := policy.Loader("/usr/bin/git")
//	pol, err := policy.Compile(ctx, cfg, policy.WithInitialProfile(loader))
//
//	dec, err := pol.Decide(ctx, policy.Command("/usr/bin/git", "status"))
//	// dec.Profile is composed and checked; dec.Argv and dec.Env are what to run.
//
// Reading a configuration is left where it already works: the permissions
// package parses both dialects, from files or bytes, and expands ${NAME} as it
// reads, which is how a policy names something known only at launch time. The
// options here are the ones that pertain to building a policy from a parsed
// configuration - the base, the initial fragments, the bound, and any extra
// registries.
//
// [Policy.Decide] matches the action, refuses a command the configuration
// denies, composes the profile onto a base, clamps it by a bound, and checks
// that the result permits executing the command - that last one because a
// profile which does not aborts the command during exec, before it can produce
// any output, with nothing anywhere to say what was refused.
//
// [Registry], [Profile], [Compose] and [Describe] are the pieces it is built
// from, for a caller that already holds a [permissions.Decision] from
// elsewhere. A caller starting from a configuration file wants Policy.
//
// This package stops at the profile. Applying one to a command is
// [cloudeng.io/macos/machutils/seatbelt/sbexec]:
//
//	sbpl, err := dec.SBPL()
//	cmd := exec.Command(dec.Argv[0], dec.Argv[1:]...)
//	cmd.Env = dec.Env
//	err = sbexec.Run(sbpl, cmd)
//
// Using dec.Env rather than the caller's own environment is not optional
// bookkeeping. One configuration governs both the kernel policy and the
// environment, so a credential the policy excluded reaches the command anyway
// if the environment is taken from somewhere else.
//
// Most of them are the essential vocabulary every implementation of
// [permissions.Config] must provide, and mean here what they mean anywhere:
// read_fs, write_fs, exec_fs, their _file variants, net_connect and signal.
// The rest are specific to seatbelt - mach_lookup and process - and a
// configuration using them is naming the platform it needs. What a profile
// cannot enforce as written is refused when the configuration is compiled:
// net_connect confines egress to named ports on the loopback interface, which
// is what running a command against a local proxy needs, and a target naming
// anything else is an error rather than something quietly narrowed.
//
// Every target signal accepts is expressible, which was measured rather than
// assumed; signal.go documents the mapping and the two cases where it is not
// one to one. Signals to the command's own process are permitted by
// every profile, because the kernel does not gate them and no filter
// withholds them.
//
// # What the match does and does not do
//
// Actions are matched by regular expression against a command line, which is
// what the tools this is meant to work with already do, and matching a command
// line is not a security boundary: a string can be written more ways than a
// pattern can anticipate. The difference is what the match is for. Here it
// selects a policy, and the kernel then enforces that policy on the syscalls
// the command actually makes, whatever its command line said. A command that
// matches the wrong action gets the wrong profile; it does not get no profile.
//
// Three things keep that honest, and a configuration that omits them is
// relying on the match after all:
//
// A config denies by default. [permissions.Policy.CheckAction] returns a
// decision that is not allowed when no action matches, so an unanticipated
// command line fails closed rather than running unconfined.
//
// Withheld paths hold whatever the match cannot. A path withheld with
// !read_fs(...) is withheld from every action that is granted, because
// restrictions accumulate through every part of a [seatbelt.Composition] and
// nothing composes them away.
//
// A bound limits what any match can grant. [WithBound] passes it to
// [seatbelt.Composition] as a bound, which cannot widen anything, so the worst
// a mismatched action can do is bounded by something written once rather than
// by the pattern that matched.
//
// # Granting and withholding
//
// Polarity comes from the configuration, not from the permission: a plain
// expression grants and a ! expression withholds. Read, write and exec can be
// withheld, since a profile can exclude paths from what it grants. The other
// dimensions cannot - a profile has no way to withhold one Mach service while
// granting the rest, or one port, or one class of signal target - so
// !mach_lookup(...), !net_connect(...), !signal(...) and !process(...) are
// refused when the decision is turned into a profile rather than accepted and
// silently ignored; see [ErrCannotWithhold].
package policy
