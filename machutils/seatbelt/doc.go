// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Package seatbelt runs a command under a macOS seatbelt policy chosen for
// that one invocation, as a cloudeng.io/cmdutil/permissions configuration
// describes it.
//
// Seatbelt is the TrustedBSD mandatory access control layer that the macOS App
// Sandbox is built on. Unlike the App Sandbox it requires no entitlement, no
// provisioning profile and no container, and the policy is chosen when a
// process starts rather than when its binary is signed. That is what makes a
// different policy per command invocation possible.
//
// [Compile] turns a configuration into a [Matcher]. [Matcher.Eval] answers,
// for one request, what sandbox profile language (SBPL) profile it should run
// under - or that it may not run at all. [Matcher.Exec] and [Matcher.Run] then
// run it under that profile.
//
//	cfg, err := permissions.ParseYAMLFiles(ctx, files)
//	m, err := seatbelt.Compile(ctx, cfg)
//	err = m.Run(ctx, permissions.ActionRequest{Argv: argv}, cmd)
//
// # What the kernel imposes on the design
//
// A profile is applied once per process. It is inherited by children and
// survives exec, but a process that is already sandboxed cannot apply a second
// profile at all: applying one fails with EPERM, whether the second profile
// would widen or narrow what the first allows. A policy therefore cannot be
// tightened from inside the sandbox, by a shim, a wrapper or anything else,
// and a whole profile has to be settled before the process starts. That is why
// a policy per command invocation means a process per command invocation.
//
// A profile that denies by default blocks name resolution, so a process
// confined to a local proxy cannot resolve hostnames and must leave that to
// the proxy.
//
// A profile applied before exec has to satisfy the dynamic loader of the image
// that is about to replace the process, as well as the command itself. What
// that was measured to be is smaller than it is usually assumed to be - the
// system libraries come from the dyld shared cache rather than being read from
// disk, so no read rule covers them and none is needed - but it is not empty,
// and a profile missing any of it aborts the command during exec with no
// output and nothing to attribute the failure to. Eval always emits it, from
// cloudeng.io/macos/machutils/seatbelt/sbpl.
//
// Seatbelt is containment for a cooperative but untrusted process, not
// isolation. Note in particular that denying network access is not by itself
// containment of egress: a reachable Mach service does network-adjacent work
// on a process's behalf, and what stops it is a check inside that service
// rather than anything in the profile.
//
// # Scope
//
// This package is the entry point and holds no mechanism of its own. The
// permissions vocabulary a configuration is written in, and how each
// permission renders, are in
// cloudeng.io/macos/machutils/seatbelt/cmdperms. The SBPL itself is in
// cloudeng.io/macos/machutils/seatbelt/sbpl. Applying a profile to a process
// is in cloudeng.io/macos/machutils/seatbelt/sbexec, which is where the cgo
// call into libsandbox lives.
//
// Compile and Eval need neither cgo nor macOS, so what a configuration decides
// can be tested anywhere; Exec and Run need both.
package seatbelt
