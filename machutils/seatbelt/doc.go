// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Package seatbelt applies macOS seatbelt policies, expressed as sandbox
// profile language (SBPL) profiles, to processes.
//
// Seatbelt is the TrustedBSD mandatory access control layer that the macOS App
// Sandbox is built on. Unlike the App Sandbox it requires no entitlement, no
// provisioning profile and no container, and the policy is chosen when a
// process starts rather than when its binary is signed. That is what makes a
// different policy per command invocation possible.
//
// First, a profile is applied once per process. It is inherited by children
// and survives exec, but a process that is already sandboxed cannot apply a
// second profile at all: applying one fails with EPERM, whether the second
// profile would widen or narrow what the first allows. A policy therefore
// cannot be tightened from inside the sandbox, by a shim, a wrapper or
// anything else.
// Composition has to happen before the process starts, which is what
// [Composition] is for: a base profile, what a command needs added to it, and
// an outer bound the result is clamped to, worked out in Go and applied once.
//
// Second, a profile that denies by default blocks name resolution, so a
// process confined to a local proxy cannot resolve hostnames and must leave
// that to the proxy.
//
// Third, and least obviously: a profile applied before exec has to satisfy the
// dynamic loader of the image that is about to replace the process, as well as
// the command itself. What that was measured to be is
// smaller than it is usually assumed to be - the system libraries come from the
// dyld shared cache rather than being read from disk, so no read rule covers
// them and none is needed. What a command then needs in order to do its work is
// a grant it asks for, not something the loader exacts.
//
// The ways a profile can be wrong without saying so deserve their own warning,
// because all of them end in EPERM with nothing to attribute it to, and two of
// them abort the command during exec before it can produce any output:
// seatbelt matches paths as the process spells them and as the rule spells
// them, so a rule has to name the resolved path while the links leading to it
// have to be separately traversable; resolving a path reads the metadata of
// every directory on the way to it; and scoping reads by path requires
// permitting a read of the root directory itself. [Profile.SBPL] emits the
// rules all three need, which is the main reason to build a profile with
// [Profile] rather than write one by hand.
//
// Seatbelt is containment for a cooperative but untrusted process, not
// isolation. Note in particular that denying network access is not by itself
// containment of egress: a reachable Mach service does network-adjacent work
// on a process's behalf, and what stops it is a check inside that service
// rather than anything in the profile. A profile that matters should name the
// Mach services it allows rather than setting [MachSet.All]; see [MachSet] for
// what a broad grant does and does not buy.
//
// # Scope
//
// This package builds and renders profiles. Applying one to a process, and
// running a command under one, are in
// cloudeng.io/macos/machutils/seatbelt/sbexec, which is where the cgo call
// into libsandbox lives. Nothing here needs cgo or macOS, so a profile can be
// built and tested anywhere.
package seatbelt
