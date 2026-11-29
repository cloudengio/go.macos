// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Package sandbox applies macOS seatbelt policies, expressed as sandbox
// profile language (SBPL) profiles, to processes.
//
// Seatbelt is the TrustedBSD mandatory access control layer that the macOS App
// Sandbox is built on. Unlike the App Sandbox it requires no entitlement, no
// provisioning profile and no container, and the policy is chosen when a
// process starts rather than when its binary is signed. That is what makes a
// different policy per command invocation possible.
//
// Three properties of the mechanism shape every use of this package, and all
// three were measured rather than assumed. See sandbox.md in the root of this
// repository for the measurements and for the design they lead to.
//
// First, a profile is applied once per process. It is inherited by children
// and survives exec, but a process that is already sandboxed cannot apply a
// second profile at all: [Apply] fails with EPERM, whether the second profile
// would widen or narrow what the first allows. A policy therefore cannot be
// tightened from inside the sandbox, by a shim, a wrapper or anything else.
// Composition has to happen before the process starts, which is what [Profile]
// and its [Profile.Merge] and [Profile.Intersect] operations are for.
//
// Second, a profile that denies by default blocks name resolution, so a
// process confined to a local proxy cannot resolve hostnames and must leave
// that to the proxy.
//
// Third, and least obviously: a profile applied before exec has to satisfy the
// dynamic loader of the image that is about to replace the process, which
// needs considerably more than an already running process does. A profile that
// a running process applies to itself can be far tighter than one it can exec
// under. [Baseline] grants what was measured to be enough to exec a
// dynamically linked binary, and is deliberately broad.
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
// [Profile] rather than write one by hand and pass it to [Apply]. §2.6 and
// §2.7 of sandbox.md have the measurements.
//
// Seatbelt is containment for a cooperative but untrusted process, not
// isolation. Note in particular that denying network access is not by itself
// containment of egress: reachable Mach services will do network-adjacent work
// on a process's behalf, and opening a URL through LaunchServices sends data
// out through a browser without the confined process touching a socket. A
// profile that matters should name the Mach services it allows rather than
// setting [MachSet.All].
package sandbox
