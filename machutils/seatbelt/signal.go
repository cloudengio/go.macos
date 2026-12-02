// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package seatbelt

// Signals is the set of processes a profile permits signalling, named by their
// relationship to the confined process, which is the only frame of reference a
// profile has.
//
// Signals to the process itself are permitted whatever this says, including by
// NoSignals. That is the kernel's behaviour rather than a choice made here:
// measured under (deny default) with no signal rule at all, a process can
// signal itself, which is why a Go program's runtime works under a profile
// that grants no signals. There is no way to withhold it.
//
// The values form a chain - none within group within all - so that a
// composition has a value to compose to: widening takes the larger and
// clamping the smaller, and neither can produce something that is not one of
// them. Seatbelt also filters by (target children), by (target same-sandbox)
// and by (signal-number N), all measured to be enforced, and none of them is
// modelled here: children and process groups cut across each other, so a set
// of them has no single value to compose to and no exact intersection. A
// policy needing one can render SBPL itself and pass it to Apply.
//
// (target self) is accepted by the profile compiler and grants nothing beyond
// what is already permitted. (target others) is also accepted and was measured
// to grant nothing at all, so neither is useful and neither is modelled.
type Signals int

const (
	// NoSignals permits signalling nothing, which is the zero value. Signals to
	// the process itself remain permitted; see Signals.
	NoSignals Signals = iota
	// GroupSignals permits signalling the processes in the confined process's
	// own process group. Measured: a child in the same group is permitted, a
	// child the process put in a new group of its own is not, and neither is a
	// process outside the group. It renders (allow signal (target pgrp)).
	GroupSignals
	// AllSignals permits signalling any process, which renders an unfiltered
	// (allow signal). Ordinary POSIX credential checks still apply underneath:
	// signalling pid 1 was measured to stay denied even under this.
	AllSignals
)

// String returns the value as it appears in diagnostics.
func (s Signals) String() string {
	switch s {
	case GroupSignals:
		return "group"
	case AllSignals:
		return "all"
	}
	return "none"
}

// rule returns the SBPL this value renders as, or "" for none.
func (s Signals) rule() string {
	switch s {
	case GroupSignals:
		return "(allow signal (target pgrp))"
	case AllSignals:
		return "(allow signal)"
	}
	return ""
}

// widen returns the more permissive of the two.
func (s Signals) widen(t Signals) Signals { return max(s, t) }

// clamp returns the less permissive of the two.
func (s Signals) clamp(t Signals) Signals { return min(s, t) }
