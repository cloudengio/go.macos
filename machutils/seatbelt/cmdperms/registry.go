// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package cmdperms

import (
	"cloudeng.io/cmdutil/permissions"
)

// funcs holds the seatbelt permission functions. It is built once, by init,
// and handed out as a copy so that a caller cannot change what the next one
// gets.
var funcs = &permissions.Registry{}

// init registers the seatbelt permission functions: every essential filesystem
// function (read_regex, write_regex and exec_regex, which also back the
// _glob forms), net_connect and signal, plus mach_lookup and process, which are
// specific to seatbelt.
//
// The filesystem functions are registered from [permissions.FileFuncs] rather
// than from a list of literals, so that a function added to the essential
// vocabulary is either provided here or fails this package's own tests.
func init() {
	for _, f := range permissions.FileFuncs() {
		permissions.Register(funcs, f.Name, fileRegexFactory(f))
	}
	permissions.Register(funcs, permissions.FuncAction, newAction)
	permissions.Register(funcs, permissions.FuncNetConnect, newNetConnect)
	permissions.Register(funcs, permissions.FuncSignal, newSignal)
	permissions.Register(funcs, FuncMachLookup, newMachLookup)
	permissions.Register(funcs, FuncProcess, newProcess)
}

// Registry returns the seatbelt permission functions.
//
// It is for a caller assembling its own set of registries. [Compile] does the
// usual thing with it - adds [permissions.DefaultRegistry], which holds the
// essential action and environment functions, and compiles - and most callers
// want that instead.
func Registry() *permissions.Registry {
	return funcs.Clone()
}
