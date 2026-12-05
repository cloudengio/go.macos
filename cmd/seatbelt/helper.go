// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package main

import (
	"context"
	"fmt"

	"cloudeng.io/macos/cmd/seatbelt/internal/helper"
)

// helperCmd applies a profile read from a descriptor and becomes the command.
//
// It is a subcommand of this binary rather than a binary of its own so that
// there is one artifact to install and one path for a caller to name. Nothing
// about it needs a separate executable: a profile is applied once per process,
// and this is a process whatever its argv[0] says.
func helperCmd(_ context.Context, values any, args []string) error {
	fl, ok := values.(*helper.Flags)
	if !ok {
		return fmt.Errorf("unexpected flag type %T", values)
	}
	return helper.Run(fl.ProfileFD, fl.Path, args)
}
