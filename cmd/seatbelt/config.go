// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package main

import (
	"context"
	"errors"

	"cloudeng.io/cmdutil"
	"cloudeng.io/cmdutil/cmdconfig"
	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt"
	"cloudeng.io/macos/machutils/seatbelt/cmdperms"
)

// appDir is this command's directory within the user's configuration
// directories, which is what [cmdconfig.SearchPath] is given.
const appDir = "seatbelt"

// defaultConfigFile is looked for on the search path when --config names
// nothing. Being a default it is optional: not finding it is a miss rather
// than an error, and --config replaces it rather than adding to it.
const defaultConfigFile = "config.yaml"

// compiledPolicyFromContext retrieves the permissions.Config and Located
// files stored in ctx by cmdconfig.ConfigHook, applies any optional modifiers,
// and compiles a seatbelt.Matcher.
func compiledPolicyFromContext(ctx context.Context, modify ...func(*permissions.Config)) (*seatbelt.Matcher, *cmdconfig.Located, error) {
	return compiledPolicyFromContextScoped(ctx, cmdperms.Scope{}, modify...)
}

func compiledPolicyFromContextScoped(ctx context.Context, scope cmdperms.Scope, modify ...func(*permissions.Config)) (*seatbelt.Matcher, *cmdconfig.Located, error) {
	cfg, ok := cmdutil.ContextValue[permissions.Config](ctx)
	if !ok {
		return nil, nil, errors.New("configuration not loaded into context")
	}
	loc, ok := cmdutil.ContextValue[*cmdconfig.Located](ctx)
	if !ok {
		return nil, nil, errors.New("located configuration files not found in context")
	}
	compiledCfg := cfg.Clone()
	for _, fn := range modify {
		fn(compiledCfg)
	}
	m, err := seatbelt.CompileScoped(ctx, compiledCfg, scope)
	if err != nil {
		return nil, loc, err
	}
	return m, loc, nil
}
