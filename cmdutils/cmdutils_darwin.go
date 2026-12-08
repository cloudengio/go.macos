// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package cmdutils

import (
	"context"

	"cloudeng.io/cmdutil/subcmd"
	"cloudeng.io/macos/keychain/plugin"
	"cloudeng.io/security/keys/keychain/plugins"
)

// WithKeychainFS creates both a read-only and a read/write macOS keychain
// filesystem from cfg and stores them in ctx, accessible via
// ReadOnlyKeychainFSFromContext and ReadWriteKeychainFSFromContext.
func WithKeychainFS(ctx context.Context, cfg plugin.Config) (context.Context, error) {
	opts, err := cfg.Options()
	if err != nil {
		return ctx, err
	}
	roOpts := make([]plugins.Option, 0, len(opts)+1)
	roOpts = append(roOpts, opts...)
	roOpts = append(roOpts, plugins.WithWritable(false))
	roFS, err := plugin.NewFS(roOpts...)
	if err != nil {
		return ctx, err
	}

	rwOpts := make([]plugins.Option, 0, len(opts)+1)
	rwOpts = append(rwOpts, opts...)
	rwOpts = append(rwOpts, plugins.WithWritable(true))
	rwFS, err := plugin.NewFS(rwOpts...)
	if err != nil {
		return ctx, err
	}

	ctx = ContextWithReadOnlyKeychainFS(ctx, roFS)
	ctx = ContextWithReadWriteKeychainFS(ctx, rwFS)
	return ctx, nil
}

// KeychainPreHook returns a subcmd.PreHook that calls WithKeychainFS with cfg.
func KeychainPreHook(id string, cfg plugin.Config) subcmd.PreHook {
	if id == "" {
		id = "withKeychainFS"
	}
	return func(ctx context.Context) (context.Context, string, subcmd.PostHook, error) {
		postHook := func(context.Context) (string, error) { return id, nil }
		ctx, err := WithKeychainFS(ctx, cfg)
		return ctx, id, postHook, err
	}
}
