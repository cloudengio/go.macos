// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Package cmdutils provides helpers for command-line tools running on macOS,
// including pre-hook helpers for creating and storing read-only and read/write
// keychain filesystems in a context. The keychain filesystems are stored
// using cloudeng.io/cmdutil/keys/keyscmd so that they are accessible to
// commands that are agnostic of the keychain backend.
package cmdutils

import (
	"context"

	"cloudeng.io/cmdutil/keys/keyscmd"
	"cloudeng.io/file"
)

// ContextWithReadOnlyKeychainFS returns a new context carrying the provided
// read-only keychain filesystem. It is equivalent to
// keyscmd.ContextWithReadOnlyKeychainFS.
func ContextWithReadOnlyKeychainFS(ctx context.Context, fs file.ReadFileFS) context.Context {
	return keyscmd.ContextWithReadOnlyKeychainFS(ctx, fs)
}

// ReadOnlyKeychainFSFromContext returns the read-only keychain filesystem
// stored in ctx, if any. It is equivalent to
// keyscmd.ReadOnlyKeychainFSFromContext.
func ReadOnlyKeychainFSFromContext(ctx context.Context) (file.ReadFileFS, bool) {
	return keyscmd.ReadOnlyKeychainFSFromContext(ctx)
}

// ContextWithReadWriteKeychainFS returns a new context carrying the provided
// read/write keychain filesystem. It is equivalent to
// keyscmd.ContextWithReadWriteKeychainFS.
func ContextWithReadWriteKeychainFS(ctx context.Context, fs file.ReadWriteFileFS) context.Context {
	return keyscmd.ContextWithReadWriteKeychainFS(ctx, fs)
}

// ReadWriteKeychainFSFromContext returns the read/write keychain filesystem
// stored in ctx, if any. It is equivalent to
// keyscmd.ReadWriteKeychainFSFromContext.
func ReadWriteKeychainFSFromContext(ctx context.Context) (file.ReadWriteFileFS, bool) {
	return keyscmd.ReadWriteKeychainFSFromContext(ctx)
}
