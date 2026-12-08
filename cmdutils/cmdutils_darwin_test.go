// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package cmdutils_test

import (
	"context"
	"testing"

	"cloudeng.io/macos/cmdutils"
	"cloudeng.io/macos/keychain"
	"cloudeng.io/macos/keychain/plugin"
)

func TestWithKeychainFS(t *testing.T) {
	ctx := context.Background()
	cfg := plugin.Config{
		Type:      keychain.KeychainAll,
		WriteType: keychain.KeychainFileBased,
		Direct:    true,
	}

	ctx, err := cmdutils.WithKeychainFS(ctx, cfg)
	if err != nil {
		t.Fatalf("WithKeychainFS failed: %v", err)
	}

	if ro, ok := cmdutils.ReadOnlyKeychainFSFromContext(ctx); !ok || ro == nil {
		t.Fatalf("ReadOnlyKeychainFSFromContext = (%v, %v), want non-nil, true", ro, ok)
	}
	if rw, ok := cmdutils.ReadWriteKeychainFSFromContext(ctx); !ok || rw == nil {
		t.Fatalf("ReadWriteKeychainFSFromContext = (%v, %v), want non-nil, true", rw, ok)
	}

	hook := cmdutils.KeychainPreHook("", cfg)
	hCtx, id, post, err := hook(context.Background())
	if err != nil {
		t.Fatalf("KeychainPreHook failed: %v", err)
	}
	if id != "withKeychainFS" {
		t.Errorf("hook id = %q, want withKeychainFS", id)
	}
	if post == nil {
		t.Fatal("expected non-nil postHook")
	}
	if _, ok := cmdutils.ReadOnlyKeychainFSFromContext(hCtx); !ok {
		t.Fatal("expected read-only keychain FS from KeychainPreHook")
	}
	if _, ok := cmdutils.ReadWriteKeychainFSFromContext(hCtx); !ok {
		t.Fatal("expected read/write keychain FS from KeychainPreHook")
	}
}
