// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package cmdutils_test

import (
	"context"
	"testing"

	"cloudeng.io/file/localfs"
	"cloudeng.io/macos/cmdutils"
)

func TestKeychainFSContextAccessors(t *testing.T) {
	ctx := context.Background()

	if _, ok := cmdutils.ReadOnlyKeychainFSFromContext(ctx); ok {
		t.Fatal("expected no read-only keychain FS in empty context")
	}
	if _, ok := cmdutils.ReadWriteKeychainFSFromContext(ctx); ok {
		t.Fatal("expected no read/write keychain FS in empty context")
	}

	roFS := localfs.New()
	rwFS := localfs.New()

	ctx = cmdutils.ContextWithReadOnlyKeychainFS(ctx, roFS)
	ctx = cmdutils.ContextWithReadWriteKeychainFS(ctx, rwFS)

	if got, ok := cmdutils.ReadOnlyKeychainFSFromContext(ctx); !ok || got != roFS {
		t.Fatalf("ReadOnlyKeychainFSFromContext = (%v, %v), want (%v, true)", got, ok, roFS)
	}
	if got, ok := cmdutils.ReadWriteKeychainFSFromContext(ctx); !ok || got != rwFS {
		t.Fatalf("ReadWriteKeychainFSFromContext = (%v, %v), want (%v, true)", got, ok, rwFS)
	}

	// Storing nil clears/does not report ok.
	ctxNil := cmdutils.ContextWithReadOnlyKeychainFS(ctx, nil)
	if _, ok := cmdutils.ReadOnlyKeychainFSFromContext(ctxNil); ok {
		t.Fatal("expected ok=false when nil read-only FS is stored")
	}
}
