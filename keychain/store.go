// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package keychain

import (
	"context"
	"os"
	"path/filepath"

	"cloudeng.io/file/objstore"
	"cloudeng.io/sync/ctxsync"
)

// StoreOption configures a Store.
type StoreOption func(*storeOptions)

type storeOptions struct {
	lockDir   string
	lockerSet bool
	locker    objstore.Locker
	scope     objstore.Scope
}

// WithStoreLockDir sets the directory used for the advisory lock files that
// make a Store's read-modify-write sequences atomic across processes, see
// objstore.NewFileLocker. The default is a directory under os.TempDir, which
// is adequate for processes running as the same user; a directory that all of
// the users sharing a keychain can write to is required otherwise.
//
// An empty string selects an in-process lock instead, and so a Store whose
// Scope is objstore.ScopeProcess rather than objstore.ScopeHost: two
// processes will then interleave a read-modify-write and lose writes.
func WithStoreLockDir(dir string) StoreOption {
	return func(o *storeOptions) {
		o.lockDir = dir
		o.lockerSet = false
		o.locker = nil
	}
}

// WithStoreLocker sets the Locker used to serialize operations on a key, and
// the Scope that the Store reports as a result; it is the caller's
// responsibility that the two agree. It is intended for a lock whose scope
// exceeds a single host, such as the objstore.NewLeaseLocker over a shared
// Store that objstore.ScopeGlobal requires. A nil Locker leaves the default,
// or whatever WithStoreLockDir selected, in place.
func WithStoreLocker(l objstore.Locker, scope objstore.Scope) StoreOption {
	return func(o *storeOptions) {
		if l == nil {
			return
		}
		o.locker = l
		o.lockerSet = true
		o.scope = scope
	}
}

func newStoreOptions(opts []StoreOption) storeOptions {
	o := storeOptions{
		lockDir: filepath.Join(os.TempDir(), "cloudeng-keychain-locks"),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return o
}

// resolve returns the Locker and Scope that o selects.
func (o storeOptions) resolve() (objstore.Locker, objstore.Scope, error) {
	switch {
	case o.lockerSet:
		return o.locker, o.scope, nil
	case o.lockDir == "":
		return keyedLocker{ctxsync.NewKeyedMutex(ctxsync.DefaultStripes)}, objstore.ScopeProcess, nil
	}
	l, err := objstore.NewFileLocker(o.lockDir)
	if err != nil {
		return nil, 0, err
	}
	return l, objstore.ScopeHost, nil
}

// keyedLocker is the in-process Locker used when no lock directory is
// configured. It provides the same exclusion that objstore.NewFileLocker does
// within one process and none beyond it.
type keyedLocker struct {
	locks *ctxsync.KeyedMutex
}

// Lock implements objstore.Locker.
func (l keyedLocker) Lock(ctx context.Context, key string) (func(context.Context) error, error) {
	unlock, err := l.locks.Lock(ctx, key)
	if err != nil {
		return nil, err
	}
	return func(context.Context) error {
		unlock()
		return nil
	}, nil
}

// NoteStore defines the keychain operations used by Store.
// *T implements NoteStore.
type NoteStore interface {
	ReadSecureNote(service string) ([]byte, error)
	WriteSecureNote(service string, data []byte) error
	UpdateSecureNote(service string, data []byte) error
	DeleteSecureNote(service string) error
	Query(filter Filter) ([]Attributes, error)
}
