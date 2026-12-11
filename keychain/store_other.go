// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build !darwin

package keychain

import (
	"context"
	"errors"
	"iter"

	"cloudeng.io/file/objstore"
)

var errStoreNotDarwin = errors.New("keychain is only supported on macOS")

// Store is an objstore.Store backed by macOS keychain secure notes.
type Store struct{}

// NewStore returns a Store backed by kc.
func NewStore(NoteStore, string, ...StoreOption) (*Store, error) {
	return &Store{}, nil
}

// Scope implements objstore.Store.
func (*Store) Scope() objstore.Scope {
	return objstore.ScopeProcess
}

// Get implements objstore.Store.
func (*Store) Get(context.Context, string) ([]byte, objstore.Version, error) {
	return nil, "", errStoreNotDarwin
}

// Put implements objstore.Store.
func (*Store) Put(context.Context, string, []byte, objstore.PutOptions) (objstore.Version, error) {
	return "", errStoreNotDarwin
}

// Delete implements objstore.Store.
func (*Store) Delete(context.Context, string, objstore.Version) error {
	return errStoreNotDarwin
}

// Take implements objstore.Store.
func (*Store) Take(context.Context, string) ([]byte, error) {
	return nil, errStoreNotDarwin
}

// List implements objstore.Lister.
func (*Store) List(context.Context, string) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		yield("", errStoreNotDarwin)
	}
}
