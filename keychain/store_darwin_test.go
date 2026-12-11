// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package keychain_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloudeng.io/file/objstore"
	"cloudeng.io/file/objstore/objstoretest"
	"cloudeng.io/macos/keychain"
)

type dummyNoteStore struct {
	mu    sync.Mutex
	notes map[string][]byte
	// block, if set, is waited on by every read, standing in for a keychain
	// call that has yet to return and so for a Store operation that is
	// holding a key's lock. entered, if set, is closed when a read enters.
	block   chan struct{}
	entered chan struct{}
}

func newDummyNoteStore() *dummyNoteStore {
	return &dummyNoteStore{notes: map[string][]byte{}}
}

func (d *dummyNoteStore) ReadSecureNote(service string) ([]byte, error) {
	d.mu.Lock()
	blocked := d.block
	entered := d.entered
	d.mu.Unlock()
	if entered != nil {
		select {
		case <-entered:
		default:
			close(entered)
		}
	}
	if blocked != nil {
		<-blocked
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	v, ok := d.notes[service]
	if !ok {
		return nil, fs.ErrNotExist
	}
	cp := make([]byte, len(v))
	copy(cp, v)
	return cp, nil
}

func (d *dummyNoteStore) WriteSecureNote(service string, data []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.notes[service]; ok {
		return fs.ErrExist
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	d.notes[service] = cp
	return nil
}

func (d *dummyNoteStore) UpdateSecureNote(service string, data []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.notes[service]; !ok {
		return fs.ErrNotExist
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	d.notes[service] = cp
	return nil
}

func (d *dummyNoteStore) DeleteSecureNote(service string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.notes[service]; !ok {
		return fs.ErrNotExist
	}
	delete(d.notes, service)
	return nil
}

func (d *dummyNoteStore) Query(filter keychain.Filter) ([]keychain.Attributes, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []keychain.Attributes
	for svc := range d.notes {
		if filter.Service != nil && !filter.Service.MatchString(svc) {
			continue
		}
		out = append(out, keychain.Attributes{
			Keychain:    keychain.KeychainFileBased,
			Service:     svc,
			Description: "secure note",
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Service < out[j].Service })
	return out, nil
}

func newStore(t *testing.T, kc keychain.NoteStore, prefix string, opts ...keychain.StoreOption) *keychain.Store {
	t.Helper()
	s, err := keychain.NewStore(kc, prefix, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestKeychainStore(t *testing.T) {
	var seq atomic.Int64
	lockDir := t.TempDir()
	dummy := newDummyNoteStore()
	stores := func(t *testing.T) objstore.Store {
		t.Helper()
		prefix := fmt.Sprintf("objstore-%d", seq.Add(1))
		return newStore(t, dummy, prefix, keychain.WithStoreLockDir(lockDir))
	}

	// The Scope claimed must follow the lock that provides it: file locks
	// exclude every process on the host, an in-process lock only this one.
	if got, want := newStore(t, dummy, "p", keychain.WithStoreLockDir(lockDir)).Scope(), objstore.ScopeHost; got != want {
		t.Fatalf("Scope() = %v, want %v", got, want)
	}
	if got, want := newStore(t, dummy, "p", keychain.WithStoreLockDir("")).Scope(), objstore.ScopeProcess; got != want {
		t.Fatalf("Scope() = %v, want %v", got, want)
	}
	locker, err := objstore.NewFileLocker(lockDir)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := newStore(t, dummy, "p",
		keychain.WithStoreLocker(locker, objstore.ScopeGlobal)).Scope(), objstore.ScopeGlobal; got != want {
		t.Fatalf("Scope() = %v, want %v", got, want)
	}

	// Verify *keychain.T satisfies keychain.NoteStore at compile time.
	var _ keychain.NoteStore = (*keychain.T)(nil)

	objstoretest.Run(t, stores)
}

// Two Stores over one keychain and one lock directory must exclude each
// other, which is what the Scope they report claims. They stand in for two
// processes: nothing is shared but the notes and the lock files, as a
// separate lock directory per Store would demonstrate nothing.
func TestKeychainStoreScope(t *testing.T) {
	var seq atomic.Int64
	lockDir := t.TempDir()
	dummy := newDummyNoteStore()
	objstoretest.RunScope(t, func(t *testing.T) (objstore.Store, objstore.Store) {
		prefix := fmt.Sprintf("objstore-scope-%d", seq.Add(1))
		opts := []keychain.StoreOption{keychain.WithStoreLockDir(lockDir)}
		return newStore(t, dummy, prefix, opts...), newStore(t, dummy, prefix, opts...)
	})
}

// An operation that is waiting for a key's lock must honour its context,
// which is what objstore.Store requires of every method and what the
// keychain, having no context aware call of its own, cannot provide.
func TestKeychainStoreContextWhilstLocked(t *testing.T) {
	dummy := newDummyNoteStore()
	s := newStore(t, dummy, "ctx", keychain.WithStoreLockDir(t.TempDir()))

	// A read that will not return holds the lock for "key" until the test
	// releases it, whatever happens in the meantime.
	block := make(chan struct{})
	holding := make(chan struct{})
	dummy.mu.Lock()
	dummy.block = block
	dummy.entered = holding
	dummy.mu.Unlock()
	defer close(block)

	go func() {
		_, _, _ = s.Get(t.Context(), "key")
	}()
	<-holding

	// Cancellation after the second Get is already waiting is what the lock
	// wait, rather than the check made before it, has to notice.
	ctx, cancel := context.WithCancel(t.Context())
	waiting := make(chan error, 1)
	go func() {
		_, _, err := s.Get(ctx, "key")
		waiting <- err
	}()
	select {
	case err := <-waiting:
		t.Fatalf("Get did not wait for the lock: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-waiting:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Get whilst waiting for a canceled context: got %v, want %v", err, context.Canceled)
		}
	case <-time.After(time.Minute):
		t.Error("Get ignored the cancellation of its context")
	}
}
