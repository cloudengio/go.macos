// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package keychain

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"regexp"
	"strings"

	"cloudeng.io/file/objstore"
)

var (
	_ objstore.Store  = (*Store)(nil)
	_ objstore.Lister = (*Store)(nil)
)

const storePayloadPrefix = "v1:"

// Store is an objstore.Store and objstore.Lister backed by macOS keychain
// secure notes. Each key is stored as one secure note whose service name is
// "<prefix>/<key>", or "<key>" if prefix is empty.
//
// The keychain has no conditional write, so the atomicity that objstore.Store
// requires comes from an objstore.Locker held for the whole of each
// operation: by default the advisory file locks of objstore.NewFileLocker,
// which make the guarantees hold across every process on the host that uses
// the same lock directory (see WithStoreLockDir and WithStoreLocker). They do
// not extend to a program that writes the same items without taking the lock,
// including the Keychain Access application.
//
// Versions are derived from an object's contents, see objstore.ContentVersion.
type Store struct {
	kc     NoteStore
	prefix string
	locker objstore.Locker
	scope  objstore.Scope
}

// NewStore returns a Store backed by kc. If prefix is non-empty, keys are
// stored with "<prefix>/" prepended to the service name, which is how two
// Stores over one keychain keep separate namespaces. An error is returned if
// the lock directory cannot be created.
func NewStore(kc NoteStore, prefix string, opts ...StoreOption) (*Store, error) {
	if kc == nil {
		return nil, errors.New("keychain store: nil NoteStore")
	}
	locker, scope, err := newStoreOptions(opts).resolve()
	if err != nil {
		return nil, err
	}
	p := strings.Trim(prefix, "/")
	if p != "" {
		p += "/"
	}
	return &Store{
		kc:     kc,
		prefix: p,
		locker: locker,
		scope:  scope,
	}, nil
}

func (s *Store) serviceName(key string) string {
	return s.prefix + key
}

// lock validates key, then waits for its lock, and returns the function to
// release it. The lock is released with a context of its own so that it is
// released even when ctx is done by the time the operation completes.
func (s *Store) lock(ctx context.Context, key string) (func(), error) {
	if err := objstore.ValidateKey(key); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	unlock, err := s.locker.Lock(ctx, s.serviceName(key))
	if err != nil {
		return nil, err
	}
	release := context.WithoutCancel(ctx)
	return func() { _ = unlock(release) }, nil
}

// Scope implements objstore.Store.
func (s *Store) Scope() objstore.Scope {
	return s.scope
}

func encodeStorePayload(data []byte) []byte {
	encLen := base64.StdEncoding.EncodedLen(len(data))
	out := make([]byte, len(storePayloadPrefix)+encLen)
	copy(out, storePayloadPrefix)
	base64.StdEncoding.Encode(out[len(storePayloadPrefix):], data)
	return out
}

func decodeStorePayload(raw []byte) ([]byte, error) {
	if !bytes.HasPrefix(raw, []byte(storePayloadPrefix)) {
		return nil, fmt.Errorf("keychain store: invalid payload header")
	}
	encoded := raw[len(storePayloadPrefix):]
	out := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
	n, err := base64.StdEncoding.Decode(out, encoded)
	if err != nil {
		return nil, fmt.Errorf("keychain store: invalid payload encoding: %w", err)
	}
	return out[:n], nil
}

func (s *Store) getLocked(key string) ([]byte, objstore.Version, bool, error) {
	raw, err := s.kc.ReadSecureNote(s.serviceName(key))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, "", false, nil
		}
		return nil, "", false, err
	}
	data, err := decodeStorePayload(raw)
	if err != nil {
		return nil, "", false, err
	}
	return data, objstore.ContentVersion(data), true, nil
}

// Get implements objstore.Store.
func (s *Store) Get(ctx context.Context, key string) ([]byte, objstore.Version, error) {
	unlock, err := s.lock(ctx, key)
	if err != nil {
		return nil, "", err
	}
	defer unlock()

	data, ver, exists, err := s.getLocked(key)
	if err != nil {
		return nil, "", err
	}
	if !exists {
		return nil, "", objstore.NotExistError(key)
	}
	return data, ver, nil
}

// Put implements objstore.Store.
func (s *Store) Put(ctx context.Context, key string, data []byte, opts objstore.PutOptions) (objstore.Version, error) {
	unlock, err := s.lock(ctx, key)
	if err != nil {
		return "", err
	}
	defer unlock()

	_, curVer, exists, err := s.getLocked(key)
	if err != nil {
		return "", err
	}
	if err := opts.Check(exists, curVer); err != nil {
		return "", err
	}

	payload := encodeStorePayload(data)
	svc := s.serviceName(key)
	if err := s.writeLocked(svc, payload, exists); err != nil {
		if !errors.Is(err, fs.ErrExist) && !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		// The item was created or removed between the read above and this
		// write by something that does not take this Store's lock, so the
		// operation chosen from that read was the wrong one of the two.
		if opts.IfMatch != "" || opts.IfAbsent {
			// The precondition was tested against state that has just been
			// shown to be stale, so it no longer holds, whichever it was.
			return "", objstore.ConflictError(key, "the item was changed by another writer")
		}
		// Nothing was required of the item's prior state, so there is no
		// precondition to have failed and reporting a conflict would invite a
		// retry that takes this same branch again: write it as it now is. A
		// further change can defeat this in turn, which is inherent in storage
		// whose read-modify-write this Store cannot make atomic.
		if err := s.writeLocked(svc, payload, !exists); err != nil {
			return "", err
		}
	}
	return objstore.ContentVersion(data), nil
}

// writeLocked creates or updates the secure note for svc according to whether
// the item is believed to exist. It must be called with key's lock held.
func (s *Store) writeLocked(svc string, payload []byte, exists bool) error {
	if exists {
		return s.kc.UpdateSecureNote(svc, payload)
	}
	return s.kc.WriteSecureNote(svc, payload)
}

// Delete implements objstore.Store.
func (s *Store) Delete(ctx context.Context, key string, ifMatch objstore.Version) error {
	unlock, err := s.lock(ctx, key)
	if err != nil {
		return err
	}
	defer unlock()

	_, curVer, exists, err := s.getLocked(key)
	if err != nil {
		return err
	}
	if !exists {
		return objstore.NotExistError(key)
	}
	if ifMatch != "" && curVer != ifMatch {
		return objstore.ConflictError(key, "version mismatch")
	}
	return s.deleteLocked(key)
}

func (s *Store) deleteLocked(key string) error {
	err := s.kc.DeleteSecureNote(s.serviceName(key))
	if errors.Is(err, fs.ErrNotExist) {
		return objstore.NotExistError(key)
	}
	return err
}

// Take implements objstore.Store.
func (s *Store) Take(ctx context.Context, key string) ([]byte, error) {
	unlock, err := s.lock(ctx, key)
	if err != nil {
		return nil, err
	}
	defer unlock()

	data, _, exists, err := s.getLocked(key)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, objstore.NotExistError(key)
	}
	if err := s.deleteLocked(key); err != nil {
		return nil, err
	}
	return data, nil
}

// List implements objstore.Lister. Note that the keychain is queried for every
// secure note whose service name starts with the Store's prefix, and that the
// cost of a call is therefore that of the whole namespace rather than of the
// keys returned.
func (s *Store) List(ctx context.Context, prefix string) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		if err := ctx.Err(); err != nil {
			yield("", err)
			return
		}
		filter := Filter{SecureNotesOnly: true}
		fullPrefix := s.prefix + prefix
		if fullPrefix != "" {
			re, err := regexp.Compile("^" + regexp.QuoteMeta(fullPrefix))
			if err != nil {
				yield("", err)
				return
			}
			filter.Service = re
		}
		attrs, err := s.kc.Query(filter)
		if err != nil {
			yield("", err)
			return
		}
		for _, a := range attrs {
			if err := ctx.Err(); err != nil {
				yield("", err)
				return
			}
			if !strings.HasPrefix(a.Service, fullPrefix) {
				continue
			}
			key := strings.TrimPrefix(a.Service, s.prefix)
			if !yield(key, nil) {
				return
			}
		}
	}
}
