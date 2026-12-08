// Copyright 2025 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build !darwin

package plugin

import (
	"context"
	"fmt"
	"runtime"

	"cloudeng.io/file"
)

// NewKeychainFS implements keyscmd.KeychainFactory (registry.New[file.ReadWriteFileFS])
// on non-darwin platforms by returning an unsupported-OS error.
func NewKeychainFS(_ context.Context, _ ...any) (file.ReadWriteFileFS, error) {
	return nil, fmt.Errorf("macOS keychain is not supported on %s", runtime.GOOS)
}
