// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build !darwin

package seatbelt

// Apply returns an error on platforms that have no seatbelt. Profiles can
// still be built and rendered there, which is what lets them be tested
// without a macOS host.
func Apply(_ string) error {
	return ErrUnsupportedPlatform
}

// Exec returns an error on platforms that have no seatbelt.
func Exec(_ string, _, _ []string) error {
	return ErrUnsupportedPlatform
}

// Check returns an error on platforms that have no seatbelt.
func Check(_ int, _ Operation, _ string) (bool, error) {
	return false, ErrUnsupportedPlatform
}
