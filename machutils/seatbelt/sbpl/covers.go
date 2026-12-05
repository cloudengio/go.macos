// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package sbpl

import "strings"

// Covers reports whether any of paths covers target: the same question the
// kernel answers for a rule rendered from paths, asked in Go.
//
// Both sides are resolved first, because the rules name resolved paths and a
// request about a symbolic link is a request about what it points at. A
// Subtree entry covers itself and everything beneath it; a literal entry
// covers only itself.
func Covers(paths []Path, target string) (bool, error) {
	resolved, _, err := resolvePath(target)
	if err != nil {
		return false, err
	}
	for _, p := range paths {
		covered, err := covers(p, resolved)
		if err != nil {
			return false, err
		}
		if covered {
			return true, nil
		}
	}
	return false, nil
}

// covers reports whether p covers the already-resolved path target.
func covers(p Path, target string) (bool, error) {
	resolved, _, err := resolvePath(p.Path)
	if err != nil {
		return false, err
	}
	if resolved == target {
		return true, nil
	}
	if !p.Subtree {
		return false, nil
	}
	return strings.HasPrefix(target, strings.TrimSuffix(resolved, "/")+"/"), nil
}
