// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package seatbelt

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
)

// Path is a filesystem filter: a single file when Subtree is false, and a
// directory with everything at or below it when Subtree is true. They
// correspond to the SBPL literal and subpath filters respectively.
type Path struct {
	Path    string
	Subtree bool

	// given records the paths as they were written, when Normalize resolved
	// them to this entry (or to an entry this entry covers). Both spellings are
	// needed: a rule has to name the resolved path to match at all, and a
	// process reaching the file through an original path has to be able to
	// traverse the links on the way, which is a separate grant. See resolve
	// and Profile.ancestorFilters.
	given []string

	// normalized records that Path came from Normalize, so Covers can skip
	// re-resolving an already normalized PathSet.
	normalized bool
}

// PathSet is a set of filesystem filters. The zero value grants nothing, which
// is what makes an omitted field in a Profile a denial rather than an
// oversight.
type PathSet []Path

// Subtree returns a PathSet matching each of paths and everything below it.
func Subtree(paths ...string) PathSet {
	set := make(PathSet, 0, len(paths))
	for _, path := range paths {
		set = append(set, Path{Path: path, Subtree: true})
	}
	return set
}

// Literal returns a PathSet matching each of paths exactly.
func Literal(paths ...string) PathSet {
	set := make(PathSet, 0, len(paths))
	for _, path := range paths {
		set = append(set, Path{Path: path})
	}
	return set
}

// covers reports whether p matches everything that q matches. A subtree covers
// itself and anything beneath it; a literal covers only itself.
func (p Path) covers(q Path) bool {
	if p.Path == q.Path {
		return p.Subtree || !q.Subtree
	}
	if !p.Subtree {
		return false
	}
	return strings.HasPrefix(q.Path, strings.TrimSuffix(p.Path, "/")+"/")
}

// hasInvalidSBPLChars reports whether s contains characters that cannot be
// represented safely in an SBPL quoted string (control characters, quotes,
// backslashes, and spaces when allowSpace is false).
func hasInvalidSBPLChars(s string, allowSpace bool) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' || (!allowSpace && r == ' ') {
			return true
		}
	}
	return false
}

func resolve(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%w: %v", ErrPathNotAbsolute, path)
	}
	if hasInvalidSBPLChars(path, true) {
		return "", fmt.Errorf("%w: %v", ErrPathNotRepresentable, path)
	}
	cleaned := filepath.Clean(path)
	dir, tail := cleaned, ""
	for {
		resolved, err := filepath.EvalSymlinks(dir)
		if err == nil {
			out := filepath.Join(resolved, tail)
			if hasInvalidSBPLChars(out, true) {
				return "", fmt.Errorf("%w: %v", ErrPathNotRepresentable, out)
			}
			return out, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("resolving %v: %w", path, err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			// Nothing in the path exists, so there is nothing to resolve.
			return cleaned, nil
		}
		tail = filepath.Join(filepath.Base(dir), tail)
		dir = parent
	}
}

// Normalize returns the set with every path resolved, every path that another
// entry already covers removed, and the remainder in a deterministic order. It
// reports an error for a path that is relative or cannot be written into a
// profile.
//
// Resolving is not a tidiness measure. Seatbelt matches the resolved path, and
// on macOS /tmp, /var and /etc are all links into /private, so a rule naming
// /tmp/x matches nothing at all - not even an access through /tmp/x. That is
// among the easiest ways to write a profile that appears to grant something
// and does not: the rule is accepted, and every access it was meant to permit
// fails with EPERM.
//
// Resolving the rule is only half of it, because the path a process uses is
// matched as the process spells it. Reaching /private/tmp/x through /tmp/x
// also requires traversing the link at /tmp, which is a metadata read on the
// link itself and not covered by any rule about the file. Both halves are
// emitted by Profile.SBPL, which is why the original spelling is kept
// alongside the resolved one.
//
// Profile.SBPL and Composition.Profile normalize what they are given, so a
// profile never needs this. It is exported for a caller that holds a set
// apart from a profile - one compiling a configuration, say - and wants a bad
// path reported where it was written, and the set it keeps thereafter to be
// the resolved one, since that is what Covers answers about.
func (s PathSet) Normalize() (PathSet, error) {
	resolved := make(PathSet, 0, len(s))
	for _, p := range s {
		path, err := resolve(p.Path)
		if err != nil {
			return nil, err
		}
		cleaned := filepath.Clean(p.Path)
		given := slices.Clone(p.given)
		if path != cleaned && !slices.Contains(given, cleaned) {
			given = append(given, cleaned)
		}
		resolved = append(resolved, Path{Path: path, Subtree: p.Subtree, given: given, normalized: true})
	}
	return resolved.reduce(), nil
}

// dedup keeps one entry per path and filter kind, merging unresolved
// spellings from duplicates so that merging sets naming the same file by
// different routes keeps every traversal grant needed.
func (s PathSet) dedup() PathSet {
	kept := make(PathSet, 0, len(s))
	for _, p := range s {
		idx := -1
		for i, q := range kept {
			if q.Path == p.Path && q.Subtree == p.Subtree {
				idx = i
				break
			}
		}
		if idx >= 0 {
			kept[idx].given = mergeSorted(kept[idx].given, p.given)
			continue
		}
		p.given = mergeSorted(nil, p.given)
		kept = append(kept, p)
	}
	return kept
}

// reduce removes every entry that another entry already covers, transferring
// unresolved spellings from covered entries to the covering entry so symlink
// traversal grants are preserved, and sorts what is left.
func (s PathSet) reduce() PathSet {
	s = s.dedup()
	kept := make(PathSet, 0, len(s))
	var dropped []Path
	for i, p := range s {
		covered := false
		for j, q := range s {
			if i != j && q.covers(p) {
				covered = true
				break
			}
		}
		if covered {
			if len(p.given) > 0 {
				dropped = append(dropped, p)
			}
			continue
		}
		kept = append(kept, p)
	}
	for _, p := range dropped {
		for k := range kept {
			if kept[k].covers(p) {
				kept[k].given = mergeSorted(kept[k].given, p.given)
				break
			}
		}
	}
	slices.SortFunc(kept, func(a, b Path) int {
		if a.Path != b.Path {
			return strings.Compare(a.Path, b.Path)
		}
		switch {
		case a.Subtree == b.Subtree:
			return 0
		case a.Subtree:
			return -1
		}
		return 1
	})
	return kept
}

// merge returns the entries matched by either set, which is to say a set that
// grants at least as much as each of them. Both sets must be normalized.
func (s PathSet) merge(t PathSet) PathSet {
	merged := make(PathSet, 0, len(s)+len(t))
	merged = append(merged, s...)
	merged = append(merged, t...)
	return merged.reduce()
}

// intersect returns the entries matched by both sets, which is to say a set
// that grants no more than either of them. Both sets must be normalized.
//
// Where one entry covers the other, the narrower of the two survives: a
// subtree intersected with a path inside it yields the inner path, and
// disjoint entries yield nothing.
func (s PathSet) intersect(t PathSet) PathSet {
	common := make(PathSet, 0, min(len(s), len(t)))
	for _, p := range s {
		for _, q := range t {
			switch {
			case q.covers(p) && p.covers(q):
				merged := p
				merged.given = mergeSorted(p.given, q.given)
				common = append(common, merged)
			case q.covers(p):
				common = append(common, p)
			case p.covers(q):
				common = append(common, q)
			}
		}
	}
	return common.reduce()
}

// Covers reports whether s matches path. The path is resolved first, as a rule
// in a profile is, so that the answer is about the file rather than about the
// spelling.
//
// It answers what a set would permit, which is not the same question as what
// the kernel will permit under a rendered profile: a profile grants and
// withholds in several dimensions and the rules interact. Use it to explain a
// policy, not to predict an outcome - the only thing that does that is
// attempting the operation in a process the profile has been applied to.
func (s PathSet) Covers(path string) (bool, error) {
	resolved, err := resolve(path)
	if err != nil {
		return false, err
	}
	for _, p := range s {
		if !p.normalized {
			var err error
			if s, err = s.Normalize(); err != nil {
				return false, err
			}
			break
		}
	}
	target := Path{Path: resolved}
	for _, p := range s {
		if p.covers(target) {
			return true, nil
		}
	}
	return false, nil
}

// filters renders the set as a sequence of SBPL filter expressions. Paths have
// been validated by resolve, so quoting them cannot escape the string.
func (s PathSet) filters() string {
	return s.render(false)
}

// denyFilters renders the set for a rule that withholds access rather than
// granting it, naming every spelling of each path rather than only the
// resolved one.
//
// A grant needs only the resolved path, because that is what the rule has to
// name to match at all, and the links leading to it are made traversable by
// separate rules. A denial is the other way round: one that fails to match
// leaves a path granted, and nothing reports that it did not match. Naming a
// spelling that turns out to be redundant withholds nothing extra, so the
// cheap error is preferred to the invisible one.
func (s PathSet) denyFilters() string {
	return s.render(true)
}

func (s PathSet) render(allSpellings bool) string {
	rendered := make([]string, 0, len(s))
	for _, p := range s {
		kind := "literal"
		if p.Subtree {
			kind = "subpath"
		}
		rendered = append(rendered, fmt.Sprintf("(%v %q)", kind, p.Path))
		if !allSpellings {
			continue
		}
		for _, given := range p.given {
			rendered = append(rendered, fmt.Sprintf("(%v %q)", kind, given))
		}
	}
	return strings.Join(rendered, " ")
}
