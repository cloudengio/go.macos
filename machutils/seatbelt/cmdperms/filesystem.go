// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package cmdperms

import (
	"context"
	"fmt"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/cmdutil/registry"
	"cloudeng.io/macos/machutils/seatbelt/sbpl"
)

// fileRegexPermission is the compiled form of the filesystem permission
// functions named by [permissions.FileFuncs] (read_regex, write_regex and
// exec_regex, and via them read_glob, write_glob and exec_glob).
type fileRegexPermission struct {
	op       string
	fn       string
	patterns []string
	regexes  []permissions.FileRegex
}

// Kind returns [permissions.KindFileRead], [permissions.KindFileWrite], or
// [permissions.KindFileExec].
func (p *fileRegexPermission) Kind() string { return p.op }

// String renders the permission as the expression it was written as.
func (p *fileRegexPermission) String() string { return expr(p.fn, p.patterns) }

// Match reports whether req names a path matching any configured pattern.
func (p *fileRegexPermission) Match(_ context.Context, req permissions.Request) (bool, string, error) {
	r, ok := req.(permissions.FileRequest)
	if !ok || r.Op != p.op {
		return false, "", nil
	}
	for _, re := range p.regexes {
		if re.Matches(r.Path) {
			return true, p.String(), nil
		}
	}
	return false, "", nil
}

// Allow renders the SBPL rules permitting access to paths matching any regex.
func (p *fileRegexPermission) Allow() (string, error) {
	switch p.op {
	case permissions.KindFileRead:
		return sbpl.AllowReadRegex(p.patterns...)
	case permissions.KindFileWrite:
		return sbpl.AllowWriteRegex(p.patterns...)
	case permissions.KindFileExec:
		return sbpl.AllowExecRegex(p.patterns...)
	}
	return "", fmt.Errorf("%v: unknown filesystem kind %q", p.fn, p.op)
}

// Deny renders the SBPL rules withholding access to paths matching any regex.
func (p *fileRegexPermission) Deny() (string, error) {
	rules, err := denyRegexFragment(p.op, p.patterns)
	if err != nil {
		return "", fmt.Errorf("%v: %w", p.fn, err)
	}
	return rules, nil
}

func denyRegexFragment(kind string, patterns []string) (string, error) {
	switch kind {
	case permissions.KindFileRead:
		return sbpl.DenyReadRegex(patterns...)
	case permissions.KindFileWrite:
		return sbpl.DenyWriteRegex(patterns...)
	case permissions.KindFileExec:
		return sbpl.DenyExecRegex(patterns...)
	}
	return "", fmt.Errorf("unknown filesystem kind %q", kind)
}

func fileRegexFactory(f permissions.EssentialFunc) registry.New[*fileRegexPermission] {
	return func(_ context.Context, args ...any) (*fileRegexPermission, error) {
		patterns, err := stringArgs(f.Name, args)
		if err != nil {
			return nil, err
		}
		regexes := make([]permissions.FileRegex, 0, len(patterns))
		for _, pat := range patterns {
			re, err := permissions.ParseFileRegex(pat)
			if err != nil {
				return nil, fmt.Errorf("%v: %w", f.Name, err)
			}
			regexes = append(regexes, re)
		}
		if _, err := denyRegexFragment(f.Kind, patterns); err != nil {
			return nil, fmt.Errorf("%v: %w", f.Name, err)
		}
		return &fileRegexPermission{
			op:       f.Kind,
			fn:       f.Name,
			patterns: patterns,
			regexes:  regexes,
		}, nil
	}
}
