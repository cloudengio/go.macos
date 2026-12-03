// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package sbpl

import (
	"embed"
	"fmt"
	"path/filepath"
	"strings"
	"text/template"
)

//go:embed fragments/*.txt
var fragmentFS embed.FS

var loaderTemplate = template.Must(
	template.New("loader.txt").ParseFS(fragmentFS, "fragments/loader.txt"),
)

type loaderArgs struct {
	Target string
	Given  string
}

// Loader returns the SBPL fragment needed to load and run the binary at
// execPath, and nothing else: no writes outside standard runtime device nodes,
// no network, and no access to user files.
//
// The template is stored in fragments/loader.txt and embedded via embed.FS.
// The returned text contains rules only (no version or deny-default preamble)
// and is intended to be passed as the first argument to [Compose].
//
// execPath must be absolute and refer to an existing executable (or symlink
// to one). It is resolved via [filepath.EvalSymlinks] so the kernel rules match
// the resolved target while preserving the original symlink spelling when it
// differs.
func Loader(execPath string) (string, error) {
	if !filepath.IsAbs(execPath) {
		return "", fmt.Errorf("%w: %v", ErrPathNotAbsolute, execPath)
	}
	if hasInvalidSBPLChars(execPath, true) {
		return "", fmt.Errorf("%w: %v", ErrPathNotRepresentable, execPath)
	}
	cleaned := filepath.Clean(execPath)
	resolved, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		return "", fmt.Errorf("resolving %v: %w", execPath, err)
	}
	if hasInvalidSBPLChars(resolved, true) {
		return "", fmt.Errorf("%w: %v", ErrPathNotRepresentable, resolved)
	}
	args := loaderArgs{Target: resolved}
	if cleaned != resolved {
		args.Given = cleaned
	}
	var out strings.Builder
	if err := loaderTemplate.Execute(&out, args); err != nil {
		return "", fmt.Errorf("rendering loader fragment: %w", err)
	}
	return out.String(), nil
}

// Stdio returns an SBPL fragment granting read, write-data, and ioctl access
// to the standard device nodes (/dev/null, /dev/zero, /dev/urandom, /dev/tty,
// /dev/stdout, /dev/stderr, and /dev/dtracehelper).
func Stdio() (string, error) {
	return readEmbeddedFragment("fragments/stdio.txt")
}

// ProcessRuntime returns an SBPL fragment granting sysctl reads, POSIX shared
// memory reads, and self-targeted process-info queries.
func ProcessRuntime() (string, error) {
	return readEmbeddedFragment("fragments/process_runtime.txt")
}

func readEmbeddedFragment(name string) (string, error) {
	data, err := fragmentFS.ReadFile(name)
	if err != nil {
		return "", fmt.Errorf("reading embedded fragment %s: %w", name, err)
	}
	return string(data), nil
}
