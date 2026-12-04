// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package sbpl

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// SignalTarget identifies which processes a signal fragment permits signalling.
// Signals to the confined process itself are always permitted by the macOS
// kernel regardless of rule configuration.
type SignalTarget int

const (
	// SignalNone permits no external signals.
	SignalNone SignalTarget = iota
	// SignalSelf emits an explicit self-signal rule: (allow signal (target self)).
	SignalSelf
	// SignalChildren permits signalling direct child processes: (allow signal (target children)).
	SignalChildren
	// SignalProcessGroup permits signalling processes in the same process group: (allow signal (target pgrp)).
	SignalProcessGroup
	// SignalSameSandbox permits signalling processes sharing the same sandbox: (allow signal (target same-sandbox)).
	SignalSameSandbox
	// SignalAll permits signalling any process (subject to POSIX credentials): (allow signal).
	SignalAll
)

// String returns the canonical name of the SignalTarget.
func (t SignalTarget) String() string {
	switch t {
	case SignalNone:
		return "none"
	case SignalSelf:
		return "self"
	case SignalChildren:
		return "children"
	case SignalProcessGroup:
		return "process-group"
	case SignalSameSandbox:
		return "same-sandbox"
	case SignalAll:
		return "all"
	default:
		return fmt.Sprintf("SignalTarget(%d)", int(t))
	}
}

func (t SignalTarget) rule() (string, error) {
	switch t {
	case SignalNone:
		return "", nil
	case SignalSelf:
		return "(allow signal (target self))", nil
	case SignalChildren:
		return "(allow signal (target children))", nil
	case SignalProcessGroup:
		return "(allow signal (target pgrp))", nil
	case SignalSameSandbox:
		return "(allow signal (target same-sandbox))", nil
	case SignalAll:
		return "(allow signal)", nil
	default:
		return "", fmt.Errorf("%w: %v", ErrInvalidSignalTarget, t)
	}
}

// Signals returns an SBPL fragment permitting signals to the specified targets.
// If SignalAll is included, it subsumes all narrower targets. If no targets or
// only SignalNone are supplied, an empty fragment is returned.
func Signals(targets ...SignalTarget) (string, error) {
	if len(targets) == 0 {
		return "", nil
	}
	seen := make(map[SignalTarget]bool, len(targets))
	for _, t := range targets {
		if _, err := t.rule(); err != nil {
			return "", err
		}
		seen[t] = true
	}
	if seen[SignalAll] {
		return "(allow signal)\n", nil
	}
	ordered := make([]SignalTarget, 0, len(seen))
	for t := range seen {
		if t != SignalNone {
			ordered = append(ordered, t)
		}
	}
	if len(ordered) == 0 {
		return "", nil
	}
	slices.Sort(ordered)
	var out strings.Builder
	for _, t := range ordered {
		rule, err := t.rule()
		if err != nil {
			return "", err
		}
		out.WriteString(rule)
		out.WriteByte('\n')
	}
	return out.String(), nil
}

// Path describes a filesystem filter for SBPL path rules: an exact path when
// Subtree is false (`literal`) or a directory and everything beneath it when
// Subtree is true (`subpath`).
type Path struct {
	Path    string
	Subtree bool
}

// Subtree constructs Path entries with Subtree=true for each path.
func Subtree(paths ...string) []Path {
	out := make([]Path, 0, len(paths))
	for _, p := range paths {
		out = append(out, Path{Path: p, Subtree: true})
	}
	return out
}

// Literal constructs Path entries with Subtree=false for each path.
func Literal(paths ...string) []Path {
	out := make([]Path, 0, len(paths))
	for _, p := range paths {
		out = append(out, Path{Path: p})
	}
	return out
}

type resolvedPath struct {
	resolved string
	given    string
	subtree  bool
}

// Invocations returns an SBPL fragment permitting the confined process to spawn
// child processes (when allowFork is true) and execute the specified binaries.
// Each execPath is validated as absolute, resolved through symbolic links, and
// emitted with the metadata traversal grants needed to resolve it.
func Invocations(allowFork bool, execPaths ...string) (string, error) {
	if !allowFork && len(execPaths) == 0 {
		return "", ErrEmptyInvocation
	}
	resolved, err := resolvePaths(Literal(execPaths...))
	if err != nil {
		return "", err
	}
	var out strings.Builder
	if allowFork {
		out.WriteString("(allow process-fork)\n")
	}
	if len(resolved) == 0 {
		return out.String(), nil
	}
	writeAncestorAndLinkMetadata(&out, resolved)
	filters := make([]string, 0, len(resolved))
	for _, p := range resolved {
		filters = append(filters, fmt.Sprintf("(literal %q)", p.resolved))
	}
	fmt.Fprintf(&out, "(allow process-exec %s)\n", strings.Join(filters, " "))
	return out.String(), nil
}

// InvocationsRegex returns an SBPL fragment permitting the confined process to
// spawn child processes (when allowFork is true) and execute binaries whose
// paths match any of the specified regular expressions.
func InvocationsRegex(allowFork bool, patterns ...string) (string, error) {
	if !allowFork && len(patterns) == 0 {
		return "", ErrEmptyInvocation
	}
	var out strings.Builder
	if allowFork {
		out.WriteString("(allow process-fork)\n")
	}
	if len(patterns) == 0 {
		return out.String(), nil
	}
	execRules, err := AllowExecRegex(patterns...)
	if err != nil {
		return "", err
	}
	out.WriteString(execRules)
	return out.String(), nil
}

// AllowRead returns an SBPL fragment permitting file reads and executable
// memory mappings for the specified paths, together with directory metadata
// traversal along their ancestors.
func AllowRead(paths ...Path) (string, error) {
	return allowPathFragment("file-read* file-map-executable", paths)
}

// AllowWrite returns an SBPL fragment permitting file writes for the specified
// paths, together with directory metadata traversal along their ancestors.
func AllowWrite(paths ...Path) (string, error) {
	return allowPathFragment("file-write*", paths)
}

// DenyRead returns an SBPL fragment withholding file reads and executable
// mappings for the specified paths (naming both resolved and given spellings).
func DenyRead(paths ...Path) (string, error) {
	return denyPathFragment("file-read* file-map-executable", paths)
}

// DenyWrite returns an SBPL fragment withholding file writes for the specified
// paths (naming both resolved and given spellings).
func DenyWrite(paths ...Path) (string, error) {
	return denyPathFragment("file-write*", paths)
}

// DenyExec returns an SBPL fragment withholding process execution for the
// specified paths (naming both resolved and given spellings).
func DenyExec(paths ...Path) (string, error) {
	return denyPathFragment("process-exec", paths)
}

// AllowReadRegex returns an SBPL fragment permitting file reads and executable
// memory mappings for paths matching any of the specified regular expressions.
func AllowReadRegex(patterns ...string) (string, error) {
	return regexFragment("allow", "file-read* file-map-executable", patterns)
}

// AllowWriteRegex returns an SBPL fragment permitting file writes for paths
// matching any of the specified regular expressions.
func AllowWriteRegex(patterns ...string) (string, error) {
	return regexFragment("allow", "file-write*", patterns)
}

// DenyReadRegex returns an SBPL fragment withholding file reads and executable
// memory mappings for paths matching any of the specified regular expressions.
func DenyReadRegex(patterns ...string) (string, error) {
	return regexFragment("deny", "file-read* file-map-executable", patterns)
}

// DenyWriteRegex returns an SBPL fragment withholding file writes for paths
// matching any of the specified regular expressions.
func DenyWriteRegex(patterns ...string) (string, error) {
	return regexFragment("deny", "file-write*", patterns)
}

// AllowExecRegex returns an SBPL fragment permitting process execution for
// paths matching any of the specified regular expressions.
func AllowExecRegex(patterns ...string) (string, error) {
	return regexFragment("allow", "process-exec", patterns)
}

// DenyExecRegex returns an SBPL fragment withholding process execution for
// paths matching any of the specified regular expressions.
func DenyExecRegex(patterns ...string) (string, error) {
	return regexFragment("deny", "process-exec", patterns)
}

var sbplQuoteEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

func regexFragment(verb, ops string, patterns []string) (string, error) {
	if len(patterns) == 0 {
		return "", fmt.Errorf("%w: at least one pattern is required", ErrInvalidRegex)
	}
	var allPatterns []string
	var ancestorPaths []resolvedPath
	for _, p := range patterns {
		resolvedPat, anc, err := resolveRegexPattern(p)
		if err != nil {
			return "", err
		}
		allPatterns = append(allPatterns, p)
		if resolvedPat != "" && resolvedPat != p {
			allPatterns = append(allPatterns, resolvedPat)
		}
		if anc != nil {
			ancestorPaths = append(ancestorPaths, *anc)
		}
	}
	slices.Sort(allPatterns)
	allPatterns = slices.Compact(allPatterns)
	filters := make([]string, 0, len(allPatterns))
	for _, p := range allPatterns {
		filters = append(filters, formatRegexFilter(p))
	}
	var out strings.Builder
	if verb == "allow" && len(ancestorPaths) > 0 {
		slices.SortFunc(ancestorPaths, compareResolvedPaths)
		ancestorPaths = slices.Compact(ancestorPaths)
		writeAncestorAndLinkMetadata(&out, ancestorPaths)
	}
	fmt.Fprintf(&out, "(%s %s %s)\n", verb, ops, strings.Join(filters, " "))
	return out.String(), nil
}

func resolveRegexPattern(pattern string) (string, *resolvedPath, error) {
	if pattern == "" {
		return "", nil, fmt.Errorf("%w: empty pattern", ErrInvalidRegex)
	}
	for _, r := range pattern {
		if r < 0x20 || r == 0x7f {
			return "", nil, fmt.Errorf("%w: %q contains control characters", ErrInvalidRegex, pattern)
		}
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return "", nil, fmt.Errorf("%w %q: %v", ErrInvalidRegex, pattern, err)
	}
	prefix, suffix, ok := extractRegexPathPrefix(pattern)
	if !ok {
		return "", nil, nil
	}
	res, given, err := resolveRegexPrefix(prefix)
	if err != nil {
		return "", nil, nil
	}
	anc := &resolvedPath{resolved: res, given: given}
	if given == "" {
		return "", anc, nil
	}
	resolvedPrefix := regexp.QuoteMeta(res)
	if strings.HasSuffix(prefix, "/") && !strings.HasSuffix(resolvedPrefix, "/") {
		resolvedPrefix += "/"
	}
	return "^" + resolvedPrefix + suffix, anc, nil
}

func resolveRegexPrefix(prefix string) (string, string, error) {
	cleaned := filepath.Clean(prefix)
	if hasInvalidSBPLChars(cleaned, true) {
		return "", "", ErrPathNotRepresentable
	}
	dir, tail := cleaned, ""
	for {
		resolved, err := filepath.EvalSymlinks(dir)
		if err == nil {
			out := filepath.Join(resolved, tail)
			if hasInvalidSBPLChars(out, true) {
				return "", "", ErrPathNotRepresentable
			}
			given := ""
			if out != cleaned {
				given = cleaned
			}
			return out, given, nil
		}
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
			return "", "", err
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return cleaned, "", nil
		}
		tail = filepath.Join(filepath.Base(dir), tail)
		dir = parent
	}
}

func extractRegexPathPrefix(pattern string) (prefix, rest string, ok bool) {
	if !strings.HasPrefix(pattern, "^/") {
		return "", "", false
	}
	var b strings.Builder
	b.WriteByte('/')
	lastSlashRaw := -1
	lastSlashPath := ""
	i := 2
	for i < len(pattern) {
		c := pattern[i]
		if c == '\\' {
			if i+1 >= len(pattern) || !isRegexEscapedLiteral(pattern[i+1]) {
				break
			}
			b.WriteByte(pattern[i+1])
			if pattern[i+1] == '/' {
				lastSlashRaw = i + 2
				lastSlashPath = b.String()
			}
			i += 2
			continue
		}
		if isRegexMeta(c) {
			break
		}
		b.WriteByte(c)
		if c == '/' {
			lastSlashRaw = i + 1
			lastSlashPath = b.String()
		}
		i++
	}
	suffix := pattern[i:]
	if suffix == "" || suffix[0] == '$' || suffix[0] == '/' || strings.HasPrefix(suffix, "(/") {
		return b.String(), suffix, true
	}
	if lastSlashRaw > 2 {
		return lastSlashPath, pattern[lastSlashRaw:], true
	}
	return "", "", false
}

func isRegexMeta(c byte) bool {
	switch c {
	case '.', '*', '+', '?', '(', ')', '[', ']', '{', '}', '|', '^', '$':
		return true
	}
	return false
}

func isRegexEscapedLiteral(c byte) bool {
	return isRegexMeta(c) || c == '\\' || c == '/' || c == '-' || c == ' '
}

func formatRegexFilter(pattern string) string {
	// TinyScheme #"..." regex literals treat backslashes literally and terminate
	// at the first '"', so patterns containing '"' use a quoted Scheme string
	// with escaped backslashes and quotes instead.
	if strings.ContainsRune(pattern, '"') {
		return fmt.Sprintf(`(regex "%s")`, sbplQuoteEscaper.Replace(pattern))
	}
	return fmt.Sprintf(`(regex #"%s")`, pattern)
}

func allowPathFragment(ops string, paths []Path) (string, error) {
	if len(paths) == 0 {
		return "", ErrNoPaths
	}
	resolved, err := resolvePaths(paths)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	writeAncestorAndLinkMetadata(&out, resolved)
	filters := make([]string, 0, len(resolved))
	for _, p := range resolved {
		filters = append(filters, formatPathFilter(p.resolved, p.subtree))
	}
	fmt.Fprintf(&out, "(allow %s %s)\n", ops, strings.Join(filters, " "))
	return out.String(), nil
}

func denyPathFragment(ops string, paths []Path) (string, error) {
	if len(paths) == 0 {
		return "", ErrNoPaths
	}
	resolved, err := resolvePaths(paths)
	if err != nil {
		return "", err
	}
	filters := make([]string, 0, len(resolved))
	for _, p := range resolved {
		filters = append(filters, formatPathFilter(p.resolved, p.subtree))
		if p.given != "" {
			filters = append(filters, formatPathFilter(p.given, p.subtree))
		}
	}
	return fmt.Sprintf("(deny %s %s)\n", ops, strings.Join(filters, " ")), nil
}

func formatPathFilter(path string, subtree bool) string {
	if subtree {
		return fmt.Sprintf("(subpath %q)", path)
	}
	return fmt.Sprintf("(literal %q)", path)
}

func writeAncestorAndLinkMetadata(out *strings.Builder, paths []resolvedPath) {
	all := make([]string, 0, len(paths)*2)
	links := make([]string, 0, len(paths))
	for _, p := range paths {
		all = append(all, p.resolved)
		if p.given != "" {
			all = append(all, p.given)
			links = append(links, p.given)
		}
	}
	slices.Sort(all)
	all = slices.Compact(all)
	ancestors := make([]string, 0, len(all))
	for _, path := range all {
		if path == "/" {
			continue
		}
		ancestors = append(ancestors, fmt.Sprintf("(path-ancestors %q)", path))
	}
	if len(ancestors) > 0 {
		fmt.Fprintf(out, "(allow file-read-metadata %s)\n", strings.Join(ancestors, " "))
	}
	if len(links) > 0 {
		slices.Sort(links)
		links = slices.Compact(links)
		linkFilters := make([]string, 0, len(links))
		for _, link := range links {
			linkFilters = append(linkFilters, fmt.Sprintf("(literal %q)", link))
		}
		fmt.Fprintf(out, "(allow file-read-metadata %s)\n", strings.Join(linkFilters, " "))
	}
}

func resolvePaths(paths []Path) ([]resolvedPath, error) {
	out := make([]resolvedPath, 0, len(paths))
	for _, p := range paths {
		res, given, err := resolvePath(p.Path)
		if err != nil {
			return nil, err
		}
		out = append(out, resolvedPath{
			resolved: res,
			given:    given,
			subtree:  p.Subtree,
		})
	}
	slices.SortFunc(out, compareResolvedPaths)
	return slices.Compact(out), nil
}

func compareResolvedPaths(a, b resolvedPath) int {
	if a.resolved != b.resolved {
		return strings.Compare(a.resolved, b.resolved)
	}
	switch {
	case a.subtree == b.subtree:
		return strings.Compare(a.given, b.given)
	case a.subtree:
		return -1
	default:
		return 1
	}
}

func resolvePath(path string) (string, string, error) {
	if !filepath.IsAbs(path) {
		return "", "", fmt.Errorf("%w: %v", ErrPathNotAbsolute, path)
	}
	if hasInvalidSBPLChars(path, true) {
		return "", "", fmt.Errorf("%w: %v", ErrPathNotRepresentable, path)
	}
	cleaned := filepath.Clean(path)
	dir, tail := cleaned, ""
	for {
		resolved, err := filepath.EvalSymlinks(dir)
		if err == nil {
			out := filepath.Join(resolved, tail)
			if hasInvalidSBPLChars(out, true) {
				return "", "", fmt.Errorf("%w: %v", ErrPathNotRepresentable, out)
			}
			given := ""
			if out != cleaned {
				given = cleaned
			}
			return out, given, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", "", fmt.Errorf("resolving %v: %w", path, err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return cleaned, "", nil
		}
		tail = filepath.Join(filepath.Base(dir), tail)
		dir = parent
	}
}

// MachLookup returns an SBPL fragment permitting lookups for the specified Mach
// global service names.
func MachLookup(names ...string) (string, error) {
	if len(names) == 0 {
		return "", fmt.Errorf("%w: at least one service name is required", ErrInvalidMachName)
	}
	clean := make([]string, 0, len(names))
	for _, name := range names {
		if name == "" || hasInvalidSBPLChars(name, false) {
			return "", fmt.Errorf("%w: %q", ErrInvalidMachName, name)
		}
		clean = append(clean, name)
	}
	slices.Sort(clean)
	clean = slices.Compact(clean)
	filters := make([]string, 0, len(clean))
	for _, name := range clean {
		filters = append(filters, fmt.Sprintf("(global-name %q)", name))
	}
	return fmt.Sprintf("(allow mach-lookup %s)\n", strings.Join(filters, " ")), nil
}

// NetworkOutboundTCP returns an SBPL fragment permitting outbound TCP
// connections to the specified loopback host:port endpoints (e.g.,
// "localhost:8080", "127.0.0.1:9050", "[::1]:8080"). Non-loopback endpoints
// and invalid ports are rejected.
func NetworkOutboundTCP(endpoints ...string) (string, error) {
	if len(endpoints) == 0 {
		return "", fmt.Errorf("%w: at least one endpoint is required", ErrUnsupportedEndpoint)
	}
	ports := make([]int, 0, len(endpoints))
	for _, ep := range endpoints {
		host, portText, err := net.SplitHostPort(ep)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrUnsupportedEndpoint, ep)
		}
		port, err := strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("%w: %v", ErrInvalidPort, ep)
		}
		if !strings.EqualFold(host, "localhost") {
			addr, err := netip.ParseAddr(host)
			if err != nil || !addr.IsLoopback() {
				return "", fmt.Errorf("%w: %v: only the loopback interface can be named", ErrUnsupportedEndpoint, ep)
			}
		}
		ports = append(ports, port)
	}
	slices.Sort(ports)
	ports = slices.Compact(ports)
	var out strings.Builder
	for _, port := range ports {
		fmt.Fprintf(&out, "(allow network-outbound (remote tcp \"localhost:%d\"))\n", port)
	}
	return out.String(), nil
}

func hasInvalidSBPLChars(s string, allowSpace bool) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' || (!allowSpace && r == ' ') {
			return true
		}
	}
	return false
}
