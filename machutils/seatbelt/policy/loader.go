// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package policy

import (
	"fmt"
	"path/filepath"
	"strings"
	"text/template"

	"cloudeng.io/macos/machutils/seatbelt"
)

// Loader returns the SBPL rules needed to load and run the binary at path, and
// nothing else: no writes outside the device nodes stdio needs, no network, no
// access to anything the binary's own work requires.
//
// The result is rules only. It carries no (version 1) and no (deny default),
// because those belong to whoever assembles a profile out of fragments rather
// than to any one fragment, and a fragment that carried them could not be
// combined with another.
//
// Every rule here is attributed in the comments to the runtime that needs it.
// The set is deliberately wider than the bare minimum a C program needs to
// reach main: it covers the startup paths of Go, Rust, Swift and Objective-C,
// the CoreFoundation and Foundation initialisers, and the locale and timezone
// data they read, so that a caller does not have to discover each of them from
// an EPERM with nothing attached to it. It grants no ability to spawn another
// program, read the user's files, or reach the network.
//
// path must be absolute. It is resolved before being written into a rule,
// because seatbelt matches the resolved paths the kernel sees; where the given
// spelling differs - a Homebrew binary under bin is usually a symbolic link
// into Cellar - both spellings appear, since exec'ing through a link reads the
// link itself and no rule naming its target covers that.
func Loader(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%w: %v", seatbelt.ErrPathNotAbsolute, path)
	}
	resolved, err := filepath.EvalSymlinks(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("resolving %v: %w", path, err)
	}
	args := loaderArgs{Target: resolved}
	if given := filepath.Clean(path); given != resolved {
		args.Given = given
	}
	for _, p := range []string{args.Target, args.Given} {
		if strings.ContainsAny(p, "\"\\") || strings.ContainsRune(p, 0) {
			return "", fmt.Errorf("%w: %v", seatbelt.ErrPathNotRepresentable, p)
		}
	}
	var out strings.Builder
	if err := loaderTemplate.Execute(&out, args); err != nil {
		return "", err
	}
	return out.String(), nil
}

// loaderArgs are the parameters of the loader fragment. Given is the path as
// the caller spelled it, empty when that is already the resolved path.
type loaderArgs struct {
	Target string
	Given  string
}

var loaderTemplate = template.Must(template.New("loader").Parse(loaderRules))

// loaderRules is the loader fragment. The paths that vary are templated here
// rather than left to SBPL's own (param ...) mechanism, which would require
// every caller to apply the profile through sandbox_init_with_parameters and
// would put the substitution out of reach of anything that inspects or records
// the rendered profile.
const loaderRules = `;; ============================================================================
;; Execution, self-signals and process introspection (C/ObjC/Swift/Go/Rust)
;; ============================================================================
;; Only the target binary itself; spawning anything else is denied.
(allow process-exec
  (literal "{{.Target}}"))
{{/*
{{if .Given}}
;; The caller named this binary through a symbolic link. Exec'ing through a
;; link reads the link, which no rule naming its target covers.
(allow file-read-metadata
  (literal "{{.Given}}"))
{{end}}
*/}}
;; Required by the Go runtime (pthread_kill SIGURG for async preemption),
;; Swift/libdispatch, Rust and C abort()/raise(), and thread-directed signals.
(allow signal
  (target self))

;; Lets the process query its own pid, threads and scheduling attributes, as
;; the Go scheduler, libdispatch and Rust std::thread do.
(allow process-info-pidinfo
  (target self))
(allow process-info-setcontrol
  (target self))

;; ============================================================================
;; dyld, the shared cache and the system libraries (all native binaries)
;; ============================================================================
;; dyld maps the executable and the dyld shared cache, which is where
;; libSystem, libobjc, Foundation, CoreFoundation and Security actually come
;; from. The cryptex paths differ by OS version, so all three spellings are
;; named; one that does not exist matches nothing and costs nothing.
(allow file-read-data file-read-metadata
  (literal "{{.Target}}")
  (subpath "/usr/lib")
  (subpath "/System/Library/Dyld")
  (subpath "/System/Volumes/Preboot/Cryptexes/OS/System/Library/Dyld")
  (subpath "/System/Cryptexes/OS/System/Library/Dyld"))

(allow file-map-executable
  (literal "{{.Target}}")
  (subpath "/usr/lib")
  (subpath "/System/Library/Dyld")
  (subpath "/System/Volumes/Preboot/Cryptexes/OS/System/Library/Dyld")
  (subpath "/System/Cryptexes/OS/System/Library/Dyld"))

;; Required by libSystem's initialiser (page size, hw.ncpu, kern.osrelease) and
;; by Go, Rust and Swift runtime CPU and OS detection. Without it a Go binary
;; dies with "failed to get system page size" and a Rust binary with "failed to
;; allocate a guard page", both before main.
(allow sysctl-read)

;; ============================================================================
;; Device nodes and stdio (Go, Rust, C, Swift)
;; ============================================================================
;; Go seeds its runtime map hashes from /dev/urandom; Rust's RandomState and
;; getentropy()/arc4random use the kernel; /dev/null takes discarded stdio.
(allow file-read-data file-read-metadata
  (literal "/dev/urandom")
  (literal "/dev/random")
  (literal "/dev/null")
  (literal "/dev/zero")
  (literal "/dev/dtracehelper"))

(allow file-write-data
  (literal "/dev/null")
  (literal "/dev/zero")
  (literal "/dev/dtracehelper"))

;; Needed where the binary calls isatty() on inherited stdio attached to a
;; pseudo-terminal.
(allow file-ioctl
  (literal "/dev/null")
  (literal "/dev/dtracehelper")
  (regex #"^/dev/ttys[0-9]+$"))

;; ============================================================================
;; Apple frameworks, locale and timezone data (Objective-C and Swift)
;; ============================================================================
;; CoreFoundation's __CFInitialize and Foundation read framework metadata,
;; Info.plists and the timezone and locale databases during static
;; initialisation.
(allow file-read-data file-read-metadata
  (subpath "/System/Library/Frameworks")
  (subpath "/System/Library/PrivateFrameworks")
  (subpath "/System/Library/CoreServices")
  (subpath "/usr/share/zoneinfo")
  (subpath "/usr/share/locale")
  (subpath "/private/var/db/timezone")
  (literal "/private/etc/localtime"))

(allow file-map-executable
  (subpath "/System/Library/Frameworks")
  (subpath "/System/Library/PrivateFrameworks"))

;; ============================================================================
;; Minimal Mach IPC (runtime and framework startup lookups)
;; ============================================================================
(allow mach-lookup
  ;; os_log and syslog (Swift, ObjC, libSystem)
  (global-name "com.apple.system.logger")
  (global-name "com.apple.logd")
  ;; CoreFoundation and Foundation startup initialisation
  (global-name "com.apple.system.notification_center")
  (global-name "com.apple.CoreServices.coreservicesd")
  ;; User and group resolution (Go os/user, Swift FileManager, getpwuid)
  (global-name "com.apple.system.opendirectoryd.libinfo")
  ;; TLS, keychain and certificate trust (Security.framework, Go crypto/x509)
  (global-name "com.apple.SecurityServer")
  (global-name "com.apple.trustd.agent"))
`
