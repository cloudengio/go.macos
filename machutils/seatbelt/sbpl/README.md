# Package [cloudeng.io/macos/machutils/seatbelt/sbpl](https://pkg.go.dev/cloudeng.io/macos/machutils/seatbelt/sbpl?tab=doc)

```go
import cloudeng.io/macos/machutils/seatbelt/sbpl
```

Package sbpl constructs and composes macOS Sandbox Profile Language (SBPL)
fragments into complete policies.

It deals purely with SBPL text and has no dependency on kernel sandbox
application or higher-level policy configuration models.

# Fragments and Composition

Every fragment generator in this package returns SBPL rules only, without a
`(version 1)` or `(deny default)` header. [Compose] prepends that preamble
once, emits the loader fragment first, and appends any additional fragments
in the order supplied. Because SBPL evaluates rules last-match-wins, callers
should pass grants before exclusions (`DenyRead`, `DenyWrite`, `DenyExec`).

To prevent one fragment from corrupting or revoking earlier ones, [Compose]
validates every input for NUL bytes, balanced S-expressions (respecting
comments, quoted strings, and regex literals), and forbidden preamble forms
(`(version ...)`, `(deny default)`, `(allow default)`).

Static and templated fragments such as [Loader], [Stdio], and
[ProcessRuntime] are stored as plain `.txt` files and embedded via embed.FS
so the SBPL rules themselves remain easy to read and review.

## Constants
### Preamble
```go
const Preamble = "(version 1)\n(deny default)\n"
```
Preamble is the mandatory SBPL header prepended by [Compose]: version 1 and
default denial.



## Variables
### ErrPathNotAbsolute, ErrPathNotRepresentable, ErrNoPaths, ErrInvalidRegex, ErrInvalidMachName, ErrInvalidPort, ErrUnsupportedEndpoint, ErrInvalidSignalTarget, ErrEmptyInvocation, ErrInvalidFragment
```go
// ErrPathNotAbsolute is returned when a filesystem rule is given a
// relative path.
ErrPathNotAbsolute = errors.New("path is not absolute")
// ErrPathNotRepresentable is returned when a path contains characters that
// cannot be written safely inside an SBPL quoted string.
ErrPathNotRepresentable = errors.New("path cannot be represented in an SBPL rule")
// ErrNoPaths is returned when a filesystem fragment function is called
// with no paths.
ErrNoPaths = errors.New("at least one path is required")
// ErrInvalidRegex is returned when a regex filesystem fragment function
// receives no patterns, an empty or invalid pattern, or control characters
// that cannot be represented in an SBPL rule.
ErrInvalidRegex = errors.New("invalid regular expression")
// ErrInvalidMachName is returned when a Mach global service name is empty
// or contains characters not valid in an SBPL quoted string.
ErrInvalidMachName = errors.New("invalid mach service name")
// ErrInvalidPort is returned when a TCP port falls outside 1-65535.
ErrInvalidPort = errors.New("invalid tcp port")
// ErrUnsupportedEndpoint is returned for an outbound endpoint that is not
// on the loopback interface or cannot be parsed as host:port.
ErrUnsupportedEndpoint = errors.New("outbound endpoint cannot be expressed in SBPL")
// ErrInvalidSignalTarget is returned for an unrecognized SignalTarget value.
ErrInvalidSignalTarget = errors.New("invalid signal target")
// ErrEmptyInvocation is returned by Invocations when neither fork nor any
// executable path is requested.
ErrEmptyInvocation = errors.New("invocation must permit fork or at least one executable path")
// ErrInvalidFragment is returned by Compose and ValidateFragment when a
// fragment contains NUL bytes, unbalanced S-expressions, unclosed literals,
// or forbidden preamble directives such as (deny default) or (version ...).
ErrInvalidFragment = errors.New("invalid SBPL fragment")

```



## Functions
### Func AllowExecRegex
```go
func AllowExecRegex(patterns ...string) (string, error)
```
AllowExecRegex returns an SBPL fragment permitting process execution for
paths matching any of the specified regular expressions.

### Func AllowRead
```go
func AllowRead(paths ...Path) (string, error)
```
AllowRead returns an SBPL fragment permitting file reads and executable
memory mappings for the specified paths, together with directory metadata
traversal along their ancestors.

### Func AllowReadRegex
```go
func AllowReadRegex(patterns ...string) (string, error)
```
AllowReadRegex returns an SBPL fragment permitting file reads and executable
memory mappings for paths matching any of the specified regular expressions.

### Func AllowWrite
```go
func AllowWrite(paths ...Path) (string, error)
```
AllowWrite returns an SBPL fragment permitting file writes for the specified
paths, together with directory metadata traversal along their ancestors.

### Func AllowWriteRegex
```go
func AllowWriteRegex(patterns ...string) (string, error)
```
AllowWriteRegex returns an SBPL fragment permitting file writes for paths
matching any of the specified regular expressions.

### Func Compose
```go
func Compose(loader string, fragments ...string) (string, error)
```
Compose assembles a complete SBPL policy from a loader fragment followed by
zero or more additional fragments, prepending [Preamble].

The loader fragment is always placed immediately after the preamble,
followed by fragments in the order supplied. Because SBPL evaluates rules
last-match-wins, callers should order exclusions after grants.

Each non-empty fragment (including loader) is validated for NUL bytes,
balanced S-expressions, closed string/regex literals, and the absence of
forbidden top-level directives (`(version ...)`, `(deny default)`, `(allow
default)`), and normalized to end with a newline so trailing comments cannot
swallow the next fragment.

### Func Covers
```go
func Covers(paths []Path, target string) (bool, error)
```
Covers reports whether any of paths covers target: the same question the
kernel answers for a rule rendered from paths, asked in Go.

Both sides are resolved first, because the rules name resolved paths and
a request about a symbolic link is a request about what it points at.
A Subtree entry covers itself and everything beneath it; a literal entry
covers only itself.

### Func DenyExec
```go
func DenyExec(paths ...Path) (string, error)
```
DenyExec returns an SBPL fragment withholding process execution for the
specified paths (naming both resolved and given spellings).

### Func DenyExecRegex
```go
func DenyExecRegex(patterns ...string) (string, error)
```
DenyExecRegex returns an SBPL fragment withholding process execution for
paths matching any of the specified regular expressions.

### Func DenyRead
```go
func DenyRead(paths ...Path) (string, error)
```
DenyRead returns an SBPL fragment withholding file reads and executable
mappings for the specified paths (naming both resolved and given spellings).

### Func DenyReadRegex
```go
func DenyReadRegex(patterns ...string) (string, error)
```
DenyReadRegex returns an SBPL fragment withholding file reads and executable
memory mappings for paths matching any of the specified regular expressions.

### Func DenyWrite
```go
func DenyWrite(paths ...Path) (string, error)
```
DenyWrite returns an SBPL fragment withholding file writes for the specified
paths (naming both resolved and given spellings).

### Func DenyWriteRegex
```go
func DenyWriteRegex(patterns ...string) (string, error)
```
DenyWriteRegex returns an SBPL fragment withholding file writes for paths
matching any of the specified regular expressions.

### Func Invocations
```go
func Invocations(allowFork bool, execPaths ...string) (string, error)
```
Invocations returns an SBPL fragment permitting the confined process to
spawn child processes (when allowFork is true) and execute the specified
binaries. Each execPath is validated as absolute, resolved through symbolic
links, and emitted with the metadata traversal grants needed to resolve it.

### Func InvocationsRegex
```go
func InvocationsRegex(allowFork bool, patterns ...string) (string, error)
```
InvocationsRegex returns an SBPL fragment permitting the confined process
to spawn child processes (when allowFork is true) and execute binaries whose
paths match any of the specified regular expressions.

### Func Loader
```go
func Loader(execPath string) (string, error)
```
Loader returns the SBPL fragment needed to load and run the binary at
execPath, and nothing else: no writes outside standard runtime device nodes,
no network, and no access to user files.

The template is stored in fragments/loader.txt and embedded via embed.FS.
The returned text contains rules only (no version or deny-default preamble)
and is intended to be passed as the first argument to [Compose].

execPath must be absolute and refer to an existing executable (or symlink to
one). It is resolved via [filepath.EvalSymlinks] so the kernel rules match
the resolved target while preserving the original symlink spelling when it
differs.

### Func MachLookup
```go
func MachLookup(names ...string) (string, error)
```
MachLookup returns an SBPL fragment permitting lookups for the specified
Mach global service names.

### Func NetworkOutboundTCP
```go
func NetworkOutboundTCP(endpoints ...string) (string, error)
```
NetworkOutboundTCP returns an SBPL fragment permitting outbound TCP
connections to the specified loopback host:port endpoints (e.g.,
"localhost:8080", "127.0.0.1:9050", "[::1]:8080"). Non-loopback endpoints
and invalid ports are rejected.

### Func ProcessRuntime
```go
func ProcessRuntime() (string, error)
```
ProcessRuntime returns an SBPL fragment granting sysctl reads, POSIX shared
memory reads, and self-targeted process-info queries.

### Func Signals
```go
func Signals(targets ...SignalTarget) (string, error)
```
Signals returns an SBPL fragment permitting signals to the specified
targets. If SignalAll is included, it subsumes all narrower targets. If no
targets or only SignalNone are supplied, an empty fragment is returned.

### Func Stdio
```go
func Stdio() (string, error)
```
Stdio returns an SBPL fragment granting read, write-data, and ioctl access
to the standard device nodes (/dev/null, /dev/zero, /dev/urandom, /dev/tty,
/dev/stdout, /dev/stderr, and /dev/dtracehelper).

### Func ValidateFragment
```go
func ValidateFragment(fragment string) error
```
ValidateFragment verifies that fragment is safe to splice into a composed
SBPL policy: it contains no NUL bytes, has balanced S-expressions and
closed string literals, and contains no top-level `(version ...)`, `(deny
default)`, or `(allow default)` directives.



## Types
### Type Path
```go
type Path struct {
	Path    string
	Subtree bool
}
```
Path describes a filesystem filter for SBPL path rules: an exact path when
Subtree is false (`literal`) or a directory and everything beneath it when
Subtree is true (`subpath`).

### Functions

```go
func Literal(paths ...string) []Path
```
Literal constructs Path entries with Subtree=false for each path.


```go
func Subtree(paths ...string) []Path
```
Subtree constructs Path entries with Subtree=true for each path.




### Type SignalTarget
```go
type SignalTarget int
```
SignalTarget identifies which processes a signal fragment permits
signalling. Signals to the confined process itself are always permitted by
the macOS kernel regardless of rule configuration.

### Constants
### SignalNone, SignalSelf, SignalChildren, SignalProcessGroup, SignalSameSandbox, SignalAll
```go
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
```



### Methods

```go
func (t SignalTarget) String() string
```
String returns the canonical name of the SignalTarget.






## Examples
### [ExampleCompose](https://pkg.go.dev/cloudeng.io/macos/machutils/seatbelt/sbpl?tab=doc#example-Compose)






## SBPL — the macOS Sandbox Profile Language

A reference for the language this repository generates. Everything below was
either measured on the machine named in the provenance section or read out of
the profiles Apple ships on it; each claim says which. SBPL is undocumented by
Apple and has no stability guarantee, so a claim without a measurement behind
it is a guess, and this file tries not to contain any.

Companion documents: [sandbox.md](../../../sandbox.md) is the design and threat-model
record for confining agent tools; this file is only about the language.

---

### 1. What SBPL is and how it reaches the kernel

SBPL is a Scheme-like language, read by a TinyScheme interpreter embedded in
`libsandbox`, that compiles to a binary policy the TrustedBSD MAC framework
evaluates in the kernel. There are two ways in:

- `sandbox_init(profile, flags, &err)` and
  `sandbox_init_with_parameters(profile, flags, params, &err)` from
  `libsandbox`, which compile the text in userspace and install the result on
  the calling process. This is what `machutils/seatbelt` uses.
- `sandbox-exec -f profile.sb command ...`, a small wrapper that does the same
  and then `execvp`s. `-p` takes the profile as a string, `-n` a named profile
  from `/usr/share/sandbox`, and `-D key=value` supplies a parameter.

Both compile the *same* language, so `sandbox-exec -f` is the cheapest syntax
and semantics check available for a profile destined for `sandbox_init`. Use
it. A compile failure exits 65 with a message on stderr and a TinyScheme
backtrace; a profile that compiles but forbids the exec exits 71 with
`execvp() ... Operation not permitted`.

Once installed, a profile cannot be replaced, narrowed or widened: the process
carries it until it dies, and it is inherited across `fork` and `exec`. See
[sandbox.md §2.2](../../../sandbox.md).

---

### 2. Lexical and structural rules

- S-expressions. `;` begins a comment to end of line.
- Strings are double-quoted. Regular expressions are written `#"..."`, though a
  plain string is also accepted where a regex is expected (measured — both
  `(regex #"^/tmp/")` and `(regex "^/tmp/")` compile).
- **`(version N)` is mandatory and must come first.** Omitting it fails with
  `no version specified`. Measured: `1`, `2` and `3` are accepted; `0` and
  anything `>= 4` fail with `invalid version number`. Everything in this
  repository uses `(version 1)`; no behavioural difference between 1, 2 and 3
  was established, and nothing here depends on one.
- A profile is a sequence of *directives*: the version, zero or more
  definitions and imports, and the rules.
- Scheme control flow is available at compile time and evaluates while the
  profile is being read, not at policy-evaluation time: `(if c a b)`,
  `(when c body)`, `(let ((x v)) body)`, `(define x v)`, `(lambda ...)`,
  `(apply ...)`, `(string-append ...)`, `(string-length ...)`,
  `(regex-quote ...)` all compile. Use them sparingly — a profile is read far
  more often than it is written, and a computed rule is hard to review.

#### Unknown names fail closed at compile time

A misspelled operation or filter is not ignored. It is an unbound Scheme
variable:

```
sandbox-exec: unbound variable: not-an-operation
```

This is the single most useful property of the language for anyone generating
it: a typo is a compile error, never a silently missing rule.

---

### 3. The decision model

A profile begins with a default:

```scheme
(version 1)
(deny default)
```

and then grants. `(allow default)` is the inverse and is useful only for
testing the syntax of a rule in isolation.

**Rules are last-match-wins.** The last rule whose operation and filter match
the request decides it. Measured, with `cat` confined and the file otherwise
readable:

| profile | result |
|---|---|
| `(allow file-read* (subpath D))` then `(deny file-read* (literal D/a.txt))` | denied |
| `(deny file-read* (literal D/a.txt))` then `(allow file-read* (subpath D))` | **allowed** |

So "allow a directory except one file in it" *is* expressible — the exclusion
simply has to come last. Any generator that assembles a profile out of
fragments has to emit every exclusion after every grant, and anything appended
to a finished profile can widen it.

---

### 4. Operations

An operation names a class of kernel request. Of the 117 distinct leaf
operation names used by the profiles under `/System/Library/Sandbox/Profiles`
and `/usr/share/sandbox`, 114 compile at the top level of a profile on this
machine. The three that do not — `iokit-external-method`,
`iokit-async-external-method`, `mach-message-send` — fail with
`operation not applicable in this context`; they appear only nested inside
`(with-filter ...)` on an enclosing rule.

The verified 114, by family:

| family | operations |
|---|---|
| file | `file-clone` `file-fsctl` `file-ioctl` `file-issue-extension` `file-link` `file-map-executable` `file-read-data` `file-read-metadata` `file-read-xattr` `file-search` `file-test-existence` `file-unlink` `file-unmount` `file-write-acl` `file-write-create` `file-write-data` `file-write-flags` `file-write-mode` `file-write-mount` `file-write-owner` `file-write-setugid` `file-write-umount` `file-write-unlink` `file-write-xattr` |
| process | `process-exec` `process-exec-interpreter` `process-fork` `process-codesigning` `process-codesigning-blob-get` `process-codesigning-entitlements-blob-get` `process-codesigning-status-get` `process-legacy-codesigning-identity-get` `process-info-codesignature` `process-info-dirtycontrol` `process-info-ledger` `process-info-listpids` `process-info-pidfdinfo` `process-info-pidfileportinfo` `process-info-pidinfo` `process-info-rusage` `process-info-setcontrol` |
| signal | `signal` |
| network | `network-bind` `network-inbound` `network-outbound` |
| socket | `socket-ioctl` `socket-option-get` `socket-option-set` |
| mach | `mach-bootstrap` `mach-cross-domain-lookup` `mach-issue-extension` `mach-lookup` `mach-per-user-lookup` `mach-priv-host-port` `mach-register` `mach-task-name` `mach-task-read` |
| ipc | `ipc-posix-sem` `ipc-posix-sem-create` `ipc-posix-shm` `ipc-posix-shm-read-data` `ipc-posix-shm-read-metadata` `ipc-posix-shm-write-create` `ipc-posix-shm-write-data` |
| sysctl | `sysctl-read` `sysctl-write` |
| syscall | `syscall-mach` `syscall-mig` `syscall-unix` |
| system | `system-audit` `system-automount` `system-fcntl` `system-fsctl` `system-info` `system-kext-load` `system-kext-query` `system-kext-unload` `system-mac-syscall` `system-memorystatus-control` `system-necp-client-action` `system-package-check` `system-privilege` `system-sched` `system-socket` `system-suspend-resume` |
| iokit | `iokit-get-properties` `iokit-issue-extension` `iokit-open` `iokit-open-service` `iokit-open-user-client` `iokit-set-properties` |
| preferences | `user-preference-read` `user-preference-write` `managed-preference-read` |
| nvram | `nvram-delete` `nvram-get` `nvram-set` |
| notifications | `darwin-notification-post` `distributed-notification-post` `appleevent-send` |
| devices | `device-camera` `device-microphone` `hid-control` `pseudo-tty` |
| other | `authorization-right-obtain` `dynamic-code-generation` `generic-issue-extension` `job-creation` `lsopen` `necp-client-open` `qtn-exec` `qtn-exec-no-quarantine` `asr-parser-enter` |

This is not necessarily the complete vocabulary — it is every name Apple's own
profiles use. Names outside it may exist; an unused one cannot be discovered
this way.

#### Operation groups (`*`) are an enumerated set, not a glob

`file-read*` works. `file-read-m*` does not, and neither does `fi*` or a bare
`*`. The `*` forms are a fixed list of group names, not prefix matching.
Measured — the 33 that compile:

```
device*  file*  file-issue-extension*  file-read*  file-write*
iokit*  iokit-open*  ipc*  ipc-posix*  ipc-posix-sem*  ipc-posix-shm*
ipc-posix-shm-read*  ipc-posix-shm-write*  mach*  mach-priv*  mach-task*
mach-task-special-port*  managed-preference*  network*  nvram*  process*
process-codesigning*  process-codesigning-status*  process-exec*
process-info*  process-legacy-codesigning*  socket-option*  syscall*
sysctl*  system*  system-kext*  system-mac*  user-preference*
```

Two consequences worth knowing:

- `network*` covers `network-bind`, `network-inbound` and `network-outbound`.
  It does **not** cover `system-socket`, which is in the `system*` group, so a
  profile that denies `network*` can still create sockets.
- There is no group that covers everything. `(deny default)` is the only way to
  deny what you have not enumerated, which is why every profile here starts
  with it.

#### Read granularity

`file-read-metadata` and `file-read-data` are genuinely separate. Measured:
with `(allow file-read-metadata (subpath D))` and nothing else, `stat D/a.txt`
succeeds and `cat D/a.txt` is refused. `file-read*` covers both.

---

### 5. Filters

A rule is `(allow OP ... FILTER ...)`. Multiple filters on one rule are an
implicit OR — the rule matches if any of them does.

#### Path filters

| filter | matches |
|---|---|
| `(literal "/a/b")` | exactly that one node |
| `(subpath "/a/b")` | `/a/b` and everything beneath it |
| `(prefix "/a/b")` | any path beginning with that string, so `/a/bc` too |
| `(regex #"^/a/")` | paths matching the regex |
| `(path-ancestors "/a/b/c")` | `/`, `/a`, `/a/b`, `/a/b/c` — for the lookups that walk a path |
| `(path "/a/b")`, `(path-regex #"^/a/")` | also compile; `path` behaves as a literal |
| `(mount-relative-literal "/a")` | path relative to the volume root |
| `(vnode-type REGULAR-FILE)` | and `DIRECTORY`, `SYMLINK`, etc. — composes with the above |
| `(file-mode #o644)` | the mode bits |
| `(xattr "com.apple.quarantine")` | for the `file-*-xattr` operations |

Spellings that do **not** exist, measured as unbound variables despite turning
up in search results or in Apple's own profiles: `path-subpath`,
`path-ancestor` (singular — the plural is the real one), `path-list`,
`path-alias`.

Two things to get right:

- **Paths are matched as the kernel resolves them**, so a profile must name
  real paths, not symlinks — `/tmp` is `/private/tmp`, `/var` is
  `/private/var`. A relative path compiles without complaint and matches
  nothing useful.
- `(subpath "/a/b")` **includes `/a/b` itself** (measured: reading a file under
  a granted subpath works, and `(literal "/a/b")` alone does not cover the
  files inside it). But a subpath grant for `/a/b` says nothing about `/`,
  which matters; see §7.

#### Network filters

The filters are `(remote ...)` and `(local ...)`, each taking `tcp`, `udp` or
`ip` with a `"host:port"` string, or `unix-socket` with a path filter:

```scheme
(allow network-outbound (remote tcp "localhost:8080"))
(allow network-outbound (remote unix-socket (path-literal "/private/tmp/s")))
(allow system-socket (socket-domain AF_UNIX))
```

The address syntax is far more restrictive than it looks. Measured:

| written | result |
|---|---|
| `(remote tcp "localhost:80")` | compiles |
| `(remote tcp "*:80")`, `(remote tcp "*:*")` | compiles |
| `(remote ip "*:80")` | compiles |
| `(remote tcp "127.0.0.1:80")` | **`host must be * or localhost in network address`** |
| `(remote tcp "*:80-90")` | **`invalid port in network address`** |

So **the host part can only be `*` or `localhost`.** There is no way to write a
rule about a particular IP address or hostname, and no port ranges. Any
destination policy finer than "localhost, this port" has to live in a proxy
outside the kernel — that is the whole reason this design has one.

And `localhost` does not mean the loopback interface. It means *any address
assigned to this host*: a rule for `(remote tcp "localhost:19999")` permitted
connections to `127.0.0.1`, `::1` **and** the machine's own `en0` address,
while refusing the default gateway and refusing a different port on the local
address.

Other socket filters: `(socket-domain ...)`, `(socket-type ...)`,
`(socket-protocol N)`.

#### Other filters

| filter | for |
|---|---|
| `(global-name "com.apple.logd")`, `(global-name-regex ...)` | `mach-lookup` |
| `(local-name "...")` | `mach-register` |
| `(target self)`, `(target children)`, `(target others)`, `(target pgrp)`, `(target same-sandbox)` | `signal` (all five measured as valid; `children` covers descendants even in a new process group while refusing outsiders) |
| `(sysctl-name "hw.ncpu")`, `(sysctl-name-prefix "hw.")` | `sysctl-read`/`-write` |
| `(syscall-number SYS_open)` | `syscall-unix` |
| `(preference-domain "...")` | `user-preference-*` |
| `(iokit-user-client-class ...)`, `(iokit-property ...)`, `(iokit-registry-entry-class ...)` | `iokit-*` |
| `(ipc-posix-name ...)`, `-prefix`, `-regex` | `ipc-posix-*` |
| `(right-name ...)` | `authorization-right-obtain` |
| `(fsctl-command ...)` | `*-fsctl` |
| `(extension "...")`, `(extension-class "...")` | sandbox extensions handed over by another process |

Note that `(entitlement "...")` and the `home-*` family (`home-subpath`,
`home-literal`, `home-regex`, `home-prefix`) appear throughout Apple's
profiles but are **unbound in a `sandbox-exec` profile** — measured, including
under `(version 2)`, `(version 3)` and after `(import "system.sb")`. Treat
anything you read in a shipped `.sb` as possibly unavailable to you, and check
it compiles before relying on it.

#### Composing filters

`require-all`, `require-any` and `require-not` all compile, nest, and work
standalone as a rule's only filter:

```scheme
(allow file-read*
  (require-all
    (subpath "/private/tmp/work")
    (require-not (subpath "/private/tmp/work/.ssh"))
    (vnode-type REGULAR-FILE)))
```

`require-not` inside `require-all` is the other way to express an exclusion,
and unlike a trailing `(deny ...)` rule it cannot be undone by a later rule.
For a generated profile that is the safer shape: it keeps the exclusion welded
to the grant instead of depending on emission order.

---

### 6. Modifiers, parameters and imports

#### `(with ...)` modifiers

Appended to a rule. Measured on this machine:

| modifier | on `allow` | on `deny` |
|---|---|---|
| `(with report)` | compiles | **rejected**: `report modifier does not apply to deny action` |
| `(with no-report)` | — | compiles |
| `(with message "text")` | — | compiles |
| `(with telemetry)` | — | compiles |
| `(with send-signal SIGKILL)` | — | compiles, **and works**: the process is killed, exit 137, instead of getting `EPERM` |

`(with send-signal SIGKILL)` is the fail-closed tool: a violation becomes a
dead process rather than an error return the program might ignore or paper
over.

**`send-signal` accepts far more than it honours.** The compiler takes the 31
macOS signal names `SIGHUP` through `SIGUSR2`, or a bare integer in `1..31`
(`0` and `32` and above are rejected with
`signal number #N out of range (1, 32)`). Aliases and Linux-isms are not in
scope: `SIGIOT`, `SIGCLD`, `SIGPOLL`, `SIGPWR`, `SIGSTKFLT`, `SIGRTMIN` and
lowercase `sigkill` are all unbound variables. A *quoted* `"SIGKILL"` is worse
than an error — it trips an assertion inside the compiler
(`Assertion failed: (is_number(modarg)), function check_signal_number`), so
write the bare token.

But only `SIGKILL` (or `9`) actually does anything. Measured — same profile,
same violation, varying only the signal:

| `send-signal` | outcome |
|---|---|
| `SIGKILL`, `9` | process killed, exit `-9` |
| `SIGTERM`, `SIGINT`, `SIGSTOP`, `SIGCONT`, `SIGWINCH`, `SIGCHLD`, `1` | **no effect**: `EPERM` returned, exactly as with no modifier |
| `SIGSEGV`, `SIGABRT`, `SIGBUS`, `SIGILL` | **no effect** |

The last row is what makes this conclusive rather than a timing artefact:
those four are unhandled and unblockable in `cat`, so delivery would have shown
as `-11`, `-6`, `-10`, `-4`. It did not. The signal is not sent at all. Treat
the modifier as a boolean named `SIGKILL`, and read any other value in a
profile as a rule that silently does nothing. `(with no-sandbox)` on a `process-exec` rule compiles here too; it is how
a platform profile lets a child escape confinement, and its presence in a
profile is worth treating as a review failure unless that is exactly the
intent.

#### Parameters

`(param "NAME")` reads a parameter supplied at compile time — `-D NAME=value`
for `sandbox-exec`, or the key/value array of
`sandbox_init_with_parameters`. An unsupplied parameter is not an error at
parse time; it evaluates to `#f` and then fails as
`invalid data type of path filter; expected pattern, got boolean`, which is a
confusing way to learn you forgot a `-D`.

This repository templates varying paths into the SBPL text with Go's
`text/template` instead, so that every profile can be applied through plain
`sandbox_init`, and so that what gets recorded as the policy a command ran
under is the final text with nothing left to substitute.

#### Definitions and imports

`(define x "/private/tmp")` and `(let ((x "/private/tmp")) ...)` both work.
`(import "system.sb")` resolves against `/System/Library/Sandbox/Profiles` and
works, but importing a complete platform profile imports its `(deny default)`
and its rules, which is rarely what you want: `(import "bsd.sb")` alone
produces a profile that cannot exec anything.

---

### 7. Traps

Every one of these cost real time to find.

**A data read of `/` is required for any confined exec.** `(subpath "/x")`
covers `/x` and below but says nothing about the root node itself. Measured
with an otherwise complete loader profile:

| root rule | `/bin/echo hi` |
|---|---|
| `(allow file-read-data (literal "/"))` | runs |
| `(allow file-read-metadata (literal "/"))` | SIGABRT, exit 134 |
| `(allow file-read-data (subpath "/bin"))` | SIGABRT, exit 134 |
| nothing | SIGABRT, exit 134 |

It must be the data read, on `/` specifically. The process dies during exec
with no output and nothing in any log. `(literal "/")` grants a readdir of the
root directory and reaches into none of its children, each being a separate
node, so the cost is the names of the top-level directories.

**Exec'ing through a symlink needs the link readable too.** `process-exec` on
the resolved path covers reading and mapping the main image, but the request
arrives naming the path as spelled. A Homebrew binary under `bin` is a symlink
into `Cellar`; both spellings need a rule.

**A shell re-execs itself.** `/bin/sh` on macOS re-execs `/bin/bash`, and the
error names `bash`, not `sh`. A profile permitting only the shell you asked for
will not start the command.

**Go and Rust die before `main` without `sysctl-read`.** Both ask for the page
size during runtime startup: Go reports `failed to get system page size`, Rust
`failed to allocate a guard page: Invalid argument`. C programs such as
`/bin/echo` and `/bin/sh` start without it.

**No file rule governs the system libraries.** The dyld shared cache — where
`libSystem`, `libobjc`, CoreFoundation, Foundation and Security actually live —
is mapped by the kernel at exec and is not subject to a file rule. A library
from anywhere else, `/opt/homebrew` included, is read from disk and needs
`file-read-data` and `file-map-executable`.

**Inherited descriptors are checked by path, and not only for the obvious
operation.** A descriptor passed into the sandbox is not exempt: writing to an
inherited stdout that points at a file outside the write grant is refused. The
sharp edge is which operation gets refused. Measured, `cat file > out.txt`
under a profile granting the read:

| extra rule | result |
|---|---|
| stdout is a pipe | works |
| `(allow file-write* (literal out.txt))` | `cat: stdout: Operation not permitted` |
| `(allow file-write*)` — all writes | `cat: stdout: Operation not permitted` |
| `(allow file*)` | works |
| `(allow file-read-metadata file-write-data (literal out.txt))` | works |

`cat` calls `fstat(1)` to size its buffer, so it needs `file-read-metadata` on
its *output* file. That is why `head` succeeds where `cat` fails on the same
redirect, and why "grant writes to the output" is not sufficient. Grant
metadata on anything a confined program will be handed a descriptor to.

**A fragment must not carry `(deny default)`.** Combining fragments, a second
deny-default compiles fine and silently revokes every grant above it. Rules
only; the header belongs to whoever assembles the profile.

---

### 8. Diagnosing a refusal

The honest summary is that there is almost nothing, which is why this file and
`sandbox.md` exist.

- **The unified log does not show your denials.** The kernel does log sandbox
  violations — `Sandbox: logd_helper(41630) deny(1) file-read-data /path` is a
  real entry on this machine — but only for processes under an Apple platform
  profile. Measured: a denial under a profile authored here produced no log
  entry at all, with `(with message ...)` and with `(with telemetry)`, under
  any predicate tried.
- **`(trace "/path")` compiles and does nothing.** It is accepted by the
  compiler and wrote no file in any arrangement tried, with `(deny default)` or
  `(allow default)`.
- **`sandbox_check` is not the diagnostic it looks like.** See
  [sandbox.md §2.8](../../../sandbox.md).
- What does work: `sandbox-exec -f` to check that a profile compiles,
  subtraction — remove one rule, see what breaks — and reading exit codes. 65
  is a compile failure, 71 is a profile that forbids the exec, 134 is SIGABRT
  during startup (very often the missing root read), 137 is SIGKILL (a
  `send-signal` rule, or `sandbox-exec -n` on a profile that forbids the
  command).

---

### 9. Provenance

Measured on Darwin 27.2.0 (arm64), 2026-12-03, unentitled and without root,
using `sandbox-exec` and the probes in [../testdata](../testdata/). The
operation and filter vocabulary was extracted from the 611 profiles under
`/System/Library/Sandbox/Profiles` and `/usr/share/sandbox` on the same
machine, then each name was individually compile-checked; the counts and the
rejections in §4 are from that run.

None of this is contractual. SBPL is an Apple implementation detail, the
operation set changes between releases, and a profile that compiles today can
stop compiling after an OS update. Anything in this repository that depends on
a detail here should have a test that fails loudly when the detail changes
rather than a comment asserting it.

