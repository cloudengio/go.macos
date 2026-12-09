# Package [cloudeng.io/macos/cmdutils](https://pkg.go.dev/cloudeng.io/macos/cmdutils?tab=doc)

```go
import cloudeng.io/macos/cmdutils
```

Package cmdutils provides helpers for command-line tools running on macOS,
including pre-hook helpers for creating and storing read-only and read/write
keychain filesystems in a context. The keychain filesystems are stored using
cloudeng.io/cmdutil/keys/keyscmd so that they are accessible to commands
that are agnostic of the keychain backend.

## Functions
### Func ContextWithReadOnlyKeychainFS
```go
func ContextWithReadOnlyKeychainFS(ctx context.Context, fs file.ReadFileFS) context.Context
```
ContextWithReadOnlyKeychainFS returns a new context carrying
the provided read-only keychain filesystem. It is equivalent to
keyscmd.ContextWithReadOnlyKeychainFS.

### Func ContextWithReadWriteKeychainFS
```go
func ContextWithReadWriteKeychainFS(ctx context.Context, fs file.ReadWriteFileFS) context.Context
```
ContextWithReadWriteKeychainFS returns a new context carrying
the provided read/write keychain filesystem. It is equivalent to
keyscmd.ContextWithReadWriteKeychainFS.

### Func KeychainPreHook
```go
func KeychainPreHook(id string, cfg plugin.Config) subcmd.PreHook
```
KeychainPreHook returns a subcmd.PreHook that calls WithKeychainFS with cfg.

### Func ReadOnlyKeychainFSFromContext
```go
func ReadOnlyKeychainFSFromContext(ctx context.Context) (file.ReadFileFS, bool)
```
ReadOnlyKeychainFSFromContext returns the read-only keychain
filesystem stored in ctx, if any. It is equivalent to
keyscmd.ReadOnlyKeychainFSFromContext.

### Func ReadWriteKeychainFSFromContext
```go
func ReadWriteKeychainFSFromContext(ctx context.Context) (file.ReadWriteFileFS, bool)
```
ReadWriteKeychainFSFromContext returns the read/write
keychain filesystem stored in ctx, if any. It is equivalent to
keyscmd.ReadWriteKeychainFSFromContext.

### Func WithKeychainFS
```go
func WithKeychainFS(ctx context.Context, cfg plugin.Config) (context.Context, error)
```
WithKeychainFS creates both a read-only and a read/write macOS
keychain filesystem from cfg and stores them in ctx, accessible via
ReadOnlyKeychainFSFromContext and ReadWriteKeychainFSFromContext.




