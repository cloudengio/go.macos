# Package [cloudeng.io/macos/cmd/seatbelt/internal/netproxy](https://pkg.go.dev/cloudeng.io/macos/cmd/seatbelt/internal/netproxy?tab=doc)

```go
import cloudeng.io/macos/cmd/seatbelt/internal/netproxy
```

Package netproxy implements a local HTTP and HTTPS CONNECT proxy that
enforces [permissions.NetworkACLConfig] rules.

## Types
### Type Evaluator
```go
type Evaluator struct {
	// contains filtered or unexported fields
}
```
Evaluator checks outbound HTTP and CONNECT requests against a
[permissions.NetworkACLConfig].

### Functions

```go
func NewEvaluator(acl permissions.NetworkACLConfig, resolver Resolver) (*Evaluator, error)
```
NewEvaluator validates acl and compiles its IP, port, domain, and URL rules.



### Methods

```go
func (e *Evaluator) Authorize(ctx context.Context, isConnect bool, targetURL *url.URL, hostPort string) ([]netip.Addr, int, error)
```
Authorize validates a request's destination host, port, and optional URL,
returning the validated IP addresses to dial and the destination port.




### Type Resolver
```go
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}
```
Resolver resolves hostnames to IP addresses. By default net.DefaultResolver
is used.


### Type Server
```go
type Server struct {
	// contains filtered or unexported fields
}
```
Server is a running local HTTP/HTTPS CONNECT proxy enforcing a
[permissions.NetworkACLConfig].

### Functions

```go
func Start(acl permissions.NetworkACLConfig) (*Server, error)
```
Start starts a proxy server bound to 127.0.0.1 on an ephemeral port.

The listener is on the loopback interface, so nothing off this machine can
reach it, but it has no credential: any process on the machine may use it.
That grants a local process nothing it does not already have - an unconfined
process has unrestricted network access of its own - but it does mean the
proxy is a convenience for its intended client rather than a boundary around
it. What confines the client is the profile, which grants outbound TCP to
this port and nothing else.



### Methods

```go
func (s *Server) Close() error
```
Close stops accepting, closes every open CONNECT tunnel, and waits for the
serve loop and all tunnel goroutines to finish. It is safe to call twice.

Closing the tunnels is what makes the wait terminate: their two io.Copy
calls return only when a connection they hold is closed, and a tunnel left
to a peer that never closes would hold them forever.


```go
func (s *Server) Port() int
```
Port returns the loopback TCP port the proxy is listening on.


```go
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request)
```
ServeHTTP handles both CONNECT tunnels and plain HTTP proxy requests.


```go
func (s *Server) SetLog(w io.Writer)
```
SetLog redirects where refusals are reported. A nil writer silences them.


```go
func (s *Server) URL() string
```
URL returns the HTTP proxy URL (http://127.0.0.1:<port>).







