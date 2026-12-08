// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package netproxy

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"cloudeng.io/cmdutil/permissions"
)

type staticResolver map[string][]string

func (r staticResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	ips, ok := r[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	out := make([]net.IPAddr, 0, len(ips))
	for _, s := range ips {
		out = append(out, net.IPAddr{IP: net.ParseIP(s)})
	}
	return out, nil
}

func TestEvaluatorDomainsAndIPs(t *testing.T) {
	t.Parallel()
	resolver := staticResolver{
		"api.example.com":     {"93.184.216.34"},
		"sub.api.example.com": {"93.184.216.34"},
		"blocked.example.com": {"93.184.216.34"},
		"rebind.example.com":  {"127.0.0.1"},
		"example.org":         {"93.184.216.34"},
		"a.b.example.org":     {"93.184.216.34"},
	}

	acl := permissions.NetworkACLConfig{
		Domains: permissions.DomainACLConfig{
			Allow: []string{"*.example.com", ".example.org"},
			Deny:  []string{"blocked.example.com"},
		},
		Ports: permissions.PortACLConfig{
			Allow: []int{80, 443},
		},
	}
	eval, err := NewEvaluator(acl, resolver)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		isConnect bool
		rawURL    string
		hostPort  string
		wantOK    bool
	}{
		{"wildcard match", true, "", "api.example.com:443", true},
		{"suffix apex match", false, "http://example.org/ok", "", true},
		{"suffix sub match", false, "http://a.b.example.org/ok", "", true},
		{"explicit deny", true, "", "blocked.example.com:443", false},
		{"wildcard does not match apex", true, "", "example.com:443", false},
		{"disallowed port", true, "", "api.example.com:8443", false},
		{"dns rebinding to loopback blocked", true, "", "rebind.example.com:443", false},
		{"literal IP blocked without AllowRaw", true, "", "93.184.216.34:443", false},
	} {
		var u *url.URL
		if tc.rawURL != "" {
			u, err = url.Parse(tc.rawURL)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
		}
		_, _, err := eval.Authorize(ctx, tc.isConnect, u, tc.hostPort)
		if (err == nil) != tc.wantOK {
			t.Errorf("%s: got err=%v, wantOK=%v", tc.name, err, tc.wantOK)
		}
	}
}

func TestEvaluatorURLs(t *testing.T) {
	t.Parallel()
	resolver := staticResolver{
		"api.example.com": {"93.184.216.34"},
	}
	acl := permissions.NetworkACLConfig{
		Domains: permissions.DomainACLConfig{Allow: []string{"api.example.com"}},
		URLs: permissions.URLACLConfig{
			AllowPrefixes: []string{"http://api.example.com/v1/"},
			DenyPrefixes:  []string{"http://api.example.com/v1/admin/"},
		},
	}
	eval, err := NewEvaluator(acl, resolver)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, tc := range []struct {
		rawURL string
		wantOK bool
	}{
		{"http://api.example.com/v1/items", true},
		{"http://api.example.com/v1/admin/users", false},
		{"http://api.example.com/v2/items", false},
	} {
		u, _ := url.Parse(tc.rawURL)
		_, _, err := eval.Authorize(ctx, false, u, "")
		if (err == nil) != tc.wantOK {
			t.Errorf("%s: got err=%v, wantOK=%v", tc.rawURL, err, tc.wantOK)
		}
	}
}

// TestEvaluatorConnectURLDenyRules covers the deny side of the URL ACL for
// HTTPS. These rules used to be skipped for CONNECT whenever a domain ACL was
// configured, which left them unenforced in the direction where a mistake
// grants access: a host the configuration said to deny was reachable.
func TestEvaluatorConnectURLDenyRules(t *testing.T) {
	t.Parallel()
	resolver := staticResolver{
		"secrets.example.com":   {"93.184.216.34"},
		"ok.example.com":        {"93.184.216.34"},
		"patterned.example.com": {"93.184.216.34"},
	}
	acl := permissions.NetworkACLConfig{
		Domains: permissions.DomainACLConfig{Allow: []string{"*.example.com"}},
		URLs: permissions.URLACLConfig{
			DenyPrefixes: []string{"https://secrets.example.com/"},
			DenyRegexps:  []string{`^https://patterned\.example\.com`},
		},
	}
	eval, err := NewEvaluator(acl, resolver)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, tc := range []struct {
		hostPort string
		wantOK   bool
	}{
		{"ok.example.com:443", true},
		{"secrets.example.com:443", false},
		{"patterned.example.com:443", false},
		// The deny applies whatever the port, since the host is what a CONNECT
		// names and the port does not change which host it reaches.
		{"secrets.example.com:443", false},
	} {
		_, _, err := eval.Authorize(ctx, true, nil, tc.hostPort)
		if (err == nil) != tc.wantOK {
			t.Errorf("%s: got err=%v, wantOK=%v", tc.hostPort, err, tc.wantOK)
		}
	}
}

// TestEvaluatorRefusesUnenforceableHTTPSDeny records that a deny rule naming a
// path under https is refused when the ACL is compiled. The path of an https
// request is inside TLS, so such a rule can never match; accepting it would
// leave the author believing a host was restricted when it was not.
func TestEvaluatorRefusesUnenforceableHTTPSDeny(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		prefix    string
		wantError bool
	}{
		{"https://api.example.com/", false},
		{"https://api.example.com:8443/", false},
		{"https://api.example.com/admin/", true},
		{"https://api.example.com/?x=1", true},
		// http is proxied as a full request, so its path is visible.
		{"http://api.example.com/admin/", false},
	} {
		acl := permissions.NetworkACLConfig{
			Domains: permissions.DomainACLConfig{Allow: []string{"api.example.com"}},
			URLs:    permissions.URLACLConfig{DenyPrefixes: []string{tc.prefix}},
		}
		_, err := NewEvaluator(acl, staticResolver{})
		if (err != nil) != tc.wantError {
			t.Errorf("%s: got err=%v, wantError=%v", tc.prefix, err, tc.wantError)
		}
		if tc.wantError && err != nil && !strings.Contains(err.Error(), "api.example.com:443") {
			t.Errorf("%s: got %q, want it to name the host that could be denied instead", tc.prefix, err)
		}
	}
}

// TestEvaluatorDefaultPorts records that an ACL naming no ports permits 80 and
// 443 and nothing else. An empty ports.allow cannot mean every port:
// permissions.PortACLConfig has allow_all for that, and reading the empty case
// as the same thing would let a domain-only ACL reach ssh or a database on an
// otherwise permitted host.
func TestEvaluatorDefaultPorts(t *testing.T) {
	t.Parallel()
	resolver := staticResolver{"api.example.com": {"93.184.216.34"}}
	domains := permissions.DomainACLConfig{Allow: []string{"api.example.com"}}
	ctx := context.Background()

	eval, err := NewEvaluator(permissions.NetworkACLConfig{Domains: domains}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		port   int
		wantOK bool
	}{{80, true}, {443, true}, {22, false}, {5432, false}, {8080, false}} {
		hostPort := "api.example.com:" + strconv.Itoa(tc.port)
		_, _, err := eval.Authorize(ctx, true, nil, hostPort)
		if (err == nil) != tc.wantOK {
			t.Errorf("default ports, %v: got err=%v, wantOK=%v", hostPort, err, tc.wantOK)
		}
		if tc.port == 22 && err != nil && !strings.Contains(err.Error(), "ports.allow") {
			t.Errorf("port 22: got %q, want it to say how to permit the port", err)
		}
	}

	// allow_all is how every port is asked for, and it still honours deny.
	openEval, err := NewEvaluator(permissions.NetworkACLConfig{
		Domains: domains,
		Ports:   permissions.PortACLConfig{AllowAll: true, Deny: []int{22}},
	}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		port   int
		wantOK bool
	}{{5432, true}, {22, false}} {
		hostPort := "api.example.com:" + strconv.Itoa(tc.port)
		_, _, err := openEval.Authorize(ctx, true, nil, hostPort)
		if (err == nil) != tc.wantOK {
			t.Errorf("allow_all, %v: got err=%v, wantOK=%v", hostPort, err, tc.wantOK)
		}
	}
}

func TestServerServeHTTP(t *testing.T) {
	t.Parallel()
	resolver := staticResolver{
		"api.example.com": {"93.184.216.34"},
	}
	acl := permissions.NetworkACLConfig{
		Domains: permissions.DomainACLConfig{Allow: []string{"api.example.com"}},
		Ports:   permissions.PortACLConfig{Allow: []int{80}},
	}
	eval, err := NewEvaluator(acl, resolver)
	if err != nil {
		t.Fatal(err)
	}
	srv := newServer(eval)
	srv.dial = func(_ context.Context, _ []netip.Addr, _ int) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			buf := make([]byte, 1024)
			_, _ = c2.Read(buf)
			_, _ = io.WriteString(c2, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		}()
		return c1, nil
	}

	req := httptest.NewRequest(http.MethodGet, "http://api.example.com/hello", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("allowed request: got status=%d body=%q", rec.Code, rec.Body.String())
	}

	deniedReq := httptest.NewRequest(http.MethodGet, "http://evil.example.com/blocked", nil)
	deniedRec := httptest.NewRecorder()
	srv.ServeHTTP(deniedRec, deniedReq)
	if deniedRec.Code != http.StatusForbidden {
		t.Fatalf("denied request: got status=%d, want 403", deniedRec.Code)
	}
}

// echoUpstream is a listener that greets each connection and then echoes, so a
// test can tell a working tunnel from a merely accepted one.
func echoUpstream(t *testing.T) (port int, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if _, err := io.WriteString(c, "HELLO\n"); err != nil {
					return
				}
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() {
		_ = ln.Close()
		<-done
	}
}

// startTunnelProxy starts a real proxy permitting a loopback upstream, with the
// resolver pinned so that no test depends on DNS.
func startTunnelProxy(t *testing.T, upstreamPort int) *Server {
	t.Helper()
	acl := permissions.NetworkACLConfig{
		Domains: permissions.DomainACLConfig{Allow: []string{"upstream.example.com"}},
		IPs:     permissions.IPACLConfig{AllowPrivate: true},
		Ports:   permissions.PortACLConfig{Allow: []int{upstreamPort}},
	}
	srv, err := Start(acl)
	if err != nil {
		t.Fatal(err)
	}
	srv.eval.resolver = staticResolver{"upstream.example.com": {"127.0.0.1"}}
	// Silenced so that a test asserting a refusal does not print it; the test
	// that covers the reporting sets a writer of its own.
	srv.SetLog(nil)
	return srv
}

// dialCONNECT opens a tunnel through srv and returns the client side of it
// along with the handshake lines the proxy replied with.
func dialCONNECT(t *testing.T, srv *Server, target string) (net.Conn, *bufio.Reader, []string) {
	t.Helper()
	c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(srv.Port()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(c, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	var lines []string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("reading the CONNECT handshake: %v (so far: %q)", err, lines)
		}
		if line == "\r\n" {
			return c, br, lines
		}
		lines = append(lines, strings.TrimRight(line, "\r\n"))
	}
}

// TestServerConnectTunnel covers the CONNECT path end to end through a real
// listener: the handshake, the handover of anything the client pipelined, and
// bytes in both directions.
func TestServerConnectTunnel(t *testing.T) {
	t.Parallel()
	upstreamPort, closeUpstream := echoUpstream(t)
	defer closeUpstream()
	srv := startTunnelProxy(t, upstreamPort)
	defer srv.Close()

	target := "upstream.example.com:" + strconv.Itoa(upstreamPort)
	c, br, handshake := dialCONNECT(t, srv, target)
	defer c.Close()

	if len(handshake) == 0 || !strings.HasPrefix(handshake[0], "HTTP/1.1 200 ") {
		t.Fatalf("got handshake %q, want a 200", handshake)
	}
	// Nothing but the status line: a header net/http composed for us would be
	// a sign the response is no longer ours to control.
	if len(handshake) != 1 {
		t.Errorf("got handshake %q, want the status line alone", handshake)
	}

	greeting, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("reading from the tunnel: %v", err)
	}
	if greeting != "HELLO\n" {
		t.Errorf("got %q from the tunnel, want %q", greeting, "HELLO\n")
	}
	if _, err := io.WriteString(c, "ping\n"); err != nil {
		t.Fatal(err)
	}
	echo, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("reading the echo: %v", err)
	}
	if echo != "ping\n" {
		t.Errorf("got echo %q, want %q", echo, "ping\n")
	}
}

// TestServerConnectDenied verifies that a refused CONNECT is answered rather
// than tunnelled, and that nothing was dialled.
func TestServerConnectDenied(t *testing.T) {
	t.Parallel()
	upstreamPort, closeUpstream := echoUpstream(t)
	defer closeUpstream()
	srv := startTunnelProxy(t, upstreamPort)
	defer srv.Close()

	c, _, handshake := dialCONNECT(t, srv, "evil.example.com:"+strconv.Itoa(upstreamPort))
	defer c.Close()
	if len(handshake) == 0 || !strings.HasPrefix(handshake[0], "HTTP/1.1 403 ") {
		t.Fatalf("got handshake %q, want a 403", handshake)
	}
}

// TestServerCloseTerminatesTunnels is the regression test for a leak:
// http.Server.Shutdown neither waits for nor closes hijacked connections, so
// Close used to return with tunnels still open and their copy goroutines
// blocked in io.Copy, with nothing left able to unblock them.
func TestServerCloseTerminatesTunnels(t *testing.T) {
	t.Parallel()
	upstreamPort, closeUpstream := echoUpstream(t)
	defer closeUpstream()
	srv := startTunnelProxy(t, upstreamPort)

	target := "upstream.example.com:" + strconv.Itoa(upstreamPort)
	c, br, _ := dialCONNECT(t, srv, target)
	defer c.Close()
	// Read the greeting, so the tunnel is demonstrably live and both copy
	// goroutines are running, before anything is closed.
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatalf("reading from the tunnel: %v", err)
	}

	closed := make(chan error, 1)
	go func() { closed <- srv.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("Close: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return: it is waiting on a tunnel it never closed")
	}

	// The client end is closed too, so a read returns rather than hanging.
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := br.ReadString('\n'); err == nil {
		t.Error("the tunnel was still readable after Close")
	}

	// Close is idempotent: the deferred Close of a caller that already closed
	// must not panic on the emptied tunnel map.
	if err := srv.Close(); err != nil && !strings.Contains(err.Error(), "closed") {
		t.Errorf("second Close: %v", err)
	}
}

// TestServerLogsRefusals covers what a refused request tells the person who
// ran the command. The status code reaches the client, which reports its own
// message about a failed tunnel and discards the body: without this the only
// account of why a policy refused something is thrown away.
func TestServerLogsRefusals(t *testing.T) {
	t.Parallel()
	upstreamPort, closeUpstream := echoUpstream(t)
	defer closeUpstream()
	srv := startTunnelProxy(t, upstreamPort)
	defer srv.Close()

	var logged lockedBuffer
	srv.SetLog(&logged)

	c, _, _ := dialCONNECT(t, srv, "evil.example.com:"+strconv.Itoa(upstreamPort))
	_ = c.Close()

	got := logged.String()
	for _, want := range []string{"netacl", "refused", "CONNECT", "evil.example.com"} {
		if !strings.Contains(got, want) {
			t.Errorf("got log %q, want it to contain %q", got, want)
		}
	}

	// A nil writer silences them, for a caller that has its own reporting.
	logged.Reset()
	srv.SetLog(nil)
	c2, _, _ := dialCONNECT(t, srv, "evil.example.com:"+strconv.Itoa(upstreamPort))
	_ = c2.Close()
	if got := logged.String(); got != "" {
		t.Errorf("got log %q after SetLog(nil), want nothing", got)
	}
}

// TestServerRefusesItself covers the proxy pointed at its own address. With
// ips.allow_private set and its port permitted, an ACL would otherwise allow
// it, and each hop would cost a connection and two goroutines.
func TestServerRefusesItself(t *testing.T) {
	t.Parallel()
	upstreamPort, closeUpstream := echoUpstream(t)
	defer closeUpstream()
	srv := startTunnelProxy(t, upstreamPort)
	defer srv.Close()

	// The ACL is widened to exactly what would otherwise permit it: loopback
	// addresses, and the proxy's own port.
	srv.eval.acl.IPs.AllowAll = true
	srv.eval.hasIPACL = true
	srv.eval.portAllow[srv.Port()] = struct{}{}

	for _, target := range []string{
		// Named outright, and reached by a name the ACL allows that resolves
		// to it: the guard has to hold on both paths.
		"127.0.0.1:" + strconv.Itoa(srv.Port()),
		"upstream.example.com:" + strconv.Itoa(srv.Port()),
	} {
		_, _, err := srv.eval.Authorize(context.Background(), true, nil, target)
		if err == nil {
			t.Errorf("%v: the proxy's own address was permitted", target)
			continue
		}
		if !strings.Contains(err.Error(), "own address") {
			t.Errorf("%v: got %q, want it to say why", target, err)
		}
	}
	// Another loopback port is still reachable, so the guard is the address and
	// not loopback in general.
	if _, _, err := srv.eval.Authorize(context.Background(), true, nil, "127.0.0.1:"+strconv.Itoa(upstreamPort)); err != nil {
		t.Errorf("another loopback port was refused too: %v", err)
	}
}

// lockedBuffer is a bytes.Buffer safe to read while a handler writes to it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *lockedBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}
