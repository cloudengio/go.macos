// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Package netproxy implements a local HTTP and HTTPS CONNECT proxy that
// enforces [permissions.NetworkACLConfig] rules.
package netproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"cloudeng.io/cmdutil/permissions"
)

// Resolver resolves hostnames to IP addresses. By default [net.DefaultResolver]
// is used.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Evaluator checks outbound HTTP and CONNECT requests against a
// [permissions.NetworkACLConfig].
type Evaluator struct {
	acl          permissions.NetworkACLConfig
	ipAllow      []netip.Prefix
	ipDeny       []netip.Prefix
	portAllow    map[int]struct{}
	portDeny     map[int]struct{}
	urlAllowRe   []*regexp.Regexp
	urlDenyRe    []*regexp.Regexp
	resolver     Resolver
	hasDomainACL bool
	hasIPACL     bool
	hasURLACL    bool

	// refuse holds destinations no ACL may permit, set by [Start] to the
	// proxy's own address.
	refuse []netip.AddrPort
}

// NewEvaluator validates acl and compiles its IP, port, domain, and URL rules.
func NewEvaluator(acl permissions.NetworkACLConfig, resolver Resolver) (*Evaluator, error) {
	if err := acl.Validate(); err != nil {
		return nil, err
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	ipAllow, err := parsePrefixes(acl.IPs.Allow)
	if err != nil {
		return nil, fmt.Errorf("ips.allow: %w", err)
	}
	ipDeny, err := parsePrefixes(acl.IPs.Deny)
	if err != nil {
		return nil, fmt.Errorf("ips.deny: %w", err)
	}
	urlAllowRe, err := compileRegexps(acl.URLs.AllowRegexps)
	if err != nil {
		return nil, fmt.Errorf("urls.allow_regexps: %w", err)
	}
	urlDenyRe, err := compileRegexps(acl.URLs.DenyRegexps)
	if err != nil {
		return nil, fmt.Errorf("urls.deny_regexps: %w", err)
	}
	for _, p := range acl.URLs.DenyPrefixes {
		if unenforceableHTTPSDenyRule(p) {
			return nil, fmt.Errorf("urls.deny_prefixes: %q cannot be enforced: an https request reaches the proxy as a CONNECT to %q, whose path is inside TLS. Deny the host instead, or name the path under a http:// prefix",
				p, urlHostPort(p))
		}
	}
	portAllow := make(map[int]struct{}, len(acl.Ports.Allow))
	for _, p := range acl.Ports.Allow {
		portAllow[p] = struct{}{}
	}
	portDeny := make(map[int]struct{}, len(acl.Ports.Deny))
	for _, p := range acl.Ports.Deny {
		portDeny[p] = struct{}{}
	}
	return &Evaluator{
		acl:          acl.Clone(),
		ipAllow:      ipAllow,
		ipDeny:       ipDeny,
		portAllow:    portAllow,
		portDeny:     portDeny,
		urlAllowRe:   urlAllowRe,
		urlDenyRe:    urlDenyRe,
		resolver:     resolver,
		hasDomainACL: acl.Domains.AllowAll || len(acl.Domains.Allow) > 0,
		hasIPACL:     acl.IPs.AllowAll || len(ipAllow) > 0,
		hasURLACL:    acl.URLs.AllowAll || len(acl.URLs.AllowPrefixes) > 0 || len(urlAllowRe) > 0,
	}, nil
}

// Authorize validates a request's destination host, port, and optional URL,
// returning the validated IP addresses to dial and the destination port.
func (e *Evaluator) Authorize(ctx context.Context, isConnect bool, targetURL *url.URL, hostPort string) ([]netip.Addr, int, error) {
	host, port, err := parseHostPort(isConnect, targetURL, hostPort)
	if err != nil {
		return nil, 0, err
	}
	if !e.portAllowed(port) {
		return nil, 0, e.portDenialReason(port)
	}
	if !e.hasDomainACL && !e.hasIPACL && !e.hasURLACL {
		return nil, 0, errors.New("no allow rules configured in network ACL")
	}
	if err := e.authorizeURL(isConnect, targetURL, host, port); err != nil {
		return nil, 0, err
	}
	addrs, port, err := e.authorizeHost(ctx, host, port)
	if err != nil {
		return nil, 0, err
	}
	for _, a := range addrs {
		if slices.Contains(e.refuse, netip.AddrPortFrom(a, uint16(port))) { //nolint:gosec // port was range-checked by parseValidatedPort
			return nil, 0, fmt.Errorf("%v:%d is the proxy's own address", a, port)
		}
	}
	return addrs, port, nil
}

func (e *Evaluator) authorizeURL(isConnect bool, targetURL *url.URL, host string, port int) error {
	if isConnect {
		return e.checkConnectURL(host, port)
	}
	return e.checkHTTPURL(targetURL)
}

func (e *Evaluator) authorizeHost(ctx context.Context, host string, port int) ([]netip.Addr, int, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if !e.literalIPAllowed(addr) {
			return nil, 0, fmt.Errorf("ip %s is denied by network ACL", addr)
		}
		return []netip.Addr{addr}, port, nil
	}
	if e.hasDomainACL && !e.domainAllowed(host) {
		return nil, 0, fmt.Errorf("domain %q is denied by network ACL", host)
	}
	if !e.hasDomainACL && !e.hasURLACL && !e.acl.IPs.AllowAll {
		return nil, 0, fmt.Errorf("domain %q is not permitted without domain or URL allow rules", host)
	}
	ips, err := e.resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, 0, fmt.Errorf("resolving %q: %w", host, err)
	}
	addrs, err := e.filterResolvedIPs(host, ips)
	if err != nil {
		return nil, 0, err
	}
	return addrs, port, nil
}

func (e *Evaluator) filterResolvedIPs(host string, ips []net.IPAddr) ([]netip.Addr, error) {
	if len(ips) == 0 {
		return nil, fmt.Errorf("resolving %q: no addresses returned", host)
	}
	addrs := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if !e.resolvedIPAllowed(addr) {
			return nil, fmt.Errorf("resolved ip %s for %q is denied by network ACL", addr, host)
		}
		addrs = append(addrs, addr)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("resolving %q: no valid IP addresses", host)
	}
	return addrs, nil
}

// defaultAllowedPorts are the ports permitted by an ACL that names none.
//
// An empty ports.allow cannot mean "every port": [permissions.PortACLConfig]
// has an explicit AllowAll for that, and reading the empty case as the same
// thing would leave no way to express the narrow one and would quietly let a
// domain-only ACL reach ssh, smtp or a database on an allowed host. These two
// are the default because every other ACL dimension - domains, URL prefixes,
// URL patterns - is written in HTTP terms.
var defaultAllowedPorts = []int{80, 443}

func (e *Evaluator) portAllowed(port int) bool {
	if _, denied := e.portDeny[port]; denied {
		return false
	}
	if e.acl.Ports.AllowAll {
		return true
	}
	if len(e.portAllow) == 0 {
		return slices.Contains(defaultAllowedPorts, port)
	}
	_, allowed := e.portAllow[port]
	return allowed
}

// portDenialReason explains a refused port, naming the default set when that is
// what refused it: "port 22 is denied" invites a search for a deny rule that
// does not exist.
func (e *Evaluator) portDenialReason(port int) error {
	if _, denied := e.portDeny[port]; !denied && len(e.portAllow) == 0 && !e.acl.Ports.AllowAll {
		return fmt.Errorf("port %d is not in the default allowed set %v: list it under ports.allow, or set ports.allow_all", port, defaultAllowedPorts)
	}
	return fmt.Errorf("port %d is denied by network ACL", port)
}

func (e *Evaluator) domainAllowed(host string) bool {
	host = normalizeDomain(host)
	for _, d := range e.acl.Domains.Deny {
		if matchDomainRule(host, d) {
			return false
		}
	}
	if e.acl.Domains.AllowAll {
		return true
	}
	for _, a := range e.acl.Domains.Allow {
		if matchDomainRule(host, a) {
			return true
		}
	}
	return false
}

// ipRejected applies the checks that hold however the address was arrived at,
// whether a request named it outright or a resolver returned it. The two must
// stay in step: an address the deny list names, or a loopback or private
// address under the default, is out of bounds either way, and a difference
// between the two paths would be a way in rather than a difference in
// behaviour.
func (e *Evaluator) ipRejected(addr netip.Addr) bool {
	if matchesAnyPrefix(addr, e.ipDeny) {
		return true
	}
	return isRestrictedAddr(addr) && !e.acl.IPs.AllowPrivate && !matchesAnyPrefix(addr, e.ipAllow)
}

// literalIPAllowed reports whether a request may name addr outright.
func (e *Evaluator) literalIPAllowed(addr netip.Addr) bool {
	if e.ipRejected(addr) {
		return false
	}
	if e.acl.IPs.AllowAll || matchesAnyPrefix(addr, e.ipAllow) {
		return true
	}
	// AllowRaw is defined by permissions.IPACLConfig as permitting literal IP
	// targets "when domain allow rules are also configured and the IP is not
	// explicitly matched by Allow", so the domain ACL is part of the condition
	// rather than an accident of this implementation.
	return e.acl.IPs.AllowRaw && e.hasDomainACL
}

// resolvedIPAllowed reports whether addr may be dialled having come back from a
// resolver for an already permitted name. This is what stops a permitted name
// from resolving to somewhere the ACL would never have allowed by address.
func (e *Evaluator) resolvedIPAllowed(addr netip.Addr) bool {
	if e.ipRejected(addr) {
		return false
	}
	if len(e.ipAllow) > 0 && !e.acl.IPs.AllowAll {
		return matchesAnyPrefix(addr, e.ipAllow)
	}
	return true
}

func (e *Evaluator) checkHTTPURL(u *url.URL) error {
	if u == nil {
		return errors.New("missing request URL")
	}
	raw := u.String()
	for _, p := range e.acl.URLs.DenyPrefixes {
		if strings.HasPrefix(raw, p) {
			return fmt.Errorf("url %q matches denied prefix", raw)
		}
	}
	for _, re := range e.urlDenyRe {
		if re.MatchString(raw) {
			return fmt.Errorf("url %q matches denied pattern", raw)
		}
	}
	if e.acl.URLs.AllowAll || (len(e.acl.URLs.AllowPrefixes) == 0 && len(e.urlAllowRe) == 0) {
		return nil
	}
	for _, p := range e.acl.URLs.AllowPrefixes {
		if strings.HasPrefix(raw, p) {
			return nil
		}
	}
	for _, re := range e.urlAllowRe {
		if re.MatchString(raw) {
			return nil
		}
	}
	return fmt.Errorf("url %q is not permitted by URL ACL", raw)
}

// checkConnectURL applies the URL ACL to a CONNECT target.
//
// Only the origin is visible in a CONNECT: the path, query and headers are
// inside the TLS session the tunnel carries, so a rule that turns on anything
// below the host cannot be enforced here and is reported by
// [NewEvaluator] instead of being ignored.
//
// The deny rules are applied first and unconditionally. They used to be skipped
// altogether for CONNECT whenever a domain ACL existed, which left every
// urls.deny_prefixes and urls.deny_regexps rule silently unenforced for HTTPS -
// the direction in which a mistake grants access rather than refusing it.
func (e *Evaluator) checkConnectURL(host string, port int) error {
	origin := connectOrigin(host, port)
	for _, p := range e.acl.URLs.DenyPrefixes {
		if pu, err := url.Parse(p); err == nil && strings.EqualFold(pu.Hostname(), host) {
			return fmt.Errorf("CONNECT target %q matches denied URL prefix %q", host, p)
		}
	}
	for _, re := range e.urlDenyRe {
		if re.MatchString(origin) {
			return fmt.Errorf("CONNECT target %q matches denied URL pattern", host)
		}
	}
	if !e.hasURLACL || e.acl.URLs.AllowAll || e.hasDomainACL {
		return nil
	}
	for _, p := range e.acl.URLs.AllowPrefixes {
		if pu, err := url.Parse(p); err == nil && strings.EqualFold(pu.Hostname(), host) {
			return nil
		}
	}
	for _, re := range e.urlAllowRe {
		if re.MatchString(origin) {
			return nil
		}
	}
	return fmt.Errorf("CONNECT target %q is not permitted by URL ACL", host)
}

// connectOrigin is the URL a CONNECT target is matched as. The port is omitted
// when it is the default for the scheme, so that a pattern anchored on the host
// alone matches the ordinary case.
func connectOrigin(host string, port int) string {
	if port == 443 {
		return fmt.Sprintf("https://%s/", host)
	}
	return fmt.Sprintf("https://%s:%d/", host, port)
}

// urlHostPort is the host of a URL as a CONNECT target names it, for an error
// message that shows what could be denied instead.
func urlHostPort(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	if u.Port() != "" {
		return u.Host
	}
	return u.Hostname() + ":443"
}

// unenforceableHTTPSDenyRule reports whether a URL deny prefix names a path
// that CONNECT cannot see, so that the author is told rather than left with a
// rule that does nothing. A prefix naming only a host is enforceable; one
// naming a path below it is not.
func unenforceableHTTPSDenyRule(prefix string) bool {
	u, err := url.Parse(prefix)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" {
		return false
	}
	return strings.Trim(u.Path, "/") != "" || u.RawQuery != ""
}

func parseHostPort(isConnect bool, targetURL *url.URL, hostPort string) (string, int, error) {
	if isConnect {
		return parseConnectHostPort(targetURL, hostPort)
	}
	return parseURLHostPort(targetURL)
}

func parseConnectHostPort(targetURL *url.URL, hostPort string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		if targetURL == nil || targetURL.Hostname() == "" {
			return "", 0, fmt.Errorf("invalid CONNECT target %q: %w", hostPort, err)
		}
		host = targetURL.Hostname()
		portStr = targetURL.Port()
	}
	if portStr == "" {
		portStr = "443"
	}
	return parseValidatedPort(host, portStr)
}

func parseURLHostPort(targetURL *url.URL) (string, int, error) {
	if targetURL == nil || targetURL.Hostname() == "" {
		return "", 0, errors.New("missing target host in URL")
	}
	portStr := targetURL.Port()
	if portStr == "" {
		if strings.EqualFold(targetURL.Scheme, "https") {
			portStr = "443"
		} else {
			portStr = "80"
		}
	}
	return parseValidatedPort(targetURL.Hostname(), portStr)
}

func parseValidatedPort(host, portStr string) (string, int, error) {
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", portStr)
	}
	return host, port, nil
}

func parsePrefixes(items []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(items))
	for _, s := range items {
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, err
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, err
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

func compileRegexps(patterns []string) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, err
		}
		out = append(out, re)
	}
	return out, nil
}

func matchesAnyPrefix(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func isRestrictedAddr(addr netip.Addr) bool {
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified()
}

func normalizeDomain(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

func matchDomainRule(host, rule string) bool {
	rule = normalizeDomain(rule)
	if rule == "" {
		return false
	}
	if strings.HasPrefix(rule, "*.") {
		suffix := rule[1:] // ".example.com"
		return len(host) > len(suffix) && strings.HasSuffix(host, suffix)
	}
	if strings.HasPrefix(rule, ".") {
		apex := rule[1:]
		return host == apex || strings.HasSuffix(host, rule)
	}
	return host == rule
}

type dialFunc func(ctx context.Context, addrs []netip.Addr, port int) (net.Conn, error)

// Server is a running local HTTP/HTTPS CONNECT proxy enforcing a
// [permissions.NetworkACLConfig].
type Server struct {
	eval     *Evaluator
	listener net.Listener
	server   *http.Server
	port     int
	dial     dialFunc
	wg       sync.WaitGroup

	// mu guards tunnels, which holds the connections of every CONNECT tunnel
	// currently open. http.Server.Shutdown does not wait for or close hijacked
	// connections, so without this Close would return while tunnels were still
	// open and their copy goroutines still blocked in io.Copy, with nothing
	// left that could unblock them.
	mu      sync.Mutex
	closed  bool
	tunnels map[net.Conn]struct{}

	// log is where a refusal is reported, os.Stderr unless SetLog says
	// otherwise. See logRefusal.
	logMu sync.Mutex
	log   io.Writer
}

// SetLog redirects where refusals are reported. A nil writer silences them.
func (s *Server) SetLog(w io.Writer) {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	s.log = w
}

// logRefusal reports a refused request.
//
// The status code alone does not reach the person running the command: a
// refused CONNECT is an error inside the client, which prints its own message
// about a failed tunnel and discards the body this proxy explained itself in.
// curl, for one, reports only "CONNECT tunnel failed, response 403". So the
// reason is written to the proxy's stderr, which is the stderr of the seatbelt
// process the user is watching, rather than being left where only the client
// can see it and does not look.
func (s *Server) logRefusal(method, target string, err error) {
	s.logMu.Lock()
	w := s.log
	s.logMu.Unlock()
	if w == nil {
		return
	}
	fmt.Fprintf(w, "seatbelt: netacl: refused %v %v: %v\n", method, target, err)
}

// newServer builds a server around eval. dial is set here rather than left for
// each handler to default, so that there is one place it comes from and no
// handler has to cope with it being absent.
func newServer(eval *Evaluator) *Server {
	s := &Server{
		eval:    eval,
		dial:    dialFirst,
		tunnels: map[net.Conn]struct{}{},
		log:     os.Stderr,
	}
	s.server = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 30 * time.Second,
	}
	return s
}

// Start starts a proxy server bound to 127.0.0.1 on an ephemeral port.
//
// The listener is on the loopback interface, so nothing off this machine can
// reach it, but it has no credential: any process on the machine may use it.
// That grants a local process nothing it does not already have - an unconfined
// process has unrestricted network access of its own - but it does mean the
// proxy is a convenience for its intended client rather than a boundary around
// it. What confines the client is the profile, which grants outbound TCP to
// this port and nothing else.
func Start(acl permissions.NetworkACLConfig) (*Server, error) {
	eval, err := NewEvaluator(acl, nil)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		return nil, fmt.Errorf("unexpected listener address %T", ln.Addr())
	}
	s := newServer(eval)
	s.listener = ln
	s.port = tcpAddr.Port
	// Refused outright, whatever the ACL says. With ips.allow_private set and
	// the proxy's own port reachable, a client could otherwise point the proxy
	// at itself and have each hop consume a connection and two goroutines.
	s.eval.refuse = []netip.AddrPort{
		netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(tcpAddr.Port)), //nolint:gosec // a listening port is in range
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		_ = s.server.Serve(ln)
	}()
	return s, nil
}

// Port returns the loopback TCP port the proxy is listening on.
func (s *Server) Port() int { return s.port }

// URL returns the HTTP proxy URL (http://127.0.0.1:<port>).
func (s *Server) URL() string { return fmt.Sprintf("http://127.0.0.1:%d", s.port) }

// Close stops accepting, closes every open CONNECT tunnel, and waits for the
// serve loop and all tunnel goroutines to finish. It is safe to call twice.
//
// Closing the tunnels is what makes the wait terminate: their two io.Copy calls
// return only when a connection they hold is closed, and a tunnel left to a
// peer that never closes would hold them forever.
func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	err := s.server.Shutdown(ctx)
	s.mu.Lock()
	s.closed = true
	for c := range s.tunnels {
		_ = c.Close()
	}
	s.tunnels = nil
	s.mu.Unlock()
	s.wg.Wait()
	return err
}

const shutdownTimeout = 2 * time.Second

// trackTunnel registers a tunnel's connections so that Close can close them,
// and counts the tunnel in the group Close waits on. It returns the function
// that undoes both.
//
// It reports false if the server is already closing, in which case the caller
// must not start the tunnel: Close has already taken the closed flag, so it
// would neither close these connections nor wait for them. Registering and
// counting together under the one lock is what makes that check conclusive -
// incrementing the group outside it could race with the Wait inside Close,
// whose counter reaches zero as soon as the serve loop returns.
func (s *Server) trackTunnel(conns ...net.Conn) (func(), bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, false
	}
	for _, c := range conns {
		s.tunnels[c] = struct{}{}
	}
	s.wg.Add(1)
	return func() {
		s.mu.Lock()
		for _, c := range conns {
			delete(s.tunnels, c)
		}
		s.mu.Unlock()
		s.wg.Done()
	}, true
}

// ServeHTTP handles both CONNECT tunnels and plain HTTP proxy requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handleHTTP(w, r)
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	addrs, port, err := s.eval.Authorize(r.Context(), true, r.URL, r.Host)
	if err != nil {
		s.logRefusal(r.Method, r.Host, err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	upstream, err := s.dial(r.Context(), addrs, port)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer upstream.Close()

	// Hijacked before the response is written, and the status line written to
	// the connection directly. Writing it through the ResponseWriter first
	// works, but it leaves net/http to compose the response - which adds a Date
	// header and makes the handshake depend on net/http flushing what was
	// buffered when the connection is taken away.
	clientConn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	untrack, ok := s.trackTunnel(clientConn, upstream)
	if !ok {
		return
	}
	defer untrack()

	// Whatever the client pipelined after the CONNECT line is already in the
	// server's read buffer and has to be handed over before the raw copy
	// starts, or a client that sent its first TLS record eagerly would lose it.
	if buf.Reader.Buffered() > 0 {
		if _, err := io.CopyN(upstream, buf.Reader, int64(buf.Reader.Buffered())); err != nil {
			return
		}
	}

	// Both directions are joined here before returning, so the deferred
	// untrack - and with it the Done that releases Close - runs only once
	// neither goroutine is left.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, clientConn)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upstream)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	addrs, port, err := s.eval.Authorize(r.Context(), false, r.URL, r.Host)
	if err != nil {
		s.logRefusal(r.Method, r.URL.Redacted(), err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	stripHopByHopHeaders(outReq.Header)

	tr := &http.Transport{
		// The address is ignored: the only destinations this transport may
		// reach are the ones Authorize validated, and re-resolving the name
		// here would be a second lookup that could answer differently.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return s.dial(ctx, addrs, port)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()

	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	stripHopByHopHeaders(resp.Header)
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func dialFirst(ctx context.Context, addrs []netip.Addr, port int) (net.Conn, error) {
	var d net.Dialer
	var errs []error
	for _, a := range addrs {
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), strconv.Itoa(port)))
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"TE",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

func stripHopByHopHeaders(h http.Header) {
	for _, k := range hopByHopHeaders {
		h.Del(k)
	}
}
