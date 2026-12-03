// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package cmdperms

import (
	"context"
	"fmt"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt/sbpl"
)

// netPermission is the compiled form of net_connect, the essential outbound
// network function.
//
// What SBPL can enforce is far narrower than what the function can say, and
// the difference is refused when the configuration is compiled rather than
// narrowed silently. The host part of an SBPL network address can only be
// written as * or localhost - a numeric address is rejected by the compiler
// with "host must be * or localhost in network address" - and there are no
// port ranges. So a profile confines egress to named TCP ports on this host
// and nothing else, which is what confining a command to a local proxy needs
// and is the whole of what it can do. A target naming another host, UDP or
// every port is rejected by newNetConnect.
//
// One consequence belongs in any threat model built on this: localhost is not
// the loopback interface. It was measured to cover every address assigned to
// the host, the machine's own LAN address included, while still refusing other
// hosts and other ports.
type netPermission struct {
	targets   []permissions.NetTarget
	endpoints []string
}

// Kind returns [permissions.KindNetConnect].
func (*netPermission) Kind() string { return permissions.KindNetConnect }

// String renders the permission as the expression it was written as.
func (p *netPermission) String() string {
	args := make([]string, len(p.targets))
	for i, t := range p.targets {
		args[i] = t.String()
	}
	return expr(permissions.FuncNetConnect, args)
}

// Match reports whether req is a connection to a loopback host on a permitted
// TCP port.
//
// It answers for loopback spellings rather than for the targets as written: a
// port is granted as (remote tcp "localhost:PORT"), so a target written as
// 127.0.0.1 covers a connection to localhost or ::1 on the same port and vice
// versa. Note that in SBPL "localhost:PORT" was also measured to cover other
// addresses assigned to this host (such as LAN interfaces), whereas Match
// checks IsLoopback() because interface addresses are not enumerated here.
func (p *netPermission) Match(_ context.Context, req permissions.Request) (bool, string, error) {
	r, ok := req.(permissions.NetRequest)
	if !ok {
		return false, "", nil
	}
	if r.Network != "" && r.Network != permissions.NetTCP {
		return false, "", nil
	}
	if !(permissions.NetTarget{Host: r.Host}).IsLoopback() {
		return false, "", nil
	}
	for _, t := range p.targets {
		if t.Port == r.Port {
			return true, p.String(), nil
		}
	}
	return false, "", nil
}

// Allow renders the outbound rules.
func (p *netPermission) Allow() (string, error) {
	return sbpl.NetworkOutboundTCP(p.endpoints...)
}

// Deny reports that outbound access cannot be withheld. The dimension is
// an allow-list of ports with nothing to subtract from: there is no way to
// write "every port but this one", because no rule grants every port in the
// first place.
func (p *netPermission) Deny() (string, error) {
	return "", fmt.Errorf("%w: %v", ErrCannotWithhold, p)
}

// newNetConnect compiles net_connect, accepting only what SBPL can carry:
// outbound TCP to a named port on the loopback interface.
//
// Rejecting the rest is the point. A target this cannot enforce has no reading
// that is safe to assume - narrowing it would confine less than the
// configuration says, widening it would grant more - so it is an error in the
// configuration, named as such when the configuration is compiled.
func newNetConnect(_ context.Context, args ...any) (*netPermission, error) {
	raw, err := stringArgs(permissions.FuncNetConnect, args)
	if err != nil {
		return nil, err
	}
	p := &netPermission{
		targets:   make([]permissions.NetTarget, 0, len(raw)),
		endpoints: make([]string, 0, len(raw)),
	}
	for _, s := range raw {
		t, err := permissions.ParseNetTarget(s)
		if err != nil {
			return nil, fmt.Errorf("%v: %w", permissions.FuncNetConnect, err)
		}
		switch {
		case !t.IsLoopback():
			return nil, fmt.Errorf("%v: %w: %v: a profile can confine egress to this host only",
				permissions.FuncNetConnect, ErrCannotEnforce, t)
		case t.Network == permissions.NetUDP:
			return nil, fmt.Errorf("%v: %w: %v: a profile can confine TCP only",
				permissions.FuncNetConnect, ErrCannotEnforce, t)
		case t.AnyPort():
			return nil, fmt.Errorf("%v: %w: %v: a profile names the ports it permits",
				permissions.FuncNetConnect, ErrCannotEnforce, t)
		}
		endpoint := fmt.Sprintf("localhost:%d", t.Port)
		// Rendered once here so that an endpoint the sbpl package will not
		// accept is a configuration error rather than a failure to render the
		// policy later.
		if _, err := sbpl.NetworkOutboundTCP(endpoint); err != nil {
			return nil, fmt.Errorf("%v: %w", permissions.FuncNetConnect, err)
		}
		p.targets = append(p.targets, t)
		p.endpoints = append(p.endpoints, endpoint)
	}
	return p, nil
}
