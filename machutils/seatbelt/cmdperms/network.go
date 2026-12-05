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

// Args validates and records the outbound network targets.
func (p *netPermission) Args(args ...string) error {
	if err := requireArgs(permissions.FuncNetConnect, args); err != nil {
		return err
	}
	p.targets = make([]permissions.NetTarget, 0, len(args))
	p.endpoints = make([]string, 0, len(args))
	for _, s := range args {
		t, err := permissions.ParseNetTarget(s)
		if err != nil {
			return fmt.Errorf("%v: %w", permissions.FuncNetConnect, err)
		}
		switch {
		case !t.IsLoopback():
			return fmt.Errorf("%v: %w: %v: a profile can confine egress to this host only",
				permissions.FuncNetConnect, ErrCannotEnforce, t)
		case t.Network == permissions.NetUDP:
			return fmt.Errorf("%v: %w: %v: a profile can confine TCP only",
				permissions.FuncNetConnect, ErrCannotEnforce, t)
		case t.AnyPort():
			return fmt.Errorf("%v: %w: %v: a profile names the ports it permits",
				permissions.FuncNetConnect, ErrCannotEnforce, t)
		}
		endpoint := fmt.Sprintf("localhost:%d", t.Port)
		// Rendered once here so that an endpoint the sbpl package will not
		// accept is a configuration error rather than a failure to render the
		// policy later.
		if _, err := sbpl.NetworkOutboundTCP(endpoint); err != nil {
			return fmt.Errorf("%v: %w", permissions.FuncNetConnect, err)
		}
		p.targets = append(p.targets, t)
		p.endpoints = append(p.endpoints, endpoint)
	}
	return nil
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

// newNetConnect constructs a netPermission whose Args validates that only
// outbound TCP to named ports on the loopback interface is requested.
func newNetConnect(_ context.Context, _ ...any) (*netPermission, error) {
	return &netPermission{}, nil
}
