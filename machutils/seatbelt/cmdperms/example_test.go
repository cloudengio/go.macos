// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package cmdperms_test

import (
	"context"
	"fmt"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt/cmdperms"
	"cloudeng.io/macos/machutils/seatbelt/sbpl"
)

// Example shows the whole path from a configuration to an SBPL policy: compile
// the configuration against this registry, decide on a command line, then
// render each permission the decision carries.
//
// Grants are emitted before exclusions because SBPL is last-match-wins: an
// exclusion rendered first would be overridden by the grant that followed it.
func Example() {
	const spec = `
actions:
  allow:
    - name: read-the-project
      match: '^/bin/cat'
      permissions:
        - "exec_file('/bin/cat')"
        - "read_fs('/private/tmp/project')"
        - "!read_file('/private/tmp/project/.env')"
        - "process('runtime', 'stdio')"
`
	ctx := context.Background()
	cfg, err := permissions.ParseYAML([]byte(spec))
	if err != nil {
		panic(err)
	}
	// This registry and the permissions package's own satisfy the essential
	// vocabulary between them, which Compile requires.
	pol, err := cfg.Compile(ctx, permissions.DefaultRegistry(), cmdperms.Registry())
	if err != nil {
		panic(err)
	}
	dec, err := pol.CheckAction(ctx, []string{"/bin/cat", "notes.txt"}, nil)
	if err != nil || !dec.Allowed {
		panic(fmt.Sprintf("%v: %v", err, dec.Reason))
	}

	var fragments []string
	for _, p := range permissions.AllowOf[cmdperms.Fragment](dec) {
		rules, err := p.Allow()
		if err != nil {
			panic(err)
		}
		fragments = append(fragments, rules)
	}
	for _, p := range permissions.DenyOf[cmdperms.Fragment](dec) {
		rules, err := p.Deny()
		if err != nil {
			panic(err)
		}
		fragments = append(fragments, rules)
	}

	loader, err := sbpl.Loader("/bin/cat")
	if err != nil {
		panic(err)
	}
	policy, err := sbpl.Compose(loader, fragments...)
	if err != nil {
		panic(err)
	}
	// Compose adds the preamble; the fragments carry rules only.
	fmt.Println(policy[:len(sbpl.Preamble)-1])
	// Output:
	// (version 1)
	// (deny default)
}

// ExampleErrCannotEnforce shows what happens to a rule SBPL cannot carry. The
// configuration is refused when it is compiled rather than enforced as
// something narrower, because a rule quietly narrowed confines less than it
// says.
func ExampleErrCannotEnforce() {
	const spec = `
actions:
  allow:
    - name: fetch
      match: '^curl'
      permissions:
        - "net_connect('api.example.com:443')"
`
	cfg, err := permissions.ParseYAML([]byte(spec))
	if err != nil {
		panic(err)
	}
	_, err = cfg.Compile(context.Background(),
		permissions.DefaultRegistry(), cmdperms.Registry())
	fmt.Println(err)
	// Output:
	// action[0] (fetch): "net_connect('api.example.com:443')": net_connect: permission cannot be enforced by an SBPL profile: api.example.com:443: a profile can confine egress to this host only
}
