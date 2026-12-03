// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package policy_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"

	"cloudeng.io/cmdutil/cmdyaml"
	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt"
	"cloudeng.io/macos/machutils/seatbelt/policy"
)

// Example shows a complete configuration taken through to the profile a
// command would run under: the action is matched, the permissions it grants
// become a profile, and the paths it withholds stay withheld even though the
// baseline granted them.
//
// The port illustrates the case a pattern-matching permission model cannot
// express at all. A process confined to a local proxy has to be given the one
// port the proxy is listening on, and that is not known until it is started,
// so the configuration names it and the value is supplied when the
// configuration is parsed.
func Example() {
	const spec = `
permissions:
  # Written once and used by every action, so that an action cannot be the
  # place where a credential directory becomes readable.
  no-secrets:
    - '!read_fs("/private/tmp/project/.secrets")'
    - '!read_file("/private/tmp/project/.env")'

actions:
  deny:
    - name: no-push
      match: '^git\s+push\b'
  allow:
    - name: go-test
      match: '^go\s+test\b'
      permissions:
        - use('no-secrets')
        - env_allow('^PATH$', '^HOME$')
        - exec_file('/bin/sh', '/usr/bin/true')
        - write_fs('/private/tmp/project/out')
        - net_connect('127.0.0.1:${PROXY_PORT}')
        - signal('process-group')
        - process('fork', 'stdio')
`
	ctx := context.Background()
	// WithBaseline is what a dynamically linked binary needs in order to start
	// at all. It reads the whole filesystem, which is why the exclusions above
	// are the part doing the work.
	// Parsing belongs to the permissions package, expansion included: the
	// ${PROXY_PORT} above is how a policy names something known only at launch
	// time.
	cfg, err := permissions.ParseYAML([]byte(spec), cmdyaml.WithExpandMapping(
		func(k string) string {
			if k == "PROXY_PORT" {
				return "9050"
			}
			return ""
		}))
	if err != nil {
		log.Fatal(err)
	}
	pol, err := policy.Compile(ctx, cfg, policy.WithBaseline())
	if err != nil {
		log.Fatal(err)
	}

	hostEnv := []string{"PATH=/usr/bin", "HOME=/private/tmp/home", "AWS_SECRET_ACCESS_KEY=secret"}
	// The form an agent harness supplies: matched as the line was written,
	// which is what the action patterns above are written against, and run
	// through a shell the caller names. The package has no constructor for
	// this, because which shell runs a line changes what the line does and so
	// what access it needs.
	inv := policy.Invocation{
		Match: []string{"go test ./..."},
		Argv:  []string{"/bin/sh", "-c", "go test ./..."},
		Env:   hostEnv,
	}
	dec, err := pol.Decide(ctx, inv)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("action:", dec.Action)
	fmt.Println("argv:", dec.Argv)
	// The same configuration decides the environment the command gets, so the
	// credential in the host environment does not reach it either.
	fmt.Println("env:", dec.Env)
	fmt.Println("granted:", strings.Join(dec.Granted, " "))
	fmt.Println("withheld:", strings.Join(dec.Withheld, " "))

	sbpl, err := dec.SBPL()
	if err != nil {
		log.Fatal(err)
	}
	for _, line := range strings.Split(sbpl, "\n") {
		if strings.HasPrefix(line, "(deny ") && line != "(deny default)" {
			fmt.Println(line)
		}
		if strings.Contains(line, "network-outbound") {
			fmt.Println(line)
		}
	}

	// A command line matched by a deny rule is refused before any profile is
	// considered, and so is one no action matches at all. Decide reports both
	// as ErrNotAllowed rather than returning a profile.
	for _, line := range []string{"git push origin", "curl https://example.com"} {
		_, err := pol.Decide(ctx, policy.Invocation{
			Match: []string{line},
			Argv:  []string{"/bin/sh", "-c", line},
			Env:   hostEnv,
		})
		fmt.Println(errors.Is(err, policy.ErrNotAllowed), err)
	}

	// Output:
	// action: go-test
	// argv: [/bin/sh -c go test ./...]
	// env: [HOME=/private/tmp/home PATH=/usr/bin]
	// granted: exec_file('/bin/sh', '/usr/bin/true') write_fs('/private/tmp/project/out') net_connect('127.0.0.1:9050') signal('process-group') process('fork', 'stdio')
	// withheld: read_fs('/private/tmp/project/.secrets') read_file('/private/tmp/project/.env')
	// (allow network-outbound (remote tcp "localhost:9050"))
	// (deny file-read* file-map-executable (literal "/private/tmp/project/.env") (subpath "/private/tmp/project/.secrets"))
	// true the action is not allowed: git push origin: denied by action "no-push"
	// true the action is not allowed: curl https://example.com: no matching allow action
}

// ExampleCompose_bound shows a bound limiting what a configuration can grant.
// It matters because actions are selected by matching a command line, and a
// command line can be written more ways than a pattern anticipates: a bound is
// the part of the policy that does not depend on the match being right.
func ExampleCompose_bound() {
	const spec = `
actions:
  allow:
    - name: generous
      match: '^build\b'
      permissions:
        - write_fs('/')
        - exec_fs('/')
`
	ctx := context.Background()
	cfg, err := permissions.ParseYAML([]byte(spec))
	if err != nil {
		log.Fatal(err)
	}
	pol, err := cfg.Compile(ctx, permissions.DefaultRegistry(), policy.Registry())
	if err != nil {
		log.Fatal(err)
	}
	dec, err := pol.CheckAction(ctx, []string{"build"}, nil)
	if err != nil {
		log.Fatal(err)
	}

	bound := seatbelt.Baseline()
	bound.Write = seatbelt.Access{Allow: seatbelt.Subtree("/private/tmp/project")}
	bound.Exec = seatbelt.Access{Allow: seatbelt.Subtree("/usr/bin", "/bin")}

	profile, err := policy.Compose(seatbelt.Baseline(), dec, bound)
	if err != nil {
		log.Fatal(err)
	}
	for _, p := range profile.Write.Allow {
		fmt.Println("write:", p.Path)
	}
	for _, p := range profile.Exec.Allow {
		fmt.Println("exec:", p.Path)
	}

	// Output:
	// write: /private/tmp/project
	// exec: /bin
	// exec: /usr/bin
}

// ExampleProfile_withheld shows what happens when a configuration withholds
// something a profile cannot express. Refusing is the point: a configuration
// that states a restriction and a profile that does not carry it is the one
// outcome worth failing on.
func ExampleProfile_withheld() {
	const spec = `
actions:
  allow:
    - match: '^build\b'
      permissions:
        - '!mach_lookup("com.apple.lsd.mapdb")'
`
	ctx := context.Background()
	cfg, err := permissions.ParseYAML([]byte(spec))
	if err != nil {
		log.Fatal(err)
	}
	pol, err := cfg.Compile(ctx, permissions.DefaultRegistry(), policy.Registry())
	if err != nil {
		log.Fatal(err)
	}
	dec, err := pol.CheckAction(ctx, []string{"build"}, nil)
	if err != nil {
		log.Fatal(err)
	}
	_, err = policy.Profile(dec)
	fmt.Println(err)

	// Output:
	// permission cannot be withheld by a seatbelt profile: mach_lookup('com.apple.lsd.mapdb')
}
