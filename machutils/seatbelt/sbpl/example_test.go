// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package sbpl_test

import (
	"fmt"
	"log"
	"strings"

	"cloudeng.io/macos/machutils/seatbelt/sbpl"
)

func ExampleCompose() {
	loader, err := sbpl.Loader("/bin/sh")
	if err != nil {
		log.Fatal(err)
	}
	inv, err := sbpl.Invocations(true, "/bin/bash")
	if err != nil {
		log.Fatal(err)
	}
	sig, err := sbpl.Signals(sbpl.SignalProcessGroup)
	if err != nil {
		log.Fatal(err)
	}
	write, err := sbpl.AllowWrite(sbpl.Subtree("/private/tmp/out")...)
	if err != nil {
		log.Fatal(err)
	}
	deny, err := sbpl.DenyRead(sbpl.Literal("/private/tmp/out/.env")...)
	if err != nil {
		log.Fatal(err)
	}

	policy, err := sbpl.Compose(loader, inv, sig, write, deny)
	if err != nil {
		log.Fatal(err)
	}
	for _, line := range strings.Split(policy, "\n") {
		if strings.HasPrefix(line, "(version") ||
			strings.HasPrefix(line, "(deny") ||
			strings.HasPrefix(line, "(allow process-") ||
			strings.HasPrefix(line, "(allow signal (target pgrp)") ||
			strings.HasPrefix(line, "(allow file-write*") {
			fmt.Println(line)
		}
	}

	// Output:
	// (version 1)
	// (deny default)
	// (allow process-exec
	// (allow process-info-pidinfo
	// (allow process-info-setcontrol
	// (allow process-fork)
	// (allow process-exec (literal "/bin/bash"))
	// (allow signal (target pgrp))
	// (allow file-write* (subpath "/private/tmp/out"))
	// (deny file-read* file-map-executable (literal "/private/tmp/out/.env"))
}
