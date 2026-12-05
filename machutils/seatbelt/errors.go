// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package seatbelt

import "errors"

// ErrEnvNotFromPolicy is returned by [Matcher.Run] for a command whose Env the
// caller has already set. The environment a command is given is part of what
// the configuration decided, so Run takes it from the decision; replacing a
// caller's Env silently would discard whatever they meant by setting it, and
// using theirs would discard half of what the configuration said.
var ErrEnvNotFromPolicy = errors.New("the command's environment comes from the policy: leave Cmd.Env unset")
