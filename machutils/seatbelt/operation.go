// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package seatbelt

// Operation names a seatbelt operation, as it is spelled in a profile, for use
// with Check. The set below is not the whole of SBPL's vocabulary, just the
// operations worth asking about from here; Check will pass any name through to
// the kernel.
type Operation string

// Operations that can be checked against a path.
const (
	OpFileReadData    Operation = "file-read-data"
	OpFileReadMeta    Operation = "file-read-metadata"
	OpFileWriteData   Operation = "file-write-data"
	OpFileWriteCreate Operation = "file-write-create"
	OpFileWriteUnlink Operation = "file-write-unlink"
)

// Operations that are checked without a path.
const (
	OpNetworkOutbound Operation = "network-outbound"
	OpProcessFork     Operation = "process-fork"
	OpSysctlRead      Operation = "sysctl-read"
)
