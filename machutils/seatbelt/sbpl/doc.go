// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Package sbpl constructs and composes macOS Sandbox Profile Language (SBPL)
// fragments into complete policies.
//
// It deals purely with SBPL text and has no dependency on kernel sandbox
// application or higher-level policy configuration models.
//
// # Fragments and Composition
//
// Every fragment generator in this package returns SBPL rules only, without a
// `(version 1)` or `(deny default)` header. [Compose] prepends that preamble
// once, emits the loader fragment first, and appends any additional fragments
// in the order supplied. Because SBPL evaluates rules last-match-wins, callers
// should pass grants before exclusions (`DenyRead`, `DenyWrite`, `DenyExec`).
//
// To prevent one fragment from corrupting or revoking earlier ones, [Compose]
// validates every input for NUL bytes, balanced S-expressions (respecting
// comments, quoted strings, and regex literals), and forbidden preamble forms
// (`(version ...)`, `(deny default)`, `(allow default)`).
//
// Static and templated fragments such as [Loader], [Stdio], and
// [ProcessRuntime] are stored as plain `.txt` files and embedded via [embed.FS]
// so the SBPL rules themselves remain easy to read and review.
package sbpl
