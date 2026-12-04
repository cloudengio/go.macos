// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"cloudeng.io/cmdutil/cmdconfig"
	"cloudeng.io/cmdutil/cmdjson"
	"cloudeng.io/cmdutil/cmdyaml"
	"cloudeng.io/cmdutil/permissions"
)

// appDir is this command's directory within the user's configuration
// directories, which is what [cmdconfig.SearchPath] is given.
const appDir = "seatbelt"

// defaultConfigFile is looked for on the search path when --config names
// nothing. Being a default it is optional: not finding it is a miss rather
// than an error, and --config replaces it rather than adding to it.
const defaultConfigFile = "config.yaml"

// searchPath is where a configuration file named without a directory is
// looked for. The current directory is included, unlike
// [cmdconfig.SearchPathUserDirs], because a policy that governs work in a
// directory belongs with it: a checkout can carry the configuration its own
// commands are to be run under.
func searchPath() string {
	return cmdconfig.SearchPath(appDir)
}

// locate resolves the configuration files the flag holds, or the default if it
// holds none.
//
// A file named on the command line must exist, because a policy the user asked
// for and did not get is not something to proceed past. The default may be
// absent, which is reported here rather than left to produce a confusing
// parse: a command with no configuration at all permits nothing, and saying so
// is more use than a policy that refuses everything.
func locate(files *cmdconfig.FilesFlag) (*cmdconfig.Located, error) {
	path := searchPath()
	// FirstOnly is deliberately not set: naming several files reads all of
	// them, in order, so that a later one can add to an earlier one. It would
	// apply to explicitly named files as readily as to the default and so
	// would silently drop all but the first.
	//
	// The default needs no such restriction. One name yields at most one file
	// however many directories are searched, because LocateFilePath returns
	// the first match on the path.
	loc, err := files.Locate(cmdconfig.Spec{Path: path})
	if err != nil {
		return nil, err
	}
	if len(loc.YAML) == 0 && len(loc.JSON) == 0 {
		return nil, fmt.Errorf("no configuration file: looked for %v on %v, and --config named none",
			defaultConfigFile, path)
	}
	return loc, nil
}

// parse reads the located configuration files. JSON and YAML are told apart by
// suffix, which is what cmdconfig did when it located them.
//
// Values of the form ${NAME} are expanded as they are read, which is how a
// policy names something known only at launch time: the port a proxy was
// given, or the directory a task was told to work in. They are expanded from
// the process environment and from any .env file --config named, so that a
// policy can be parameterised without the values being in the policy.
func parse(ctx context.Context, loc *cmdconfig.Located) (*permissions.Config, error) {
	expand, err := loc.ExpandMapping()
	if err != nil {
		return nil, err
	}
	switch {
	case len(loc.JSON) > 0 && len(loc.YAML) > 0:
		return nil, errors.New("name either JSON or YAML configuration files, not both")
	case len(loc.JSON) > 0:
		return permissions.ParseJSONFiles(ctx, loc.JSON, cmdjson.WithExpandMapping(expand))
	default:
		return permissions.ParseYAMLFiles(ctx, loc.YAML, cmdyaml.WithExpandMapping(expand))
	}
}

// configFiles returns the files that were read, as absolute paths, for a
// rewritten command line to name.
//
// The hook rewrites a command to run under this binary again, in a process
// whose working directory it cannot see, so the files have to be named
// absolutely: a relative name - which is what the search path yields for a
// file found in the current directory - would be searched for a second time
// and could be found somewhere else or not at all.
func configFiles(loc *cmdconfig.Located) ([]string, error) {
	located := append(append([]string{}, loc.YAML...), loc.JSON...)
	files := make([]string, 0, len(located))
	for _, f := range located {
		abs, err := filepath.Abs(f)
		if err != nil {
			return nil, err
		}
		files = append(files, abs)
	}
	return files, nil
}
