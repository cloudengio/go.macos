// Copyright 2025 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package plugin

import "cloudeng.io/macos/keychain"

// Op names the operation that a request asks of the plugin. It is carried
// explicitly rather than inferred from the presence of the fields that each
// operation needs: those fields cross the wire through encoding/json/v2,
// whose omitempty and omitzero omit a struct that is entirely zero, so an
// operation inferred from such a field would silently become a different
// operation whenever all of its parameters happened to be empty.
type Op string

const (
	// OpAccess reads or writes the contents of the item named by the
	// request's keyname, as determined by Request.Write. It is the zero
	// value, so a request that names no operation, including one from a
	// client that predates Op, asks for this.
	OpAccess Op = ""

	// OpQuery searches for the items whose attributes match a filter and
	// returns those attributes.
	OpQuery Op = "query"

	// OpSetProperties changes the attributes of the item named by the
	// request's keyname.
	OpSetProperties Op = "set-properties"
)

// Config represents the configuration for a keychain plugin. It is also
// used as the PluginSpecific field in plugin requests and responses.
type Config struct {
	Binary               string                 `yaml:"plugin_binary" doc:"plugin binary to use, if not specified it defaults to DefaultPluginBinary, the binary must be present in the PATH or the specified app bundle or be an absolute path" json:"-"`
	KeychainBundle       string                 `yaml:"keychain_app_bundle" doc:"app bundle that contains the plugin binary, if specified it takes precedence over Binary for locating the plugin binary, it defaults to DefaultPluginAppBundlePath" json:"-"`
	KeychainPluginBundle string                 `yaml:"keychain_plugin_bundle" doc:"app bundle that contains the plugin binary, if specified it takes precedence over Binary for locating the plugin binary, it defaults to DefaultKeyChainPluginBundlePath" json:"-"`
	Type                 keychain.Type          `yaml:"keychain_type" doc:"the type of keychain to use, currently supported types are: file, data-protection and icloud" json:"type"`
	WriteType            keychain.Type          `yaml:"keychain_write_type" doc:"the type of keychain to use for writing, currently supported types are: file, data-protection and icloud, this is needed because the 'all' type is not valid for writing" json:"write_type"`
	Account              string                 `yaml:"account" doc:"account that the keychain item belongs to" json:"account"`
	UpdateInPlace        bool                   `yaml:"update_in_place" doc:"set to true to update existing item in place" json:"update_in_place,omitempty"`
	Accessibility        keychain.Accessibility `yaml:"accessibility,omitempty" doc:"optional accessibility level for the keychain item" json:"accessibility,omitempty"`
	OnlyUsePlugin        bool                   `yaml:"only_use_plugin" doc:"require the keychain plugin; if false and no plugin binary is found the keychain is accessed directly, in-process" json:"-"`

	// Op is the operation requested of the plugin; its zero value reads or
	// writes an item's contents. It is set by Query and SetProperties and
	// acted on by Server.HandleRequest. Op and the two fields below are not
	// part of the configuration read from a yaml file.
	Op Op `yaml:"-" json:"op,omitzero"`

	// QueryFilter is the filter for OpQuery. Its zero value matches every
	// item, which is why Op, rather than this field's presence, is what
	// selects the operation.
	QueryFilter keychain.FilterSpec `yaml:"-" json:"query_filter,omitzero"`

	// Properties are the attributes to be changed by OpSetProperties. Its
	// zero value changes nothing, which SetProperties refuses.
	Properties keychain.Properties `yaml:"-" json:"properties,omitzero"`

	// Direct requires that the keychain be accessed in-process, ie. that no
	// plugin be run even when one can be found. It is not part of the
	// configuration read from a yaml file.
	Direct bool `yaml:"-" json:"-"`
}
