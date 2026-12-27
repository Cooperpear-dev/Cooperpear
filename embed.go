// SPDX-License-Identifier: AGPL-3.0-only

// Package cooperpear holds the download script, so an installed program checks
// an update with the script it came with, not with one it has just fetched.
package cooperpear

import (
	_ "embed"

	"cooperpear/internal/lf"
)

// InstallScript downloads a release and checks its signature.
//
//go:embed install.sh
var InstallScript string

// GuardKeys are the public keys that may sign the list of guards on our own
// site: the one in use, and a spare.
//
//go:embed release/guard-keys.txt
var GuardKeys string

func init() { lf.Fix(&InstallScript, &GuardKeys) }
