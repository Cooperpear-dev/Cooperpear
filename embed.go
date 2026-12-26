// SPDX-License-Identifier: AGPL-3.0-only

// Package cooperpear holds the download script, so an installed program checks
// an update with the script it came with, not with one it has just fetched.
package cooperpear

import _ "embed"

// InstallScript downloads a release and checks its signature.
//
//go:embed install.sh
var InstallScript string
