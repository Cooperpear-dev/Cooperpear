// SPDX-License-Identifier: AGPL-3.0-only

// Package deploy holds the system files the gateway's installer writes.
package deploy

import (
	_ "embed"

	"cooperpear/internal/lf"
)

// The files, as they go on the server.
var (
	//go:embed cooperpear-gateway.service
	Service string
	//go:embed logrotate.conf
	Logrotate string
)

func init() { lf.Fix(&Service, &Logrotate) }
