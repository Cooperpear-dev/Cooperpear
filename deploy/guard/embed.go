// SPDX-License-Identifier: AGPL-3.0-only

// Package deploy holds the system files the guard's installer writes.
package deploy

import (
	_ "embed"

	"cooperpear/internal/lf"
)

// The files, as they go on the server.
var (
	//go:embed cooperpear-audit.socket
	AuditSocket string
	//go:embed cooperpear-audit@.service
	AuditService string
	//go:embed sshd-cooperpear.conf
	SSHD string
	//go:embed user-slice.conf
	UserSlice string
	//go:embed cooperpear-update.service
	UpdateService string
	//go:embed cooperpear-update.timer
	UpdateTimer string
)

func init() { lf.Fix(&AuditSocket, &AuditService, &SSHD, &UserSlice, &UpdateService, &UpdateTimer) }
