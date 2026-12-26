// SPDX-License-Identifier: AGPL-3.0-only

package sshx

import (
	"errors"

	"golang.org/x/crypto/ssh"

	"cooperpear/internal/gateway/fsutil"
)

// LoadKey reads the gateway's private key. Its errors never include what the
// file holds.
func LoadKey(path string) (ssh.Signer, error) {
	data, err := fsutil.ReadSecret(path, "SSH key")
	if err != nil {
		return nil, err
	}
	return ParseKey(data)
}

// ParseKey reads a private key from memory, then clears it. Its error never
// includes what the key holds.
func ParseKey(data []byte) (ssh.Signer, error) {
	defer clear(data)
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return nil, errors.New("the SSH key could not be read: it must be an OpenSSH private key with no passphrase")
	}
	return signer, nil
}
