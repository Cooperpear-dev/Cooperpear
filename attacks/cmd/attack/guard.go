// SPDX-License-Identifier: AGPL-3.0-only

package main

// guardAttacks assume the worst case: the attacker holds the gateway's key and
// address, and can send the guard anything.
func guardAttacks() []Attack {
	var all []Attack
	all = append(all, hackedAttacks()...)
	all = append(all, requestAttacks()...)
	all = append(all, pathAttacks()...)
	all = append(all, outputAttacks()...)
	all = append(all, allowlistAttacks()...)
	all = append(all, sshAttacks()...)
	all = append(all, shellAttacks()...)
	all = append(all, limitAttacks()...)
	return all
}
