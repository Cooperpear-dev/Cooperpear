// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"cooperpear/internal/gateway/targets"
	"cooperpear/internal/gateway/updates"
)

// guardVersions remembers the version each guard last gave, so a notice can go
// with a reply without asking the server again.
type guardVersions struct {
	mu   sync.Mutex
	seen map[string]guardVersion
}

type guardVersion struct{ hostKey, version string }

func (v *guardVersions) learn(s *targets.Server, version string) {
	if len(version) > 64 {
		version = "" // No real version is this long.
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.seen == nil {
		v.seen = map[string]guardVersion{}
	}
	v.seen[s.Name] = guardVersion{s.HostKey, version}
}

func (v *guardVersions) of(s *targets.Server) (string, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	got, ok := v.seen[s.Name]
	return got.version, ok && got.hostKey == s.HostKey
}

// GuardNotice says whether a server's guard needs an update. It returns nil if
// it does not, or if the guard has not given its version yet.
func (g *Gateway) GuardNotice(s *targets.Server) *updates.Notice {
	v, ok := g.guards.of(s)
	if !ok {
		return nil
	}
	return g.Updates.Guard(s.Name, v)
}

func noticeText(n *updates.Notice) string { return "Update notice from CooperPear: " + n.String() }

// addNotices puts a notice for each server that needs one before the rest of
// the reply, outside the part that came from a server.
func (g *Gateway) addNotices(r *mcp.CallToolResult, names ...string) {
	// A card can't carry text. The notice goes with the reply after it.
	if g.Updates == nil || r.RequestState != "" {
		return
	}
	var notices []mcp.Content
	for _, name := range names {
		s, err := g.Servers.Find(name)
		if err != nil {
			continue
		}
		if n := g.GuardNotice(s); n != nil {
			notices = append(notices, text(noticeText(n)))
		}
	}
	r.Content = append(notices, r.Content...)
}
