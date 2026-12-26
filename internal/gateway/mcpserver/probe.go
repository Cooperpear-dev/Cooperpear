// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"cooperpear/internal/gateway/sshx"
	"cooperpear/internal/gateway/targets"
	"cooperpear/internal/protocol"
)

// heartbeatActor is the name in the target's audit log. It has no @, so it
// can't be mistaken for a person.
const heartbeatActor = "cooperpear-heartbeat"

var unitRE = regexp.MustCompile(`^[A-Za-z0-9:_.@-]{1,100}$`)

const (
	maxServicesNamed = 5
	servicesDown     = "it answers, but these services are not running: "
	websiteDown      = "it answers, but its web address "
	websiteTimeout   = 10 * time.Second
)

// ProbeFixable says whether Claude could work on a problem that Probe found. It
// can only do that on a server that still answers it.
func ProbeFixable(problem string) bool {
	return strings.HasPrefix(problem, servicesDown) || strings.HasPrefix(problem, websiteDown)
}

// Probe asks a server for its status, for the heartbeat. It says what is wrong,
// or "" if nothing is. ok is false if the gateway was locked or the server was
// revoked, removed or changed in the meantime.
//
// The text goes in an email, so it holds nothing the server can choose freely.
func (g *Gateway) Probe(ctx context.Context, s *targets.Server) (problem string, ok bool) {
	allowed := func() bool { return g.closed() == nil && g.Servers.StillAllowed(s) }
	if !allowed() {
		return "", false
	}
	outer := ctx
	ctx, stop := g.watch(ctx, s, nil)
	defer stop()
	reply, err := g.send(ctx, s, protocol.Request{V: protocol.Version, ID: newID(), Actor: heartbeatActor, Op: protocol.OpStatus})
	// An ended parent is a shutdown. A timeout is a real result.
	if !allowed() || errors.Is(outer.Err(), context.Canceled) {
		return "", false
	}
	if err != nil {
		return probeFailure(err), true
	}
	services, website := serviceProblem(reply.Status.Services), ""
	if address := g.Websites[s.Name]; address != "" {
		website = websiteProblem(ctx, address)
		if !allowed() || errors.Is(outer.Err(), context.Canceled) {
			return "", false
		}
	}
	switch {
	case website == "":
		return services, true
	case services == "":
		return websiteDown + website, true
	}
	return services + ". Its web address " + website, true
}

func probeFailure(err error) string {
	var e *sshx.Error
	if errors.As(err, &e) {
		switch e.Code {
		case sshx.CodeUnreachable:
			return "it can't be reached"
		case sshx.CodeHostKeyChanged:
			return "its host key has changed, so the gateway blocks it. Check it before you trust it again"
		case sshx.CodeSignIn:
			return "it answers, but refuses the gateway's SSH key"
		case sshx.CodeSelf:
			return "its address now leads to the gateway itself, so the gateway blocks it"
		}
		return "it answers, but the guard gives no valid reply"
	}
	var p *protocol.Error
	if errors.As(err, &p) {
		switch p.Code {
		case protocol.CodeRateLimited, protocol.CodeBusy:
			return "" // Busy with other requests, so it is up.
		case protocol.CodeLocked:
			return "its guard is locked"
		}
		return "it answers, but the guard refuses the check"
	}
	return "the check failed"
}

// websiteClient checks certificates and does not follow redirects. One is
// enough to show that something answered.
var websiteClient = &http.Client{
	Timeout:       websiteTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// websiteProblem asks for one page and reads only the status. A sign-in page or
// a refusal counts as working, because the app gave it.
func websiteProblem(ctx context.Context, address string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return "is not valid"
	}
	req.Header.Set("User-Agent", "CooperPear-heartbeat")
	res, err := websiteClient.Do(req)
	if err != nil {
		return "gives no answer"
	}
	_ = res.Body.Close() // Only the status matters.
	if c := res.StatusCode; c < 400 || c == http.StatusUnauthorized || c == http.StatusForbidden {
		return ""
	}
	return fmt.Sprintf("gives error %d", res.StatusCode)
}

// serviceProblem names the services in the policy that are not running.
func serviceProblem(services []protocol.Service) string {
	var down []string
	for _, s := range services {
		if s.State == "active" || s.State == "reloading" {
			continue
		}
		name := s.Unit
		if !unitRE.MatchString(name) {
			name = "a service with an odd name"
		}
		down = append(down, name)
	}
	if len(down) == 0 {
		return ""
	}
	slices.Sort(down)
	if len(down) > maxServicesNamed {
		down = append(down[:maxServicesNamed], "others")
	}
	return servicesDown + strings.Join(down, ", ")
}
