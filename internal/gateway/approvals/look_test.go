// SPDX-License-Identifier: AGPL-3.0-only

package approvals

import (
	"crypto/sha256"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"cooperpear/internal/lf"
)

// A browser reads CRLF as LF before it checks the hash of the styles. This
// caught out a gateway built on Windows, whose page showed without any.
func TestStylesAndScriptMatchPolicy(t *testing.T) {
	w := httptest.NewRecorder()
	(&Page{Store: NewStore(), Log: slog.New(slog.DiscardHandler)}).show(w, http.StatusOK, view{Email: "user@example.com"})
	styles := regexp.MustCompile(`(?s)<style>(.*?)</style>`).FindAllStringSubmatch(lf.Text(w.Body.String()), -1)
	if len(styles) != 1 || len(styles[0][1]) < 1000 {
		t.Fatalf("%d style tags", len(styles))
	}
	sum := sha256.Sum256([]byte(styles[0][1]))
	if !strings.Contains(policy, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") {
		t.Error("a browser would refuse the styles")
	}
	scripts := regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindAllStringSubmatch(lf.Text(w.Body.String()), -1)
	if len(scripts) != 1 || strings.Count(w.Body.String(), "<script") != 1 {
		t.Fatalf("%d script tags", len(scripts))
	}
	sum = sha256.Sum256([]byte(scripts[0][1]))
	if want := "; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; "; !strings.Contains(policy, want) || strings.Count(policy, "script-src") != 1 {
		t.Error("the policy does not allow our script and only that:", policy)
	}
	if bad := regexp.MustCompile(` (style|on[a-z]+)="`).FindString(w.Body.String()); bad != "" {
		t.Error("an attribute that the policy refuses:", bad)
	}
}
