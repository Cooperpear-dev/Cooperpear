// SPDX-License-Identifier: AGPL-3.0-only

package email

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmail(t *testing.T) {
	secret := strings.Repeat("s", 40)
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(secret+"\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	var status int
	var reply string
	var got struct {
		From, Subject, Text, HTML string
		To                        []string
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Method != "POST" || q.URL.Path != "/accounts/acc/email/sending/send" || q.Header.Get("Authorization") != "Bearer "+secret {
			t.Errorf("%s %s %v", q.Method, q.URL, q.Header)
		}
		if err := json.NewDecoder(q.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		if status == http.StatusFound {
			w.Header().Set("Location", "https://example.com/")
		}
		w.WriteHeader(status)
		io.WriteString(w, reply)
	}))
	defer srv.Close()
	e, err := New("acc", file, "a@example.com", []string{"b@example.com", "c@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	e.api, e.client.Transport = srv.URL, srv.Client().Transport
	for _, c := range []struct {
		status int
		reply  string
		ok     bool
	}{
		{200, `{"success":true,"errors":[],"result":{"delivered":["b@example.com"],"permanent_bounces":["c@example.com"]}}`, true},
		{200, `{"success":true,"errors":[],"result":{"queued":["b@example.com"]}}`, true},
		{200, `{"success":true,"errors":[],"result":{"delivered":[],"permanent_bounces":["b@example.com"]}}`, false},
		{403, `{"success":false,"errors":[{"code":10208,"message":"email.sending.error.email.recipient_plan_restricted"}]}`, false},
		{500, `oops`, false}, {200, ``, false}, {302, `{}`, false},
	} {
		status, reply = c.status, c.reply
		err := e.SendHTML(t.Context(), "subject", "body", "<p>body</p>")
		if (err == nil) != c.ok {
			t.Errorf("%d %s: %v", c.status, c.reply, err)
		}
		if err != nil && strings.Contains(err.Error(), secret) {
			t.Error("the error holds the token")
		}
	}
	if got.From != "a@example.com" || len(got.To) != 2 || got.Subject != "subject" || got.Text != "body" || got.HTML != "<p>body</p>" {
		t.Errorf("sent %+v", got)
	}
}

func TestTokenFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	for _, c := range []struct {
		text string
		mode os.FileMode
	}{{strings.Repeat("s", 40), 0o444}, {"short", 0o440}, {"has a space in it and is long enough", 0o440}, {"", 0o440}} {
		os.Remove(file)
		if err := os.WriteFile(file, []byte(c.text), c.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(file, c.mode); err != nil {
			t.Fatal(err)
		}
		if _, err := New("acc", file, "a@example.com", nil); err == nil || (c.text != "" && strings.Contains(err.Error(), c.text)) {
			t.Errorf("%q %o: %v", c.text, c.mode, err)
		}
	}
}
