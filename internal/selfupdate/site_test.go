// SPDX-License-Identifier: AGPL-3.0-only

package selfupdate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cooperpear/internal/siteguard"
	"cooperpear/internal/version"
)

func TestSite(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, c := range []struct {
		name, current string
		change        func(files map[string]string, u *updater)
		installs      bool
		says          string
	}{
		{"newer", "v0.1.0", nil, true, "Signature and checksum are right"},
		{"same", "v0.2.0", nil, false, "nothing to do"},
		{"never back", "v0.3.0", nil, false, "nothing to do"},
		{"another program", "v0.1.0", func(f map[string]string, _ *updater) {
			for name := range f {
				if name != "/latest" {
					f[name] += "# changed\n"
				}
			}
		}, false, "wrong checksum"},
		{"a list that is not signed by us", "v0.1.0", func(_ map[string]string, u *updater) {
			other, _, _ := ed25519.GenerateKey(nil)
			u.site.keys = base64.StdEncoding.EncodeToString(other)
		}, false, "not ours"},
		{"a changed list", "v0.1.0", func(f map[string]string, _ *updater) {
			f["/latest"] = strings.Replace(f["/latest"], "v0.2.0", "v0.9.0", 1)
		}, false, "not ours"},
		{"no key", "v0.1.0", func(_ map[string]string, u *updater) { u.site.keys = "" }, false, "no key"},
		{"no list", "v0.1.0", func(f map[string]string, _ *updater) { delete(f, "/latest") }, false, "could not download"},
		{"an endless list", "v0.1.0", func(f map[string]string, _ *updater) { f["/latest"] = strings.Repeat("x", siteguard.MaxSize+1) }, false, "could not download"},
		{"an endless list of hidden size", "v0.1.0", func(f map[string]string, _ *updater) { f["/latest"] = strings.Repeat("x", 1<<20) }, false, "could not download"},
		{"an old list", "v0.2.0", func(_ map[string]string, u *updater) { u.now = now.Add(quiet + 48*time.Hour) }, false, "holding it back"},
	} {
		dir := t.TempDir()
		log := filepath.Join(dir, "log")
		program := "#!/bin/sh\necho \"run $*\" >> " + log + "\n" + good + "\n"
		sum := sha256.Sum256([]byte(program))
		v, _ := version.Parse("v0.2.0")
		l := &siteguard.List{Version: v, Safe: v, Day: now, AMD64: hex.EncodeToString(sum[:]), ARM64: hex.EncodeToString(sum[:])}
		files := map[string]string{
			"/latest":                              string(siteguard.Seal(l.Text(), ed25519.Sign(private, []byte(l.Text())))),
			"/v0.2.0/cooperpear-guard-linux-amd64": program,
			"/v0.2.0/cooperpear-guard-linux-arm64": program,
		}
		u := &updater{Options: Options{Part: "guard", Current: c.current, Yes: true}, dir: filepath.Join(dir, "state"), now: now,
			env: []string{"PATH=" + os.Getenv("PATH")}, site: &site{keys: base64.StdEncoding.EncodeToString(public)}}
		if c.change != nil {
			c.change(files, u)
		}
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			text, ok := files[r.URL.Path]
			if !ok {
				w.WriteHeader(404)
			}
			if len(text) == 1<<20 {
				w.(http.Flusher).Flush()
			}
			_, _ = w.Write([]byte(text))
		}))
		u.site.url = s.URL
		var out bytes.Buffer
		err := u.run(strings.NewReader(""), &out)
		s.Close()
		if err != nil {
			out.WriteString(err.Error())
		}
		if !strings.Contains(out.String(), c.says) {
			t.Errorf("%s: %s", c.name, out.String())
		}
		if got := did(log); strings.Contains(got, "install") != c.installs || (!c.installs && got != "") {
			t.Errorf("%s: %s", c.name, got)
		}
		if left, _ := filepath.Glob(u.dir + "/new-*"); len(left) > 0 {
			t.Errorf("%s: left %v", c.name, left)
		}
	}
}
