// SPDX-License-Identifier: AGPL-3.0-only

package approvals

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"html/template"
	"net/http"
	"path"

	"cooperpear/internal/lf"
)

// The look is shared with the hosted version's own pages.

//go:embed shell.html
var shellHTML string

//go:embed page.css
var rawCSS string

// A browser reads CRLF as LF, and the page policy needs the exact bytes.
var pageCSS = lf.Text(rawCSS)

//go:embed assets
var assets embed.FS

//go:embed copy.js
var rawScript string

var pageScript = lf.Text(rawScript)

// Scripts is the part of a page policy that allows our one script by its hash.
func Scripts() string {
	sum := sha256.Sum256([]byte(pageScript))
	return "script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

// CSS is every page's styles.
func CSS() string { return pageCSS }

// AddShell adds the templates "side", "icon", "back" and "copy". They need Funcs.
func AddShell(t *template.Template) *template.Template {
	return template.Must(t.New("shell").Parse(shellHTML))
}

// Funcs are what the shell's templates call.
var Funcs = template.FuncMap{
	"css":    func() template.CSS { return template.CSS(pageCSS) },
	"script": func() template.JS { return template.JS(pageScript) },
	"back":   func(href, text string) Link { return Link{Href: href, Text: text} },
	"link": func(s Shell, href, icon, text string) navLink {
		return navLink{Link: Link{Href: href, Icon: icon, Text: text}, Here: s.Current == href}
	},
}

// Shell is the bar beside every page.
type Shell struct {
	// Current is the address of the open entry.
	Current string
	Servers []string
	// Waiting is how many requests wait for the owner.
	Waiting int
	Links   []Link
	// AddServer is where to add a server, or empty.
	AddServer string
	Email     string
	// SignOut is where the sign-out button posts to, or empty.
	SignOut string
}

// Link is an extra entry in the navigation. Icon is a name in shell.html.
type Link struct{ Href, Icon, Text string }

type navLink struct {
	Link
	Here bool
}

// assetTypes are the files that Asset serves.
var assetTypes = map[string]string{".woff2": "font/woff2", ".svg": "image/svg+xml", ".webp": "image/webp"}

// Asset serves the typefaces and pictures under /assets/. They are the same for
// everyone, so a browser can keep them.
func Asset(w http.ResponseWriter, r *http.Request) {
	name := path.Base(r.URL.Path)
	kind := assetTypes[path.Ext(name)]
	data, err := assets.ReadFile("assets/" + name)
	if err != nil || kind == "" || r.URL.Path != "/assets/"+name {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Cache-Control", "private, max-age=86400")
	_, _ = w.Write(data)
}
