package web

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed static
var assets embed.FS

// StaticFS returns an http.FileSystem rooted at the embedded static assets.
func StaticFS() http.FileSystem {
	sub, err := fs.Sub(assets, "static")
	if err != nil {
		// The directory is embedded at build time, so this should never fail.
		panic(err)
	}
	return http.FS(sub)
}
