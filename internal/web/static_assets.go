package web

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
)

// staticAssetVersion fingerprints the embedded static files so pages can link
// them with ?v=<hash> and browsers can keep them cached between deploys.
func staticAssetVersion(staticRoot fs.FS) string {
	hash := sha256.New()
	for _, name := range []string{"app.css", "app.js", "ui.js", "dashboard.js", "jobs.js", "maintenance.js", "migration.js"} {
		content, err := fs.ReadFile(staticRoot, name)
		if err != nil {
			continue
		}
		hash.Write([]byte(name))
		hash.Write(content)
	}
	return hex.EncodeToString(hash.Sum(nil))[:12]
}

func (a *App) staticCacheHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("v") != "" {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=3600")
		}
		next.ServeHTTP(w, r)
	})
}

// handleFavicon answers the browser's automatic /favicon.ico request. Without
// it the request fell through to "/" and rendered the whole dashboard.
func (a *App) handleFavicon(w http.ResponseWriter, r *http.Request) {
	content, err := fs.ReadFile(assets, "static/favicon.svg")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(content)
}
