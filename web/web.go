// Package web serves the single-page frontend (built from ./frontend into ./web/dist)
// and wraps the whole HTTP surface with authentication and security headers.
package web

import (
	"crypto/subtle"
	"embed"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strings"

	"weakness/internal/config"
)

// dist is the output of `npm run build` in ./frontend. Only .gitkeep is versioned.
//
//go:embed all:dist
var dist embed.FS

// Handler returns the full HTTP handler: /api/ goes to api, /healthz answers ok,
// everything else is the frontend. Basic auth is applied when configured.
func Handler(auth config.Auth, api http.Handler) http.Handler {
	sub, _ := fs.Sub(dist, "dist")
	return handler(sub, auth, api)
}

func handler(files fs.FS, auth config.Auth, api http.Handler) http.Handler {
	mux := http.NewServeMux()
	// Declared per method: a method-less "/api/" would conflict with "GET /".
	mux.Handle("GET /api/", api)
	mux.Handle("POST /api/", api)
	mux.Handle("PUT /api/", api)
	mux.Handle("DELETE /api/", api)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.Handle("GET /", spa(files))

	var h http.Handler = mux
	if auth.Username != "" && auth.Password != "" {
		h = basicAuth(auth, h)
	}
	return securityHeaders(h)
}

// spa serves static files and falls back to index.html for client-side routes.
func spa(files fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(files))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		root := name == ""
		if root {
			name = "index.html"
		}
		if st, err := fs.Stat(files, name); err == nil && !st.IsDir() {
			if strings.HasPrefix(name, "assets/") {
				// Vite fingerprints these files.
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "no-cache")
			}
			fileServer.ServeHTTP(w, r)
			return
		}
		// A missing file with an extension is a real 404, not a client route.
		if !root && path.Ext(name) != "" {
			http.NotFound(w, r)
			return
		}
		index, err := fs.ReadFile(files, "index.html")
		if err != nil {
			http.Error(w, "frontend not built: run `make frontend`", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(index)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:")
		next.ServeHTTP(w, r)
	})
}

func basicAuth(a config.Auth, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		u, p, ok := r.BasicAuth()
		if !ok || subtle.ConstantTimeCompare([]byte(u), []byte(a.Username)) != 1 ||
			subtle.ConstantTimeCompare([]byte(p), []byte(a.Password)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="weakness"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
