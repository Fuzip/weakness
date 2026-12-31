package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"weakness/internal/config"
)

var apiStub = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("api")) })

func get(h http.Handler, path string, user, pass string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func builtFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":    {Data: []byte("<html>spa</html>")},
		"assets/app.js": {Data: []byte("console.log(1)")},
	}
}

func TestSPAFallback(t *testing.T) {
	h := handler(builtFS(), config.Auth{}, apiStub)
	for _, p := range []string{"/", "/scans", "/scans/3", "/apps/srv/my%20app"} {
		rec := get(h, p, "", "")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "spa") {
			t.Errorf("%s: %d %q", p, rec.Code, rec.Body)
		}
	}
	rec := get(h, "/assets/app.js", "", "")
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Errorf("asset: %d cache=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	if rec := get(h, "/assets/missing.js", "", ""); rec.Code != 404 {
		t.Errorf("missing asset: %d", rec.Code)
	}
}

func TestRouting(t *testing.T) {
	h := handler(builtFS(), config.Auth{}, apiStub)
	if rec := get(h, "/api/status", "", ""); rec.Body.String() != "api" {
		t.Errorf("api not routed: %q", rec.Body)
	}
	if rec := get(h, "/healthz", "", ""); rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != "ok" {
		t.Errorf("healthz: %d %q", rec.Code, rec.Body)
	}
}

func TestFrontendNotBuilt(t *testing.T) {
	h := handler(fstest.MapFS{".gitkeep": {}}, config.Auth{}, apiStub)
	if rec := get(h, "/", "", ""); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status %d", rec.Code)
	}
}

func TestAuthAndHeaders(t *testing.T) {
	h := handler(builtFS(), config.Auth{Username: "u", Password: "p"}, apiStub)
	if rec := get(h, "/", "", ""); rec.Code != 401 {
		t.Errorf("no credentials: %d", rec.Code)
	}
	if rec := get(h, "/api/status", "u", "wrong"); rec.Code != 401 {
		t.Errorf("bad credentials: %d", rec.Code)
	}
	rec := get(h, "/", "u", "p")
	if rec.Code != 200 {
		t.Fatalf("good credentials: %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Error("missing CSP header")
	}
	if rec := get(h, "/healthz", "", ""); rec.Code != 200 {
		t.Errorf("healthz must stay open: %d", rec.Code)
	}
}
