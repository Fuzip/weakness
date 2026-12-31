package api

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"weakness/internal/config"
	"weakness/internal/scan"
	"weakness/internal/store"
	"weakness/web"
)

func hostRequest(h http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	var data bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&data).Encode(body)
	}
	req := httptest.NewRequest(method, path, &data)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "weakness")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestHostsTLSLifecycle(t *testing.T) {
	docker := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/version" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"Version":"1"}`)
	}))
	docker.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	docker.StartTLS()
	defer docker.Close()
	cert := docker.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	payload := hostInput{Name: "test", Endpoint: docker.URL, CAPEM: certPEM, CertPEM: certPEM, KeyPEM: keyPEM}
	h := newTestServer(t, false)

	rec := hostRequest(h, "POST", "/api/hosts", payload)
	if rec.Code != http.StatusCreated || strings.Contains(rec.Body.String(), "PRIVATE KEY") {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	created := decode[hostResponse](t, rec)
	if !created.HasTLS {
		t.Fatal("expected TLS")
	}
	if rec := do(h, "GET", "/api/hosts"); rec.Code != 200 || strings.Contains(rec.Body.String(), "PRIVATE KEY") || strings.Contains(rec.Body.String(), "CERTIFICATE") {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if status := decode[StatusResponse](t, do(h, "GET", "/api/status")); len(status.Hosts) != 1 || !status.Hosts[0].Accessible {
		t.Fatalf("TLS status: %+v", status)
	}
	if rec := hostRequest(h, "POST", "/api/hosts", payload); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate: %d %s", rec.Code, rec.Body)
	}
	payload.Name = "renamed"
	payload.CAPEM, payload.CertPEM, payload.KeyPEM = "", "", ""
	rec = hostRequest(h, "PUT", fmt.Sprintf("/api/hosts/%d", created.ID), payload)
	if rec.Code != 200 || !decode[hostResponse](t, rec).HasTLS {
		t.Fatalf("update: %d %s", rec.Code, rec.Body)
	}
	if status := decode[StatusResponse](t, do(h, "GET", "/api/status")); len(status.Hosts) != 1 || status.Hosts[0].Name != "renamed" || !status.Hosts[0].Accessible {
		t.Fatalf("updated TLS status: %+v", status)
	}
	payload.KeyPEM = keyPEM
	if rec := hostRequest(h, "PUT", fmt.Sprintf("/api/hosts/%d", created.ID), payload); rec.Code != 400 {
		t.Fatalf("partial credentials accepted: %d", rec.Code)
	}
	if rec := hostRequest(h, "DELETE", fmt.Sprintf("/api/hosts/%d", created.ID), nil); rec.Code != 200 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if rec := hostRequest(h, "DELETE", fmt.Sprintf("/api/hosts/%d", created.ID), nil); rec.Code != 404 {
		t.Fatalf("missing delete: %d", rec.Code)
	}
	if status := decode[StatusResponse](t, do(h, "GET", "/api/status")); len(status.Hosts) != 0 {
		t.Fatalf("deleted host still present: %+v", status)
	}
}

func TestHostValidationAndCSRF(t *testing.T) {
	h := newTestServer(t, false)
	if rec := hostRequest(h, "POST", "/api/hosts", hostInput{Name: "insecure", Endpoint: "tcp://localhost:2375"}); rec.Code != 400 {
		t.Fatalf("TLS required: %d", rec.Code)
	}

	if rec := hostRequest(h, "POST", "/api/hosts", hostInput{Name: "socket", Endpoint: "unix:///var/run/docker.sock"}); rec.Code != 201 {
		t.Fatalf("unix socket: %d %s", rec.Code, rec.Body)
	}
	req := httptest.NewRequest("DELETE", "/api/hosts/1", nil)
	req.Header.Set("X-Requested-With", "weakness")
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("cross origin: %d", rec.Code)
	}
	if rec := do(h, "DELETE", "/api/hosts/1"); rec.Code != 403 {
		t.Fatalf("missing CSRF header: %d", rec.Code)
	}
	if rec := do(newTestServer(t, false), "POST", "/api/scan"); rec.Code != 400 {
		t.Fatalf("empty scan: %d", rec.Code)
	}
}

func TestHostManagementDisabledWithoutAuthentication(t *testing.T) {
	h := New(nil, nil, false).Handler()
	for _, tc := range []struct{ method, path string }{
		{"POST", "/api/hosts"}, {"PUT", "/api/hosts/1"}, {"DELETE", "/api/hosts/1"},
	} {
		if rec := hostRequest(h, tc.method, tc.path, hostInput{Name: "test", Endpoint: "unix:///tmp/docker.sock"}); rec.Code != 403 {
			t.Fatalf("%s: %d", tc.method, rec.Code)
		}
	}
}

func TestWebHostManagementAuthentication(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	runner := &scan.Runner{Scanner: &scan.Scanner{Cfg: &config.Config{}}, Store: st}
	api := New(runner, slog.New(slog.NewTextHandler(io.Discard, nil)), true).Handler()
	h := web.Handler(config.Auth{Username: "admin", Password: "password"}, api)

	call := func(method, path string, withAuth bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(`{"name":"local","endpoint":"unix:///tmp/docker.sock"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "weakness")
		if withAuth {
			req.SetBasicAuth("admin", "password")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := call("POST", "/api/hosts", false); rec.Code != 401 {
		t.Fatalf("without authentication: %d", rec.Code)
	}
	if rec := call("POST", "/api/hosts", true); rec.Code != 201 {
		t.Fatalf("with authentication: %d %s", rec.Code, rec.Body)
	}
	if rec := call("PUT", "/api/hosts/1", true); rec.Code != 200 {
		t.Fatalf("update through web handler: %d %s", rec.Code, rec.Body)
	}
	if rec := call("DELETE", "/api/hosts/1", true); rec.Code != 200 {
		t.Fatalf("delete through web handler: %d %s", rec.Code, rec.Body)
	}
}
