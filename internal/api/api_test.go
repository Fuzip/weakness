package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"weakness/internal/model"
	"weakness/internal/scan"
	"weakness/internal/store"
)

func newTestServer(t *testing.T, seed bool) http.Handler {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if seed {
		id, err := st.Begin(time.Now())
		if err != nil {
			t.Fatal(err)
		}
		rep := &model.Report{
			Errors: []string{"osv: service unavailable"},
			Hosts: []model.HostReport{
				{Name: "srv-1", DockerVersion: "27.5.1", Apps: []model.App{
					{
						Name: "blog", Host: "srv-1", Status: model.StatusOK,
						Containers: []model.Container{{ID: "c1", Name: "blog-web", Image: "nginx:1.27"}},
						Components: []model.Component{{
							Product: "nginx", Version: "1.27.0", Status: model.StatusOK,
							Lifecycle: &model.Lifecycle{Known: true, Cycle: "1.27", PatchUpToDate: true, MajorUpToDate: true, EOLDate: "2027-01-01"},
						}},
					},
					{
						Name: "shop", Host: "srv-1", Status: model.StatusBad,
						Containers: []model.Container{{ID: "c2", Name: "shop-php", Image: "php:8.1"}},
						Components: []model.Component{{
							Product: "php", Version: "8.1.0", Status: model.StatusBad,
							Lifecycle: &model.Lifecycle{Known: true, Cycle: "8.1", EOL: true, EOLDate: "2025-12-31", LatestInCycle: "8.1.34"},
						}},
						Vulns: []model.Vuln{
							{ID: "CVE-1", Severity: "CRITICAL", Package: "openssl", Installed: "1", Fixed: "2", Source: "trivy"},
							{ID: "CVE-2", Severity: "HIGH", Package: "curl", Installed: "1", Source: "trivy"},
						},
						Summary: model.VulnSummary{Critical: 1, High: 1, Fixable: 1},
					},
				}},
				{Name: "srv-2", Error: "tls: bad certificate"},
			},
		}
		if err := st.Finish(id, rep, "ok", ""); err != nil {
			t.Fatal(err)
		}
	}
	r := &scan.Runner{Scanner: &scan.Scanner{}, Store: st}
	return New(r, slog.New(slog.NewTextHandler(io.Discard, nil)), true).Handler()
}

func do(h http.Handler, method, url string, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, url, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return v
}

func TestOverviewLatest(t *testing.T) {
	rec := do(newTestServer(t, true), "GET", "/api/scans/latest")
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	ov := decode[Overview](t, rec)
	if !ov.Latest || ov.Scan == nil {
		t.Fatalf("latest=%v scan=%v", ov.Latest, ov.Scan)
	}
	want := Stats{Apps: 2, Hosts: 2, HostErrors: 1, EOL: 1, CriticalFixable: 1, Critical: 1, High: 1}
	if ov.Stats != want {
		t.Fatalf("stats = %+v, want %+v", ov.Stats, want)
	}
	if len(ov.Apps) != 2 || ov.Apps[0].Name != "shop" {
		t.Fatalf("worst application must come first: %+v", ov.Apps)
	}
	if got := ov.Apps[0].Components[0].Support; got != "EOL since 2025-12-31" {
		t.Errorf("support = %q", got)
	}
	if !strings.Contains(ov.Apps[0].Search, "php 8.1.0") || !strings.Contains(ov.Apps[0].Search, "shop-php") {
		t.Errorf("search = %q", ov.Apps[0].Search)
	}
	if ov.Apps[0].Summary.Total != 2 {
		t.Errorf("summary total = %d", ov.Apps[0].Summary.Total)
	}
	if len(ov.HostErrors) != 1 || ov.HostErrors[0].Name != "srv-2" || len(ov.Warnings) != 1 {
		t.Errorf("host errors %+v warnings %+v", ov.HostErrors, ov.Warnings)
	}
	if len(ov.Hosts) != 2 || ov.Hosts[0].DockerVersion != "27.5.1" {
		t.Errorf("hosts = %+v", ov.Hosts)
	}
}

func TestOverviewEmptyStore(t *testing.T) {
	rec := do(newTestServer(t, false), "GET", "/api/scans/latest")
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if raw["scan"] != nil {
		t.Errorf("scan = %v, want null", raw["scan"])
	}
	if apps, ok := raw["apps"].([]any); !ok || len(apps) != 0 {
		t.Errorf("apps must be an empty array, got %v", raw["apps"])
	}
}

func TestOverviewByID(t *testing.T) {
	h := newTestServer(t, true)
	ov := decode[Overview](t, do(h, "GET", "/api/scans/1"))
	if ov.Latest || ov.Scan == nil || ov.Scan.ID != 1 {
		t.Errorf("overview = %+v", ov)
	}
	if rec := do(h, "GET", "/api/scans/999"); rec.Code != 404 {
		t.Errorf("unknown id: status %d", rec.Code)
	}
	if rec := do(h, "GET", "/api/scans/abc"); rec.Code != 400 {
		t.Errorf("bad id: status %d", rec.Code)
	}
}

func TestScansList(t *testing.T) {
	list := decode[[]ScanInfo](t, do(newTestServer(t, true), "GET", "/api/scans"))
	if len(list) != 1 || list[0].Status != "ok" {
		t.Errorf("list = %+v", list)
	}
}

func TestAppDetail(t *testing.T) {
	h := newTestServer(t, true)
	d := decode[AppDetail](t, do(h, "GET", "/api/apps/srv-1/shop"))
	if d.Name != "shop" || len(d.Vulns) != 2 || len(d.Containers) != 1 || d.Summary.Total != 2 {
		t.Errorf("detail = %+v", d)
	}
	if rec := do(h, "GET", "/api/apps/srv-1/nope"); rec.Code != 404 {
		t.Errorf("unknown app: status %d", rec.Code)
	}
	if rec := do(h, "GET", "/api/apps/srv-1/blog"); rec.Code != 200 {
		t.Errorf("blog: status %d", rec.Code)
	} else if d := decode[AppDetail](t, rec); d.Vulns == nil {
		t.Error("vulns must be an empty array, not null")
	}
}

func TestStatusAndUnknownRoute(t *testing.T) {
	h := newTestServer(t, false)
	if st := decode[StatusResponse](t, do(h, "GET", "/api/status")); st.Running {
		t.Error("no scan should be running")
	}
	rec := do(h, "GET", "/api/nope")
	if rec.Code != 404 || !strings.Contains(rec.Header().Get("Content-Type"), "json") {
		t.Errorf("unknown route: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
}

func TestTriggerRejectsCrossSite(t *testing.T) {
	h := newTestServer(t, false)
	if rec := do(h, "POST", "/api/scan", "Sec-Fetch-Site", "cross-site"); rec.Code != 403 {
		t.Errorf("cross-site: status %d", rec.Code)
	}
	if rec := do(h, "GET", "/api/scan"); rec.Code != 404 {
		t.Errorf("GET /api/scan must not trigger a scan: status %d", rec.Code)
	}
}
