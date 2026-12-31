package scan

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"weakness/internal/config"
	"weakness/internal/store"
)

func TestRunnerReadsLatestHostConfiguration(t *testing.T) {
	docker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			fmt.Fprint(w, `{"Version":"1"}`)
		case "/containers/json":
			fmt.Fprint(w, `[]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer docker.Close()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	r := &Runner{Scanner: &Scanner{Cfg: &config.Config{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, Store: st, Keep: 10}
	host := config.Host{Name: "first", Endpoint: docker.URL}
	id, err := st.CreateHost(host)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"first", "renamed"} {
		host.Name = name
		if err := st.UpdateHost(id, host); err != nil {
			t.Fatal(err)
		}
		if _, err := r.RunNow(context.Background()); err != nil {
			t.Fatal(err)
		}
		_, report, err := st.Latest()
		if err != nil || len(report.Hosts) != 1 || report.Hosts[0].Name != name || report.Hosts[0].Error != "" {
			t.Fatalf("scan: %+v %v", report, err)
		}
	}
}

func TestHostStatusesIncludesDockerVersion(t *testing.T) {
	docker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/version" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"Version":"28.1.1"}`)
	}))
	defer docker.Close()

	scanner := &Scanner{Cfg: &config.Config{Hosts: []config.Host{{Name: "local", Endpoint: docker.URL}}}}
	statuses := scanner.HostStatuses(context.Background())
	if len(statuses) != 1 || !statuses[0].Accessible || statuses[0].DockerVersion != "28.1.1" {
		t.Fatalf("host statuses = %+v, want accessible host with Docker version 28.1.1", statuses)
	}
}

func TestHostSnapshotSurvivesDeletion(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id, err := st.CreateHost(config.Host{Name: "one", Endpoint: "tcp://example:2376", CAPEM: "ca", CertPEM: "cert", KeyPEM: "key"})
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{Store: st}
	hosts, cleanup, err := r.HostsSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err := st.DeleteHost(id); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(hosts[0].TLSDir, "key.pem")
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot: %v %v", info, err)
	}
	cleanup()
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("key not removed: %v", err)
	}
}
