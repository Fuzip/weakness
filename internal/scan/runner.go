package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"weakness/internal/config"
	"weakness/internal/dockerapi"
	"weakness/internal/store"
)

// HostStatus is the live reachability status of one Docker host.
type HostStatus struct {
	Name          string `json:"name"`
	DockerVersion string `json:"docker_version,omitempty"`
	Accessible    bool   `json:"accessible"`
	Error         string `json:"error,omitempty"`
}

// Runner serialises scans and persists their reports.
type Runner struct {
	Scanner *Scanner
	Store   *store.Store
	Keep    int

	running atomic.Bool
}

// Running reports whether a scan is in progress.
func (r *Runner) Running() bool { return r.running.Load() }

// HostStatuses checks Docker reachability without running a full inventory scan.
func (s *Scanner) HostStatuses(ctx context.Context) []HostStatus {
	if s == nil || s.Cfg == nil {
		return []HostStatus{}
	}
	return s.hostStatuses(ctx, s.Cfg.Hosts)
}

func (s *Scanner) hostStatuses(ctx context.Context, hosts []config.Host) []HostStatus {
	statuses := make([]HostStatus, len(hosts))
	var wg sync.WaitGroup
	for i, host := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status := HostStatus{Name: host.Name}
			client, err := dockerapi.New(host.Endpoint, host.TLSDir)
			var version dockerapi.Version
			if err == nil {
				hostCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
				version, err = client.Version(hostCtx)
				cancel()
			}
			if err != nil {
				status.Error = err.Error()
			} else {
				status.Accessible = true
				status.DockerVersion = version.Version
			}
			statuses[i] = status
		}()
	}
	wg.Wait()
	return statuses
}

// HostsSnapshot materializes TLS files in a private temporary directory.
func (r *Runner) HostsSnapshot() ([]config.Host, func(), error) {
	stored, err := r.Store.Hosts()
	if err != nil {
		return nil, nil, err
	}
	dir, err := os.MkdirTemp("", "weakness-hosts-")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	hosts := make([]config.Host, 0, len(stored))
	for _, entry := range stored {
		h := entry.Host
		if h.CAPEM != "" || h.CertPEM != "" || h.KeyPEM != "" {
			h.TLSDir = filepath.Join(dir, fmt.Sprint(entry.ID))
			if err := os.Mkdir(h.TLSDir, 0o700); err != nil {
				cleanup()
				return nil, nil, err
			}
			for _, file := range []struct{ name, contents string }{
				{"ca.pem", h.CAPEM}, {"cert.pem", h.CertPEM}, {"key.pem", h.KeyPEM},
			} {
				if err := os.WriteFile(filepath.Join(h.TLSDir, file.name), []byte(file.contents), 0o600); err != nil {
					cleanup()
					return nil, nil, err
				}
			}
		}
		h.CAPEM, h.CertPEM, h.KeyPEM = "", "", ""
		hosts = append(hosts, h)
	}
	return hosts, cleanup, nil
}

func (r *Runner) HostStatuses(ctx context.Context) ([]HostStatus, error) {
	hosts, cleanup, err := r.HostsSnapshot()
	if err != nil {
		return nil, err
	}
	defer cleanup()
	return r.Scanner.hostStatuses(ctx, hosts), nil
}

// Trigger starts a scan in the background. It returns false if one is already running.
func (r *Runner) Trigger() bool {
	if !r.running.CompareAndSwap(false, true) {
		return false
	}
	go func() {
		defer r.running.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
		defer cancel()
		if err := r.run(ctx); err != nil {
			r.Scanner.Log.Error("scan failed", "err", err)
		}
	}()
	return true
}

// RunNow runs a scan synchronously (CLI). It returns false if one is already running.
func (r *Runner) RunNow(ctx context.Context) (bool, error) {
	if !r.running.CompareAndSwap(false, true) {
		return false, nil
	}
	defer r.running.Store(false)
	return true, r.run(ctx)
}

func (r *Runner) run(ctx context.Context) error {
	hosts, cleanup, err := r.HostsSnapshot()
	if err != nil {
		return err
	}
	defer cleanup()
	if len(hosts) == 0 {
		return fmt.Errorf("no hosts configured")
	}
	id, err := r.Store.Begin(time.Now())
	if err != nil {
		return err
	}
	rep := r.Scanner.RunHosts(ctx, hosts)
	status := "ok"
	failed := 0
	for _, h := range rep.Hosts {
		if h.Error != "" && len(h.Apps) == 0 {
			failed++
		}
	}
	switch {
	case failed == len(rep.Hosts):
		status = "failed"
	case len(rep.Errors) > 0:
		status = "partial"
	}
	if err := r.Store.Finish(id, rep, status, strings.Join(rep.Errors, "\n")); err != nil {
		return err
	}
	r.Scanner.Log.Info("scan finished", "id", id, "status", status, "errors", len(rep.Errors),
		"duration", rep.FinishedAt.Sub(rep.StartedAt).Round(time.Second))
	return r.Store.Prune(r.Keep)
}
