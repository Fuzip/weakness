// Command weakness inventories Dockerised applications across hosts and reports
// outdated, end-of-life and vulnerable components.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/robfig/cron/v3"

	"weakness/internal/api"
	"weakness/internal/config"
	"weakness/internal/dockerapi"
	"weakness/internal/httpcache"
	"weakness/internal/lifecycle"
	"weakness/internal/scan"
	"weakness/internal/store"
	"weakness/internal/vuln"
	"weakness/web"
)

const usage = `weakness - Docker inventory weakness (versions, EOL, CVE)

Usage:
  weakness <command>

Commands:
  serve        Webapp dashboard
  scan         Run scan
  check-hosts  Check host connection and list containers
`

func main() {
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage); flag.PrintDefaults() }
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load()
	if err != nil {
		fail(log, "config", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch flag.Arg(0) {
	case "check-hosts":
		r := newRunner(cfg, log)
		hosts, cleanup, err := r.HostsSnapshot()
		if err != nil {
			r.Store.Close()
			fail(log, "hosts", err)
		}
		code := checkHosts(ctx, hosts)
		cleanup()
		r.Store.Close()
		os.Exit(code)
	case "scan":
		r := newRunner(cfg, log)
		defer r.Store.Close()
		if _, err := r.RunNow(ctx); err != nil {
			fail(log, "scan", err)
		}
	case "serve":
		serve(ctx, cfg, log)
	default:
		flag.Usage()
		os.Exit(2)
	}
}

func newRunner(cfg *config.Config, log *slog.Logger) *scan.Runner {
	if err := os.MkdirAll(cfg.DataDir, 0o755); err != nil {
		fail(log, "data dir", err)
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "weakness.db"))
	if err != nil {
		fail(log, "store", err)
	}
	if err := st.ImportLegacy(cfg.Hosts); err != nil {
		st.Close()
		fail(log, "import hosts", err)
	}
	cache := httpcache.New(filepath.Join(cfg.DataDir, "http-cache"), 24*time.Hour)
	sc := &scan.Scanner{
		Cfg:       cfg,
		Lifecycle: lifecycle.New(cache, cfg.GitHubToken),
		OSV:       &vuln.OSV{HTTP: cache},
		Log:       log,
	}
	if cfg.Trivy.IsEnabled() {
		sc.Trivy = &vuln.Trivy{
			Binary:        cfg.Trivy.Binary,
			CacheDir:      cfg.Trivy.CacheDir,
			Timeout:       cfg.Trivy.Timeout,
			Severities:    cfg.Trivy.Severities,
			IgnoreUnfixed: cfg.Trivy.IgnoreUnfixed,
		}
		if v, err := sc.Trivy.Version(context.Background()); err != nil {
			log.Warn("trivy not found, image analysis disabled", "binary", cfg.Trivy.Binary, "err", err)
			sc.Trivy = nil
		} else {
			log.Info("trivy", "version", strings.SplitN(v, "\n", 2)[0])
		}
	}
	if cfg.Scout.IsEnabled() {
		sc.Scout = &vuln.Scout{Binary: cfg.Scout.Binary, Timeout: cfg.Scout.Timeout}
		if v, err := sc.Scout.Version(context.Background()); err != nil {
			log.Warn("docker scout not found, Scout image analysis disabled", "binary", cfg.Scout.Binary, "err", err)
			sc.Scout = nil
		} else {
			log.Info("docker scout", "version", strings.SplitN(v, "\n", 2)[0])
		}
	}
	return &scan.Runner{Scanner: sc, Store: st, Keep: cfg.KeepScans}
}

func serve(ctx context.Context, cfg *config.Config, log *slog.Logger) {
	r := newRunner(cfg, log)
	defer r.Store.Close()

	c := cron.New()
	if _, err := c.AddFunc(cfg.Schedule, func() {
		if !r.Trigger() {
			log.Warn("scheduled scan skipped: a scan is already running")
		}
	}); err != nil {
		fail(log, "schedule", err)
	}
	c.Start()
	defer c.Stop()

	hosts, err := r.Store.Hosts()
	if err != nil {
		fail(log, "hosts", err)
	}
	if sc, _, _ := r.Store.Latest(); sc == nil && len(hosts) > 0 {
		log.Info("no scan recorded, starting a first scan")
		r.Trigger()
	}

	hostManagementAllowed := (cfg.Auth.Username != "" && cfg.Auth.Password != "") || cfg.Auth.AllowUnprotectedHostManagement
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           web.Handler(cfg.Auth, api.New(r, log, hostManagementAllowed).Handler()),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	log.Info("dashboard", "listen", cfg.Listen, "schedule", cfg.Schedule, "hosts", len(hosts))
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fail(log, "http", err)
	}
}

func checkHosts(ctx context.Context, hosts []config.Host) int {
	if len(hosts) == 0 {
		fmt.Fprintln(os.Stderr, "no hosts configured")
		return 1
	}
	code := 0
	for _, h := range hosts {
		fmt.Printf("== %s (%s)\n", h.Name, h.Endpoint)
		cli, err := dockerapi.New(h.Endpoint, h.TLSDir)
		if err != nil {
			fmt.Printf("   ERROR: %v\n\n", err)
			code = 1
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		v, err := cli.Version(cctx)
		if err != nil {
			cancel()
			fmt.Printf("   ERROR: %v\n\n", err)
			code = 1
			continue
		}
		fmt.Printf("   Docker %s (API %s, %s/%s)\n", v.Version, v.APIVersion, v.Os, v.Arch)
		cs, err := cli.Containers(cctx)
		cancel()
		if err != nil {
			fmt.Printf("   ERROR: %v\n\n", err)
			code = 1
			continue
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "   APP\tCONTAINER\tIMAGE\tSTATE")
		for _, c := range cs {
			app := c.Labels[scan.LabelApp]
			if app == "" {
				app = c.Labels["com.docker.compose.project"]
			}
			if app == "" {
				app = "-"
			}
			fmt.Fprintf(tw, "   %s\t%s\t%s\t%s\n", app, c.Name(), c.Image, c.State)
		}
		tw.Flush()
		fmt.Println()
	}
	return code
}

func fail(log *slog.Logger, what string, err error) {
	log.Error(what, "err", err)
	os.Exit(1)
}
