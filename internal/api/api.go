// Package api serves the JSON API consumed by the web frontend.
package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"weakness/internal/model"
	"weakness/internal/scan"
	"weakness/internal/store"
)

// Server is the JSON API handler.
type Server struct {
	runner              *scan.Runner
	log                 *slog.Logger
	allowHostManagement bool
}

// New returns an API server backed by the given runner.
func New(r *scan.Runner, log *slog.Logger, allowHostManagement bool) *Server {
	return &Server{runner: r, log: log, allowHostManagement: allowHostManagement}
}

// Handler returns the routes. All of them live under /api/.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", s.status)
	mux.HandleFunc("POST /api/scan", s.trigger)
	mux.HandleFunc("GET /api/scans", s.scans)
	mux.HandleFunc("GET /api/scans/latest", s.overview)
	mux.HandleFunc("GET /api/scans/{id}", s.overview)
	mux.HandleFunc("GET /api/report", s.report)
	mux.HandleFunc("GET /api/apps/{host}/{app}", s.app)
	mux.HandleFunc("GET /api/hosts", s.hosts)
	mux.HandleFunc("POST /api/hosts", s.requireHostManagement(s.createHost))
	mux.HandleFunc("PUT /api/hosts/{id}", s.requireHostManagement(s.updateHost))
	mux.HandleFunc("DELETE /api/hosts/{id}", s.requireHostManagement(s.deleteHost))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})
	return mux
}

// StatusResponse is the payload of GET /api/status.
type StatusResponse struct {
	Running  bool              `json:"running"`
	Progress string            `json:"progress"`
	Hosts    []scan.HostStatus `json:"hosts"`
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	hosts, err := s.runner.HostStatuses(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, StatusResponse{Running: s.runner.Running(), Progress: s.runner.Scanner.Progress(), Hosts: hosts})
}

func (s *Server) trigger(w http.ResponseWriter, r *http.Request) {
	// Basic CSRF protection: browsers send Sec-Fetch-Site on cross-site requests.
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	hosts, err := s.runner.HostStatuses(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	if len(hosts) == 0 {
		writeError(w, http.StatusBadRequest, "no hosts configured")
		return
	}
	s.runner.Trigger()
	writeJSON(w, http.StatusAccepted, StatusResponse{Running: s.runner.Running(), Progress: s.runner.Scanner.Progress(), Hosts: hosts})
}

func (s *Server) scans(w http.ResponseWriter, _ *http.Request) {
	list, err := s.runner.Store.List(100)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := make([]ScanInfo, 0, len(list))
	for i := range list {
		out = append(out, scanInfo(&list[i]))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	sc, rep, latest, ok := s.load(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, buildOverview(sc, rep, latest))
}

func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	_, rep, _, ok := s.load(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) app(w http.ResponseWriter, r *http.Request) {
	sc, rep, err := s.runner.Store.Latest()
	if err != nil {
		s.fail(w, err)
		return
	}
	host, name := r.PathValue("host"), r.PathValue("app")
	if rep != nil {
		for hi := range rep.Hosts {
			for ai := range rep.Hosts[hi].Apps {
				a := &rep.Hosts[hi].Apps[ai]
				if a.Host == host && a.Name == name {
					writeJSON(w, http.StatusOK, buildAppDetail(sc, a))
					return
				}
			}
		}
	}
	writeError(w, http.StatusNotFound, "application not found")
}

// load reads the scan designated by the {id} path value, or the latest one.
// It writes the error response itself and returns ok=false on failure.
func (s *Server) load(w http.ResponseWriter, r *http.Request) (sc *store.Scan, rep *model.Report, latest, ok bool) {
	var err error
	if idStr := r.PathValue("id"); idStr != "" {
		id, perr := strconv.ParseInt(idStr, 10, 64)
		if perr != nil {
			writeError(w, http.StatusBadRequest, "invalid scan id")
			return nil, nil, false, false
		}
		sc, rep, err = s.runner.Store.Get(id)
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "scan not found")
			return nil, nil, false, false
		}
	} else {
		sc, rep, err = s.runner.Store.Latest()
		latest = true
	}
	if err != nil {
		s.fail(w, err)
		return nil, nil, false, false
	}
	return sc, rep, latest, true
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	s.log.Error("api", "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// ScanInfo describes one scan run.
type ScanInfo struct {
	ID         int64      `json:"id"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Status     string     `json:"status"`
	Error      string     `json:"error,omitempty"`
}

func scanInfo(sc *store.Scan) ScanInfo {
	return ScanInfo{ID: sc.ID, StartedAt: sc.StartedAt, FinishedAt: sc.FinishedAt, Status: sc.Status, Error: sc.Error}
}
