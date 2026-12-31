package api

import (
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"weakness/internal/config"
	"weakness/internal/store"
)

type hostResponse struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
	HasTLS   bool   `json:"has_tls"`
}

type hostInput struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
	CAPEM    string `json:"ca_pem"`
	CertPEM  string `json:"cert_pem"`
	KeyPEM   string `json:"key_pem"`
}

func (s *Server) requireHostManagement(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.allowHostManagement {
			writeError(w, http.StatusForbidden, "host management requires authentication; configure auth or explicitly allow an authenticated reverse proxy")
			return
		}
		next(w, r)
	}
}

func publicHost(h store.Host) hostResponse {
	return hostResponse{ID: h.ID, Name: h.Name, Endpoint: h.Endpoint, HasTLS: h.CAPEM != ""}
}

func (s *Server) hosts(w http.ResponseWriter, _ *http.Request) {
	hosts, err := s.runner.Store.Hosts()
	if err != nil {
		s.fail(w, err)
		return
	}
	out := make([]hostResponse, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, publicHost(h))
	}
	writeJSON(w, http.StatusOK, out)
}

func hostMutationAllowed(r *http.Request) bool {
	if r.Header.Get("X-Requested-With") != "weakness" {
		return false
	}
	site := r.Header.Get("Sec-Fetch-Site")
	if site != "" && site != "same-origin" && site != "none" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Host != r.Host || (u.Scheme != "https" && u.Scheme != "http") {
			return false
		}
	}
	return true
}

func readHost(w http.ResponseWriter, r *http.Request, previous config.Host) (config.Host, bool) {
	if !hostMutationAllowed(r) {
		writeError(w, http.StatusForbidden, "forbidden")
		return config.Host{}, false
	}
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		writeError(w, http.StatusUnsupportedMediaType, "application/json required")
		return config.Host{}, false
	}
	var in hostInput
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid host payload")
		return config.Host{}, false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid host payload")
		return config.Host{}, false
	}
	h := config.Host{Name: strings.TrimSpace(in.Name), Endpoint: strings.TrimSpace(in.Endpoint), CAPEM: in.CAPEM, CertPEM: in.CertPEM, KeyPEM: in.KeyPEM}
	u, err := url.Parse(h.Endpoint)
	if h.Name == "" || len(h.Name) > 200 || err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		writeError(w, http.StatusBadRequest, "invalid name or endpoint")
		return config.Host{}, false
	}
	switch u.Scheme {
	case "unix":
		if u.Host != "" || !filepath.IsAbs(u.Path) {
			writeError(w, http.StatusBadRequest, "invalid Unix socket endpoint")
			return config.Host{}, false
		}
		h.CAPEM, h.CertPEM, h.KeyPEM = "", "", ""
	case "tcp", "https":
		if u.Hostname() == "" || (u.Path != "" && u.Path != "/") {
			writeError(w, http.StatusBadRequest, "invalid TLS endpoint")
			return config.Host{}, false
		}
		if h.CAPEM == "" && h.CertPEM == "" && h.KeyPEM == "" {
			h.CAPEM, h.CertPEM, h.KeyPEM = previous.CAPEM, previous.CertPEM, previous.KeyPEM
		}
		if _, err := tls.X509KeyPair([]byte(h.CertPEM), []byte(h.KeyPEM)); err != nil {
			writeError(w, http.StatusBadRequest, "a valid client certificate and matching private key are required")
			return config.Host{}, false
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(h.CAPEM)) {
			writeError(w, http.StatusBadRequest, "a valid CA certificate is required")
			return config.Host{}, false
		}
	default:
		writeError(w, http.StatusBadRequest, "use a unix://, tcp:// or https:// endpoint")
		return config.Host{}, false
	}
	return h, true
}

func (s *Server) createHost(w http.ResponseWriter, r *http.Request) {
	h, ok := readHost(w, r, config.Host{})
	if !ok {
		return
	}
	id, err := s.runner.Store.CreateHost(h)
	if err != nil {
		s.hostWriteError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, publicHost(store.Host{ID: id, Host: h}))
}

func hostID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		return 0, fmt.Errorf("invalid host id")
	}
	return id, nil
}

func (s *Server) updateHost(w http.ResponseWriter, r *http.Request) {
	if !hostMutationAllowed(r) {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	id, err := hostID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	old, err := s.runner.Store.Host(id)
	if err != nil {
		s.hostWriteError(w, err)
		return
	}
	h, ok := readHost(w, r, old.Host)
	if !ok {
		return
	}
	if err := s.runner.Store.UpdateHost(id, h); err != nil {
		s.hostWriteError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, publicHost(store.Host{ID: id, Host: h}))
}

func (s *Server) deleteHost(w http.ResponseWriter, r *http.Request) {
	if !hostMutationAllowed(r) {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	id, err := hostID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.runner.Store.DeleteHost(id); err != nil {
		s.hostWriteError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) hostWriteError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeError(w, http.StatusNotFound, "host not found")
	case strings.Contains(err.Error(), "UNIQUE constraint failed"):
		writeError(w, http.StatusConflict, "host name already exists")
	default:
		s.fail(w, err)
	}
}
