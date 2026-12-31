// Package httpcache is a tiny on-disk cache for JSON APIs (endoflife.date, GitHub, OSV).
package httpcache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Client fetches URLs and keeps responses on disk for TTL.
type Client struct {
	Dir  string
	TTL  time.Duration
	HTTP *http.Client
	// UserAgent sent with every request.
	UserAgent string
}

// New returns a cache rooted at dir.
func New(dir string, ttl time.Duration) *Client {
	return &Client{
		Dir:       dir,
		TTL:       ttl,
		HTTP:      &http.Client{Timeout: 60 * time.Second},
		UserAgent: "weakness-inventory/1.0",
	}
}

// ErrNotFound is returned for HTTP 404 (also cached, as an empty file is not written).
type ErrNotFound struct{ URL string }

func (e ErrNotFound) Error() string { return "not found: " + e.URL }

func (c *Client) path(key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(c.Dir, hex.EncodeToString(sum[:])+".json")
}

// Fresh reports whether key (a URL, or URL+body for POST) has a fresh cache entry.
func (c *Client) Fresh(key string) bool {
	st, err := os.Stat(c.path(key))
	return err == nil && time.Since(st.ModTime()) < c.TTL
}

// Get returns the body of url, from cache when fresh. headers are added to the request
// but are not part of the cache key (do not use them to vary the response).
func (c *Client) Get(ctx context.Context, url string, headers map[string]string) ([]byte, error) {
	return c.do(ctx, http.MethodGet, url, "", headers)
}

// Post sends a JSON body and caches the response keyed by URL and body.
func (c *Client) Post(ctx context.Context, url, body string) ([]byte, error) {
	return c.do(ctx, http.MethodPost, url, body, map[string]string{"Content-Type": "application/json"})
}

func (c *Client) do(ctx context.Context, method, url, reqBody string, headers map[string]string) ([]byte, error) {
	key := url
	if reqBody != "" {
		key += "\n" + reqBody
	}
	path := c.path(key)
	if c.Fresh(key) {
		return os.ReadFile(path)
	}

	var rd io.Reader
	if reqBody != "" {
		rd = strings.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return c.stale(path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrNotFound{url}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return c.stale(path, err)
	}
	if resp.StatusCode != http.StatusOK {
		return c.stale(path, fmt.Errorf("%s %s: %s", method, url, resp.Status))
	}
	if err := os.MkdirAll(c.Dir, 0o755); err == nil {
		tmp := path + ".tmp"
		if os.WriteFile(tmp, body, 0o644) == nil {
			_ = os.Rename(tmp, path)
		}
	}
	return body, nil
}

// stale falls back to an expired cache entry when the network fails.
func (c *Client) stale(path string, cause error) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil {
		return b, nil
	}
	return nil, cause
}
