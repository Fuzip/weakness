// Package config loads the weakness configuration from environment variables.
package config

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config is the root configuration.
type Config struct {
	Listen      string
	DataDir     string
	Schedule    string
	KeepScans   int
	GitHubToken string
	Trivy       Trivy
	Scout       Scout
	Auth        Auth
	Hosts       []Host
}

// Trivy configures the trivy subprocess.
type Trivy struct {
	Enabled       *bool
	Binary        string
	CacheDir      string
	Concurrency   int
	Timeout       time.Duration
	Severities    []string
	IgnoreUnfixed bool
}

// IsEnabled defaults to true.
func (t Trivy) IsEnabled() bool { return t.Enabled == nil || *t.Enabled }

// Scout configures the Docker Scout CLI plugin.
type Scout struct {
	Enabled *bool
	Binary  string
	Timeout time.Duration
}

// IsEnabled defaults to false because Docker Scout is an optional CLI plugin.
func (s Scout) IsEnabled() bool { return s.Enabled != nil && *s.Enabled }

// Auth enables HTTP basic auth on the dashboard when both fields are set.
type Auth struct {
	Username string
	Password string
	// AllowUnprotectedHostManagement is for deployments protected by an external proxy.
	AllowUnprotectedHostManagement bool
}

// Host is one Docker daemon to inventory.
type Host struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"` // tcp://host:2376 or unix:///var/run/docker.sock
	// TLSDir holds ca.pem, cert.pem and key.pem (same layout as DOCKER_CERT_PATH).
	TLSDir  string `json:"tls_dir"`
	CAPEM   string `json:"-"`
	CertPEM string `json:"-"`
	KeyPEM  string `json:"-"`
}

// Load reads and validates the environment configuration.
func Load() (*Config, error) {
	if os.Getenv("WEAKNESS_CONFIG") != "" {
		return nil, fmt.Errorf("WEAKNESS_CONFIG is no longer supported; use environment variables")
	}
	c := &Config{
		Listen:      envOr("WEAKNESS_LISTEN", ":8080"),
		DataDir:     envOr("WEAKNESS_DATA_DIR", "/data"),
		Schedule:    envOr("WEAKNESS_SCHEDULE", "0 3 * * *"),
		GitHubToken: os.Getenv("GITHUB_TOKEN"),
		Auth: Auth{
			Username: envOr("WEAKNESS_USERNAME", "admin"),
			Password: os.Getenv("WEAKNESS_PASSWORD"),
		},
		Trivy: Trivy{Binary: envOr("WEAKNESS_TRIVY_BINARY", "trivy")},
		Scout: Scout{Binary: envOr("WEAKNESS_SCOUT_BINARY", "docker")},
	}
	c.Trivy.CacheDir = envOr("WEAKNESS_TRIVY_CACHE_DIR", filepath.Join(c.DataDir, "trivy-cache"))

	var err error
	if c.KeepScans, err = positiveInt("WEAKNESS_KEEP_SCANS", 30); err != nil {
		return nil, err
	}
	if c.Trivy.Concurrency, err = positiveInt("WEAKNESS_TRIVY_CONCURRENCY", 2); err != nil {
		return nil, err
	}
	if c.Trivy.Timeout, err = positiveDuration("WEAKNESS_TRIVY_TIMEOUT", 15*time.Minute); err != nil {
		return nil, err
	}
	if c.Scout.Timeout, err = positiveDuration("WEAKNESS_SCOUT_TIMEOUT", 15*time.Minute); err != nil {
		return nil, err
	}
	trivyEnabled, err := envBool("WEAKNESS_TRIVY_ENABLED", true)
	if err != nil {
		return nil, err
	}
	c.Trivy.Enabled = &trivyEnabled
	scoutEnabled, err := envBool("WEAKNESS_SCOUT_ENABLED", false)
	if err != nil {
		return nil, err
	}
	c.Scout.Enabled = &scoutEnabled
	if c.Trivy.IgnoreUnfixed, err = envBool("WEAKNESS_TRIVY_IGNORE_UNFIXED", false); err != nil {
		return nil, err
	}
	if c.Auth.AllowUnprotectedHostManagement, err = envBool("WEAKNESS_ALLOW_UNPROTECTED_HOST_MANAGEMENT", false); err != nil {
		return nil, err
	}
	severities := envOr("WEAKNESS_TRIVY_SEVERITIES", "CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN")
	if severities != "" {
		for _, severity := range strings.Split(severities, ",") {
			c.Trivy.Severities = append(c.Trivy.Severities, strings.ToUpper(strings.TrimSpace(severity)))
		}
	}
	if hosts := os.Getenv("WEAKNESS_HOSTS"); hosts != "" {
		decoder := json.NewDecoder(strings.NewReader(hosts))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&c.Hosts); err != nil {
			return nil, fmt.Errorf("WEAKNESS_HOSTS: %w", err)
		}
		if c.Hosts == nil {
			return nil, fmt.Errorf("WEAKNESS_HOSTS: expected a JSON array")
		}
		var extra any
		if err := decoder.Decode(&extra); err != io.EOF {
			return nil, fmt.Errorf("WEAKNESS_HOSTS: expected one JSON array")
		}
	}
	return c, c.validate()
}

func envOr(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

func positiveInt(key string, fallback int) (int, error) {
	value, ok := os.LookupEnv(key)
	if !ok {
		return fallback, nil
	}
	n, err := strconv.Atoi(value)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", key)
	}
	return n, nil
}

func positiveDuration(key string, fallback time.Duration) (time.Duration, error) {
	value, ok := os.LookupEnv(key)
	if !ok {
		return fallback, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration", key)
	}
	return d, nil
}

func envBool(key string, fallback bool) (bool, error) {
	value, ok := os.LookupEnv(key)
	if !ok {
		return fallback, nil
	}
	b, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("%s must be a boolean", key)
	}
	return b, nil
}

func (c *Config) validate() error {
	for _, field := range []struct{ name, value string }{
		{"WEAKNESS_LISTEN", c.Listen}, {"WEAKNESS_DATA_DIR", c.DataDir},
		{"WEAKNESS_SCHEDULE", c.Schedule}, {"WEAKNESS_TRIVY_BINARY", c.Trivy.Binary},
		{"WEAKNESS_TRIVY_CACHE_DIR", c.Trivy.CacheDir}, {"WEAKNESS_SCOUT_BINARY", c.Scout.Binary},
	} {
		if field.value == "" {
			return fmt.Errorf("%s must not be empty", field.name)
		}
	}
	for _, severity := range c.Trivy.Severities {
		switch severity {
		case "UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL":
		default:
			return fmt.Errorf("WEAKNESS_TRIVY_SEVERITIES: invalid severity %q", severity)
		}
	}
	seen := map[string]bool{}
	for i, h := range c.Hosts {
		if h.Name == "" || h.Endpoint == "" {
			return fmt.Errorf("WEAKNESS_HOSTS[%d]: name and endpoint are required", i)
		}
		if seen[h.Name] {
			return fmt.Errorf("WEAKNESS_HOSTS[%d]: duplicate name %q", i, h.Name)
		}
		seen[h.Name] = true
	}
	return nil
}
