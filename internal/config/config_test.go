package config

import (
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func cleanEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"WEAKNESS_CONFIG", "WEAKNESS_LISTEN", "WEAKNESS_DATA_DIR", "WEAKNESS_SCHEDULE", "WEAKNESS_KEEP_SCANS",
		"GITHUB_TOKEN", "WEAKNESS_USERNAME", "WEAKNESS_PASSWORD", "WEAKNESS_ALLOW_UNPROTECTED_HOST_MANAGEMENT",
		"WEAKNESS_TRIVY_ENABLED", "WEAKNESS_TRIVY_BINARY", "WEAKNESS_TRIVY_CACHE_DIR",
		"WEAKNESS_TRIVY_CONCURRENCY", "WEAKNESS_TRIVY_TIMEOUT", "WEAKNESS_TRIVY_SEVERITIES",
		"WEAKNESS_TRIVY_IGNORE_UNFIXED", "WEAKNESS_SCOUT_ENABLED", "WEAKNESS_SCOUT_BINARY",
		"WEAKNESS_SCOUT_TIMEOUT", "WEAKNESS_HOSTS",
	} {
		value, present := os.LookupEnv(key)
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if present {
				os.Setenv(key, value)
			} else {
				os.Unsetenv(key)
			}
		})
	}
}

func TestLoadDefaults(t *testing.T) {
	cleanEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":8080" || cfg.DataDir != "/data" || cfg.Schedule != "0 3 * * *" || cfg.KeepScans != 30 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.Auth.Username != "admin" || cfg.Auth.Password != "" || cfg.Auth.AllowUnprotectedHostManagement {
		t.Fatalf("unexpected auth defaults: %+v", cfg.Auth)
	}
	if !cfg.Trivy.IsEnabled() || cfg.Trivy.Binary != "trivy" || cfg.Trivy.CacheDir != "/data/trivy-cache" ||
		cfg.Trivy.Concurrency != 2 || cfg.Trivy.Timeout != 15*time.Minute || cfg.Trivy.IgnoreUnfixed ||
		!reflect.DeepEqual(cfg.Trivy.Severities, []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}) {
		t.Fatalf("unexpected trivy defaults: %+v", cfg.Trivy)
	}
	if cfg.Scout.IsEnabled() || cfg.Scout.Binary != "docker" || cfg.Scout.Timeout != 15*time.Minute || len(cfg.Hosts) != 0 {
		t.Fatalf("unexpected scout or hosts defaults: %+v", cfg)
	}
}

func TestLoadOverrides(t *testing.T) {
	cleanEnv(t)
	for key, value := range map[string]string{
		"WEAKNESS_LISTEN": "127.0.0.1:8000", "WEAKNESS_DATA_DIR": "./local-data",
		"WEAKNESS_SCHEDULE": "0 * * * *", "WEAKNESS_KEEP_SCANS": "7", "GITHUB_TOKEN": "token",
		"WEAKNESS_USERNAME": "user", "WEAKNESS_PASSWORD": "password",
		"WEAKNESS_ALLOW_UNPROTECTED_HOST_MANAGEMENT": "true", "WEAKNESS_TRIVY_ENABLED": "false",
		"WEAKNESS_TRIVY_BINARY": "custom-trivy", "WEAKNESS_TRIVY_CACHE_DIR": "/custom/cache",
		"WEAKNESS_TRIVY_CONCURRENCY": "3", "WEAKNESS_TRIVY_TIMEOUT": "5m",
		"WEAKNESS_TRIVY_SEVERITIES": "high, critical", "WEAKNESS_TRIVY_IGNORE_UNFIXED": "true",
		"WEAKNESS_SCOUT_ENABLED": "true", "WEAKNESS_SCOUT_BINARY": "custom-docker",
		"WEAKNESS_SCOUT_TIMEOUT": "30s",
		"WEAKNESS_HOSTS":         `[{"name":"host","endpoint":"tcp://localhost:2376","tls_dir":"/certs"}]`,
	} {
		t.Setenv(key, value)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:8000" || cfg.DataDir != "./local-data" || cfg.Schedule != "0 * * * *" ||
		cfg.KeepScans != 7 || cfg.GitHubToken != "token" {
		t.Fatalf("unexpected overrides: %+v", cfg)
	}
	if cfg.Auth.Username != "user" || cfg.Auth.Password != "password" || !cfg.Auth.AllowUnprotectedHostManagement {
		t.Fatalf("unexpected auth overrides: %+v", cfg.Auth)
	}
	if cfg.Trivy.IsEnabled() || cfg.Trivy.Binary != "custom-trivy" || cfg.Trivy.CacheDir != "/custom/cache" ||
		cfg.Trivy.Concurrency != 3 || cfg.Trivy.Timeout != 5*time.Minute || !cfg.Trivy.IgnoreUnfixed ||
		!reflect.DeepEqual(cfg.Trivy.Severities, []string{"HIGH", "CRITICAL"}) {
		t.Fatalf("unexpected trivy overrides: %+v", cfg.Trivy)
	}
	if !cfg.Scout.IsEnabled() || cfg.Scout.Binary != "custom-docker" || cfg.Scout.Timeout != 30*time.Second ||
		len(cfg.Hosts) != 1 || cfg.Hosts[0].Name != "host" || cfg.Hosts[0].TLSDir != "/certs" {
		t.Fatalf("unexpected scout or hosts overrides: %+v", cfg)
	}
}

func TestLoadLocalDataAndEmptySeverities(t *testing.T) {
	cleanEnv(t)
	t.Setenv("WEAKNESS_DATA_DIR", "./data")
	t.Setenv("WEAKNESS_TRIVY_SEVERITIES", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Trivy.CacheDir != "data/trivy-cache" || len(cfg.Trivy.Severities) != 0 {
		t.Fatalf("unexpected defaults for overrides: %+v", cfg.Trivy)
	}
}

func TestLoadRejectsInvalidValues(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"WEAKNESS_DATA_DIR", ""},
		{"WEAKNESS_CONFIG", "config.yaml"},
		{"WEAKNESS_KEEP_SCANS", "0"},
		{"WEAKNESS_TRIVY_CONCURRENCY", "invalid"},
		{"WEAKNESS_TRIVY_TIMEOUT", "-1s"},
		{"WEAKNESS_SCOUT_TIMEOUT", "5"},
		{"WEAKNESS_SCOUT_ENABLED", "yes"},
		{"WEAKNESS_TRIVY_SEVERITIES", "HIGH,bad"},
		{"WEAKNESS_HOSTS", `null`},
		{"WEAKNESS_HOSTS", `[{"name":"x"}]`},
		{"WEAKNESS_HOSTS", `[{"name":"x","endpoint":"unix:///x","unknown":1}]`},
		{"WEAKNESS_HOSTS", `[{"name":"x","endpoint":"unix:///x"}] []`},
		{"WEAKNESS_HOSTS", `[{"name":"x","endpoint":"unix:///x"},{"name":"x","endpoint":"unix:///y"}]`},
	} {
		t.Run(tc.key+"/"+tc.value, func(t *testing.T) {
			cleanEnv(t)
			t.Setenv(tc.key, tc.value)
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("Load() error = %v, want error naming %s", err, tc.key)
			}
		})
	}
}
