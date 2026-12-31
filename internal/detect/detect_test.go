package detect

import (
	"os"
	"testing"
)

func index(fs []Found) map[string]Found {
	m := map[string]Found{}
	for _, f := range fs {
		m[f.Product] = f
	}
	return m
}

func TestFromImageFrankenPHP(t *testing.T) {
	got := index(FromImage(Image{
		Ref: "dunglas/frankenphp:1-php8.4",
		Env: []string{"PATH=/usr/bin", "PHP_VERSION=8.4.28"},
		Labels: map[string]string{
			"org.opencontainers.image.title":   "FrankenPHP",
			"org.opencontainers.image.version": "v1.13.6",
		},
	}))
	if got["php"].Version != "8.4.28" || got["php"].Source != "env:PHP_VERSION" {
		t.Errorf("php = %+v", got["php"])
	}
	if got["frankenphp"].Version != "1.13.6" {
		t.Errorf("frankenphp = %+v", got["frankenphp"])
	}
}

func TestFromImageEnvSuffixes(t *testing.T) {
	got := index(FromImage(Image{
		Ref: "registry.local/app/db:prod",
		Env: []string{"PG_VERSION=17.2-1.pgdg120+1", "MARIADB_VERSION=1:11.4.4+maria~ubu2404"},
	}))
	if got["postgresql"].Version != "17.2" || got["mariadb"].Version != "11.4.4" {
		t.Errorf("got %+v", got)
	}
}

func TestFromImageNodeAndGo(t *testing.T) {
	got := index(FromImage(Image{
		Ref: "node:22-alpine",
		Env: []string{"NODE_VERSION=22.14.0"},
	}))
	if got["nodejs"].Version != "22.14.0" || got["nodejs"].Source != "env:NODE_VERSION" {
		t.Errorf("nodejs = %+v", got["nodejs"])
	}

	got = index(FromImage(Image{
		Ref: "golang:1.25-alpine",
		Env: []string{"GOLANG_VERSION=1.25.0"},
	}))
	if got["go"].Version != "1.25.0" || got["go"].Source != "env:GOLANG_VERSION" {
		t.Errorf("go = %+v", got["go"])
	}
}

func TestFromImageHardenedNginx(t *testing.T) {
	got := index(FromImage(Image{
		Ref: "nginxinc/nginx-unprivileged:1.27-alpine",
		Env: []string{"NGINX_VERSION=1.27.3"},
	}))
	if got["nginx"].Version != "1.27.3" || got["nginx"].Source != "env:NGINX_VERSION" {
		t.Errorf("nginx = %+v", got["nginx"])
	}
}

func TestFromImageTagFallback(t *testing.T) {
	got := index(FromImage(Image{Ref: "dunglas/frankenphp:1.12.0-php8.3-alpine"}))
	if got["frankenphp"].Version != "1.12.0" || got["php"].Version != "8.3" {
		t.Errorf("got %+v", got)
	}
	if len(FromImage(Image{Ref: "myapp:latest"})) != 0 {
		t.Error("expected nothing for unknown image")
	}
	if got := index(FromImage(Image{Ref: "localhost:5000/postgres:16"})); got["postgresql"].Version != "16" {
		t.Errorf("registry with port: %+v", got)
	}
}

func TestFromSBOM(t *testing.T) {
	raw, err := os.ReadFile("testdata/frankenphp.cdx.json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := FromSBOM(raw)
	if err != nil {
		t.Fatal(err)
	}
	m := index(got)
	if m["debian"].Version != "13.7" || m["caddy"].Version != "2.11.9" {
		t.Errorf("got %+v", got)
	}
}
