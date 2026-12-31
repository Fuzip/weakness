// Package detect finds which software (and which version) an image ships.
package detect

import (
	"strings"

	"weakness/internal/version"
)

// Found is one detected product.
type Found struct {
	Product string
	Version string
	Source  string
}

// Image is the subset of image metadata detection needs.
type Image struct {
	Ref    string // image reference used by the container (dunglas/frankenphp:1-php8.4)
	Tags   []string
	Env    []string
	Labels map[string]string
}

// envProducts maps environment variables set by official images to product ids.
var envProducts = []struct{ env, product string }{
	{"PHP_VERSION", "php"},
	{"NGINX_VERSION", "nginx"},
	{"PG_VERSION", "postgresql"},
	{"MYSQL_VERSION", "mysql"},
	{"MARIADB_VERSION", "mariadb"},
	{"REDIS_VERSION", "redis"},
	{"VALKEY_VERSION", "valkey"},
	{"NODE_VERSION", "nodejs"},
	{"GOLANG_VERSION", "go"},
	{"HTTPD_VERSION", "apache-http-server"},
	{"CADDY_VERSION", "caddy"},
	{"FRANKENPHP_VERSION", "frankenphp"},
	{"RABBITMQ_VERSION", "rabbitmq"},
	{"MONGO_VERSION", "mongodb"},
	{"MEMCACHED_VERSION", "memcached"},
	{"ELASTIC_VERSION", "elasticsearch"},
	{"TRAEFIK_VERSION", "traefik"},
}

// repoProducts maps image repository names (last path element) to product ids,
// used as a fallback when the version only appears in the tag.
var repoProducts = map[string]string{
	"php":           "php",
	"nginx":         "nginx",
	"postgres":      "postgresql",
	"postgis":       "postgresql",
	"mysql":         "mysql",
	"mariadb":       "mariadb",
	"redis":         "redis",
	"valkey":        "valkey",
	"node":          "nodejs",
	"golang":        "go",
	"httpd":         "apache-http-server",
	"caddy":         "caddy",
	"frankenphp":    "frankenphp",
	"rabbitmq":      "rabbitmq",
	"mongo":         "mongodb",
	"memcached":     "memcached",
	"elasticsearch": "elasticsearch",
	"traefik":       "traefik",
	"alpine":        "alpine-linux",
	"debian":        "debian",
	"ubuntu":        "ubuntu",
}

// titleProducts maps org.opencontainers.image.title values (lower case) to product ids.
var titleProducts = map[string]string{
	"frankenphp": "frankenphp",
	"caddy":      "caddy",
	"traefik":    "traefik",
}

// FromImage detects products from image env vars, OCI labels and tags.
// A product found by a more precise source is not overridden by a less precise one.
func FromImage(img Image) []Found {
	out := []Found{}
	seen := map[string]bool{}
	add := func(f Found) {
		if f.Version == "" || seen[f.Product] {
			return
		}
		seen[f.Product] = true
		out = append(out, f)
	}

	env := map[string]string{}
	for _, kv := range img.Env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	for _, ep := range envProducts {
		if v, ok := env[ep.env]; ok {
			add(Found{ep.product, version.Normalize(v), "env:" + ep.env})
		}
	}

	if title := strings.ToLower(img.Labels["org.opencontainers.image.title"]); title != "" {
		if p, ok := titleProducts[title]; ok {
			add(Found{p, version.Normalize(img.Labels["org.opencontainers.image.version"]), "label:org.opencontainers.image.version"})
		}
	}

	refs := append([]string{img.Ref}, img.Tags...)
	for _, ref := range refs {
		for _, f := range fromRef(ref) {
			add(f)
		}
	}
	return out
}

// fromRef parses "dunglas/frankenphp:1.13.6-php8.5-bookworm" style references.
func fromRef(ref string) []Found {
	if ref == "" || strings.HasPrefix(ref, "sha256:") {
		return nil
	}
	ref, _, _ = strings.Cut(ref, "@")
	repo, tag := ref, ""
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		repo, tag = ref[:i], ref[i+1:]
	}
	name := repo[strings.LastIndex(repo, "/")+1:]
	product, ok := repoProducts[name]
	if !ok || tag == "" {
		return nil
	}
	src := "tag:" + ref
	out := []Found{}
	if v := version.Normalize(tag); v != "" {
		out = append(out, Found{product, v, src})
	}
	// frankenphp tags embed the PHP version: 1.13.6-php8.5
	if product == "frankenphp" {
		for _, part := range strings.Split(tag, "-") {
			if strings.HasPrefix(part, "php") {
				if v := version.Normalize(strings.TrimPrefix(part, "php")); v != "" {
					out = append(out, Found{"php", v, src})
				}
			}
		}
	}
	return out
}
