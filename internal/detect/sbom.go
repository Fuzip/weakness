package detect

import (
	"encoding/json"
	"strings"

	"weakness/internal/version"
)

// purlProducts maps package URLs (prefix up to "@") found in a CycloneDX SBOM to product ids.
var purlProducts = map[string]string{
	"pkg:composer/symfony/http-kernel":           "symfony",
	"pkg:composer/symfony/symfony":               "symfony",
	"pkg:composer/laravel/framework":             "laravel",
	"pkg:composer/drupal/core":                   "drupal",
	"pkg:golang/github.com/caddyserver/caddy/v2": "caddy",
	"pkg:npm/next":                               "nextjs",
}

// osProducts maps CycloneDX operating-system names to endoflife.date product ids.
var osProducts = map[string]string{
	"debian":    "debian",
	"alpine":    "alpine-linux",
	"ubuntu":    "ubuntu",
	"rhel":      "rhel",
	"rocky":     "rocky-linux",
	"almalinux": "almalinux",
}

type cdxDoc struct {
	Metadata struct {
		Component cdxComponent `json:"component"`
	} `json:"metadata"`
	Components []cdxComponent `json:"components"`
}

type cdxComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Purl    string `json:"purl"`
}

// FromSBOM detects the OS and well-known frameworks from a Trivy CycloneDX SBOM.
func FromSBOM(raw []byte) ([]Found, error) {
	var doc cdxDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := []Found{}
	seen := map[string]bool{}
	for _, c := range doc.Components {
		var product string
		switch {
		case c.Type == "operating-system":
			product = osProducts[strings.ToLower(c.Name)]
		case c.Purl != "":
			base, _, _ := strings.Cut(c.Purl, "@")
			product = purlProducts[base]
		}
		v := version.Normalize(c.Version)
		if product == "" || v == "" || seen[product] {
			continue
		}
		seen[product] = true
		out = append(out, Found{product, v, "sbom"})
	}
	return out, nil
}
