package scan

import (
	"testing"

	"weakness/internal/config"
	"weakness/internal/detect"
	"weakness/internal/dockerapi"
	"weakness/internal/model"
)

func TestBuildAppsGroupsAndMergesComponents(t *testing.T) {
	php := dockerapi.Image{ID: "sha256:php"}
	php.Config.Env = []string{"PHP_VERSION=8.1.34"}
	nginx := dockerapi.Image{ID: "sha256:nginx"}
	nginx.Config.Env = []string{"NGINX_VERSION=1.24.0"}

	inv := hostInventory{
		host: config.Host{Name: "srv"},
		containers: []dockerapi.Container{
			{ID: "aaaaaaaaaaaa01", Names: []string{"/legacy-php-1"}, Image: "php:8.1-fpm", ImageID: php.ID,
				Labels: map[string]string{labelProject: "legacy", labelService: "php"}},
			{ID: "aaaaaaaaaaaa02", Names: []string{"/legacy-php-2"}, Image: "php:8.1-fpm", ImageID: php.ID,
				Labels: map[string]string{labelProject: "legacy", labelService: "php"}},
			{ID: "aaaaaaaaaaaa03", Names: []string{"/legacy-web-1"}, Image: "nginx:1.24", ImageID: nginx.ID,
				Labels: map[string]string{labelProject: "legacy"}},
			{ID: "aaaaaaaaaaaa04", Names: []string{"/worker"}, Image: "php:8.1-fpm", ImageID: php.ID,
				Labels: map[string]string{labelProject: "legacy", LabelApp: "example-app"}},
		},
		images: map[string]dockerapi.Image{php.ID: php, nginx.ID: nginx},
	}
	images := map[string]*imageResult{
		php.ID: {found: []detect.Found{{Product: "alpine-linux", Version: "3.21.5", Source: "sbom"}},
			vulns: []model.Vuln{{ID: "CVE-1", Severity: "HIGH", Package: "openssl", Installed: "3.0", Source: "trivy"}}},
	}

	apps := buildApps(inv, images)
	if len(apps) != 2 || apps[0].Name != "example-app" || apps[1].Name != "legacy" {
		t.Fatalf("apps = %+v", apps)
	}
	legacy := apps[1]
	if len(legacy.Containers) != 3 {
		t.Errorf("legacy containers = %d", len(legacy.Containers))
	}
	got := map[string]model.Component{}
	for _, c := range legacy.Components {
		got[c.Product] = c
	}
	if got["php"].Version != "8.1.34" || len(got["php"].Containers) != 2 {
		t.Errorf("php = %+v", got["php"])
	}
	if got["nginx"].Version != "1.24.0" || got["alpine-linux"].Source != "sbom" {
		t.Errorf("components = %+v", legacy.Components)
	}
	if len(legacy.Vulns) != 2 { // same CVE seen in 2 containers: deduped later in Run
		t.Errorf("vulns before dedupe = %d", len(legacy.Vulns))
	}
	if d := dedupe(legacy.Vulns); len(d) != 1 {
		t.Errorf("vulns after dedupe = %d", len(d))
	}
}

func TestVulnStatusOnlyCountsFixable(t *testing.T) {
	if s := vulnStatus([]model.Vuln{{Severity: "CRITICAL"}}); s != model.StatusOK {
		t.Errorf("unfixable critical = %s", s)
	}
	if s := vulnStatus([]model.Vuln{{Severity: "HIGH", Fixed: "1.2"}}); s != model.StatusWarn {
		t.Errorf("fixable high = %s", s)
	}
	if s := vulnStatus([]model.Vuln{{Severity: "HIGH", Fixed: "1"}, {Severity: "CRITICAL", Fixed: "2"}}); s != model.StatusBad {
		t.Errorf("fixable critical = %s", s)
	}
}
