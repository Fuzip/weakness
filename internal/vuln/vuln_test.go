package vuln

import (
	"os"
	"reflect"
	"slices"
	"testing"
)

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseOSVMergesAliases(t *testing.T) {
	vs, err := ParseOSV(read(t, "osv-frankenphp-1.0.0.json"), "github.com/dunglas/frankenphp", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 4 {
		t.Fatalf("want 4 merged vulns, got %d: %+v", len(vs), vs)
	}
	ids := map[string]string{}
	for _, v := range vs {
		ids[v.ID] = v.Severity
		if v.Fixed == "" {
			t.Errorf("%s has no fixed version", v.ID)
		}
	}
	if ids["CVE-2026-24895"] != "HIGH" || ids["GHSA-x9p2-77v6-6vhf"] != "CRITICAL" {
		t.Errorf("ids = %v", ids)
	}
}

func TestParseTrivyJSON(t *testing.T) {
	vs, err := ParseTrivyJSON(read(t, "trivy-php81.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) == 0 {
		t.Fatal("expected vulnerabilities in php:8.1-fpm-alpine")
	}
	for _, v := range vs {
		if v.ID == "" || v.Package == "" || v.Source != "trivy" {
			t.Fatalf("bad vuln %+v", v)
		}
	}
}

func TestParseTrivyJSONIgnoresTemporaryVulnerabilities(t *testing.T) {
	raw := []byte(`{
		"Results": [{
			"Target": "alpine:latest",
			"Vulnerabilities": [
				{"VulnerabilityID": "TEMP-2026-0001", "PkgName": "busybox"},
				{"VulnerabilityID": "CVE-2026-0001", "PkgName": "openssl"}
			]
		}]
	}`)

	vs, err := ParseTrivyJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 1 || vs[0].ID != "CVE-2026-0001" {
		t.Fatalf("parsed vulnerabilities = %+v, want only the CVE", vs)
	}
}

func TestTrivyScanArgsFilters(t *testing.T) {
	t.Run("with filters", func(t *testing.T) {
		trivy := &Trivy{
			Severities:    []string{"CRITICAL", "HIGH"},
			IgnoreUnfixed: true,
		}
		got := trivy.scanArgs("report.json")
		want := []string{"sbom", "--cache-backend", "memory", "--format", "json", "--scanners", "vuln",
			"--skip-db-update", "--severity", "CRITICAL,HIGH", "--ignore-unfixed", "report.json"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("scan args = %v, want %v", got, want)
		}
	})

	t.Run("without filters", func(t *testing.T) {
		got := (&Trivy{}).scanArgs("report.json")
		if slices.Contains(got, "--severity") || slices.Contains(got, "--ignore-unfixed") {
			t.Fatalf("unexpected filter args: %v", got)
		}
	})
}

func TestParseScoutSARIF(t *testing.T) {
	raw := []byte(`{
		"runs": [{
			"results": [{
				"ruleId": "CVE-2025-1234",
				"message": {
					"text": "Vulnerability    :CVE-2025-1234\nSeverity         :HIGH\nPackage          :pkg:apk/alpine/busybox@1.36.0\nFixed version    :1.36.1\n"
				}
			}]
		}]
	}`)

	vs, err := ParseScoutSARIF(raw, "alpine:latest")
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 1 {
		t.Fatalf("got %d vulnerabilities, want 1", len(vs))
	}
	if got := vs[0]; got.ID != "CVE-2025-1234" || got.Severity != "HIGH" ||
		got.Package != "pkg:apk/alpine/busybox@1.36.0" || got.Fixed != "1.36.1" ||
		got.Source != "scout" || got.Target != "alpine:latest" {
		t.Fatalf("parsed Scout vulnerability = %+v", got)
	}
}
