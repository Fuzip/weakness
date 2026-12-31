package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"weakness/internal/httpcache"
	"weakness/internal/model"
	"weakness/internal/version"
)

// OSVPackages maps product ids to their OSV package (ecosystem, name).
var OSVPackages = map[string][2]string{
	"frankenphp": {"Go", "github.com/dunglas/frankenphp"},
}

// OSV queries api.osv.dev.
type OSV struct {
	HTTP *httpcache.Client
}

// Query returns vulnerabilities for an OSV package at version v.
// GHSA/GO duplicates of the same issue are merged, preferring the CVE id.
func (o *OSV) Query(ctx context.Context, ecosystem, name, v string) ([]model.Vuln, error) {
	req, _ := json.Marshal(map[string]any{
		"package": map[string]string{"ecosystem": ecosystem, "name": name},
		"version": version.Normalize(v),
	})
	body, err := o.HTTP.Post(ctx, "https://api.osv.dev/v1/query", string(req))
	if err != nil {
		return nil, err
	}
	return ParseOSV(body, name, v)
}

// ParseOSV converts an OSV /v1/query response.
func ParseOSV(raw []byte, pkg, v string) ([]model.Vuln, error) {
	var r struct {
		Vulns []struct {
			ID       string   `json:"id"`
			Aliases  []string `json:"aliases"`
			Summary  string   `json:"summary"`
			Affected []struct {
				Ranges []struct {
					Events []map[string]string `json:"events"`
				} `json:"ranges"`
			} `json:"affected"`
			DatabaseSpecific struct {
				Severity string `json:"severity"`
			} `json:"database_specific"`
		} `json:"vulns"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("parse osv: %w", err)
	}
	byKey := map[string]*model.Vuln{}
	order := []string{}
	for _, item := range r.Vulns {
		ids := append([]string{item.ID}, item.Aliases...)
		key := ""
		for _, id := range ids {
			if strings.HasPrefix(id, "CVE-") {
				key = id
				break
			}
		}
		if key == "" {
			// Without a CVE, group GHSA and GO entries by any shared id.
			for _, id := range ids {
				if _, ok := byKey[id]; ok {
					key = id
					break
				}
			}
		}
		if key == "" {
			key = item.ID
		}
		vu, ok := byKey[key]
		if !ok {
			vu = &model.Vuln{ID: key, Severity: "UNKNOWN", Package: pkg, Installed: v, Source: "osv",
				URL: "https://osv.dev/vulnerability/" + item.ID}
			byKey[key] = vu
			order = append(order, key)
			for _, id := range ids {
				if _, taken := byKey[id]; !taken {
					byKey[id] = vu
				}
			}
		}
		if vu.Title == "" {
			vu.Title = item.Summary
		}
		if s := strings.ToUpper(item.DatabaseSpecific.Severity); s != "" && vu.Severity == "UNKNOWN" {
			if s == "MODERATE" {
				s = "MEDIUM"
			}
			vu.Severity = s
		}
		for _, a := range item.Affected {
			for _, rg := range a.Ranges {
				for _, ev := range rg.Events {
					if f := ev["fixed"]; f != "" && vu.Fixed == "" && version.Compare(v, f) < 0 {
						vu.Fixed = version.Normalize(f)
					}
				}
			}
		}
	}
	out := make([]model.Vuln, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	return out, nil
}
