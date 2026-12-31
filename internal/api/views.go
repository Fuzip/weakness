package api

import (
	"sort"
	"strings"

	"weakness/internal/model"
	"weakness/internal/store"
)

// Overview is the payload of GET /api/scans/{id|latest}.
type Overview struct {
	Scan       *ScanInfo   `json:"scan"`
	Latest     bool        `json:"latest"`
	Stats      Stats       `json:"stats"`
	Hosts      []HostInfo  `json:"hosts"`
	HostErrors []HostError `json:"host_errors"`
	Warnings   []string    `json:"warnings"`
	Apps       []AppRow    `json:"apps"`
}

// HostInfo is the metadata shown for one Docker host.
type HostInfo struct {
	Name          string `json:"name"`
	DockerVersion string `json:"docker_version,omitempty"`
	Error         string `json:"error,omitempty"`
}

// Stats are the figures shown in the dashboard tiles.
type Stats struct {
	Apps            int `json:"apps"`
	Hosts           int `json:"hosts"`
	HostErrors      int `json:"host_errors"`
	EOL             int `json:"eol"`
	Outdated        int `json:"outdated"`
	CriticalFixable int `json:"critical_fixable"`
	Critical        int `json:"critical"`
	High            int `json:"high"`
}

// HostError is a host that could not be inventoried.
type HostError struct {
	Name  string `json:"name"`
	Error string `json:"error"`
}

// AppRow is one line of the applications table.
type AppRow struct {
	Name       string          `json:"name"`
	Host       string          `json:"host"`
	Status     model.Status    `json:"status"`
	Containers int             `json:"containers"`
	Components []ComponentView `json:"components"`
	Summary    SummaryView     `json:"summary"`
	// Search is a lower-case string the frontend filters on.
	Search string `json:"search"`
}

// ComponentView is a component with its pre-formatted texts.
type ComponentView struct {
	model.Component
	Support string `json:"support"`
	Tooltip string `json:"tooltip"`
}

// SummaryView is a vulnerability summary with its total.
type SummaryView struct {
	model.VulnSummary
	Total int `json:"total"`
}

// AppDetail is the payload of GET /api/apps/{host}/{app}.
type AppDetail struct {
	Scan       ScanInfo          `json:"scan"`
	Name       string            `json:"name"`
	Host       string            `json:"host"`
	Status     model.Status      `json:"status"`
	Containers []model.Container `json:"containers"`
	Components []ComponentView   `json:"components"`
	Vulns      []model.Vuln      `json:"vulns"`
	Summary    SummaryView       `json:"summary"`
}

func summaryView(s model.VulnSummary) SummaryView {
	return SummaryView{VulnSummary: s, Total: s.Total()}
}

func componentViews(cs []model.Component) []ComponentView {
	out := make([]ComponentView, 0, len(cs))
	for _, c := range cs {
		if c.Containers == nil {
			c.Containers = []string{}
		}
		out = append(out, ComponentView{Component: c, Support: supportText(c.Lifecycle), Tooltip: tooltip(c)})
	}
	return out
}

func buildOverview(sc *store.Scan, rep *model.Report, latest bool) Overview {
	ov := Overview{Latest: latest, Hosts: []HostInfo{}, HostErrors: []HostError{}, Warnings: []string{}, Apps: []AppRow{}}
	if sc != nil {
		info := scanInfo(sc)
		ov.Scan = &info
	}
	if rep == nil {
		return ov
	}
	ov.Stats.Hosts = len(rep.Hosts)
	if rep.Errors != nil {
		ov.Warnings = rep.Errors
	}
	for hi := range rep.Hosts {
		h := &rep.Hosts[hi]
		ov.Hosts = append(ov.Hosts, HostInfo{Name: h.Name, DockerVersion: h.DockerVersion, Error: h.Error})
		if h.Error != "" {
			ov.Stats.HostErrors++
			ov.HostErrors = append(ov.HostErrors, HostError{Name: h.Name, Error: h.Error})
		}
		for ai := range h.Apps {
			a := &h.Apps[ai]
			ov.Stats.Apps++
			parts := []string{a.Name, a.Host}
			for _, c := range a.Components {
				parts = append(parts, c.Product+" "+c.Version)
				if c.Lifecycle != nil && c.Lifecycle.EOL {
					ov.Stats.EOL++
				} else if c.Lifecycle != nil && c.Lifecycle.Known && !c.Lifecycle.PatchUpToDate {
					ov.Stats.Outdated++
				}
			}
			for _, c := range a.Containers {
				parts = append(parts, c.Name, c.Image)
			}
			ov.Stats.Critical += a.Summary.Critical
			ov.Stats.High += a.Summary.High
			for _, v := range a.Vulns {
				if v.Severity == "CRITICAL" && v.Fixed != "" {
					ov.Stats.CriticalFixable++
				}
			}
			ov.Apps = append(ov.Apps, AppRow{
				Name:       a.Name,
				Host:       a.Host,
				Status:     a.Status,
				Containers: len(a.Containers),
				Components: componentViews(a.Components),
				Summary:    summaryView(a.Summary),
				Search:     strings.ToLower(strings.Join(parts, " ")),
			})
		}
	}
	sort.SliceStable(ov.Apps, func(i, j int) bool {
		ri, rj := ov.Apps[i].Status.Rank(), ov.Apps[j].Status.Rank()
		if ri != rj {
			return ri > rj
		}
		return strings.ToLower(ov.Apps[i].Name) < strings.ToLower(ov.Apps[j].Name)
	})
	return ov
}

func buildAppDetail(sc *store.Scan, a *model.App) AppDetail {
	d := AppDetail{
		Name:       a.Name,
		Host:       a.Host,
		Status:     a.Status,
		Containers: a.Containers,
		Components: componentViews(a.Components),
		Vulns:      a.Vulns,
		Summary:    summaryView(a.Summary),
	}
	if sc != nil {
		d.Scan = scanInfo(sc)
	}
	if d.Containers == nil {
		d.Containers = []model.Container{}
	}
	if d.Vulns == nil {
		d.Vulns = []model.Vuln{}
	}
	return d
}

func tooltip(c model.Component) string {
	lc := c.Lifecycle
	if lc == nil || !lc.Known {
		if lc != nil && lc.Note != "" {
			return lc.Note
		}
		return "unknown lifecycle"
	}
	parts := []string{"cycle " + lc.Cycle}
	if lc.LatestInCycle != "" {
		parts = append(parts, "latest patch "+lc.LatestInCycle)
	}
	if lc.Latest != "" && !lc.MajorUpToDate {
		parts = append(parts, "latest version "+lc.Latest)
	}
	parts = append(parts, supportText(lc))
	if lc.Note != "" {
		parts = append(parts, lc.Note)
	}
	return strings.Join(parts, " · ")
}

func supportText(lc *model.Lifecycle) string {
	if lc == nil || !lc.Known {
		return "unknown"
	}
	d := lc.EOLDate
	switch {
	case lc.EOL && d != "":
		return "EOL since " + d
	case lc.EOL:
		return "EOL"
	case lc.LTS && d != "":
		return "LTS, supported until " + d
	case lc.LTS:
		return "LTS"
	case d != "":
		return "supported until " + d
	case lc.Source == "github":
		return "no published end date"
	}
	return "supported"
}
