// Package model holds the data structures produced by a scan and rendered by the dashboard.
package model

import "time"

// Status is the overall health colour of a component or an application.
type Status string

const (
	StatusOK      Status = "ok"      // up to date, supported, no critical CVE
	StatusWarn    Status = "warn"    // patch missing or HIGH CVE
	StatusBad     Status = "bad"     // EOL or CRITICAL CVE
	StatusUnknown Status = "unknown" // no lifecycle data
)

// Rank orders statuses from best to worst.
func (s Status) Rank() int {
	switch s {
	case StatusOK:
		return 0
	case StatusUnknown:
		return 1
	case StatusWarn:
		return 2
	case StatusBad:
		return 3
	}
	return 1
}

// Worst returns the worse of two statuses.
func Worst(a, b Status) Status {
	if b.Rank() > a.Rank() {
		return b
	}
	return a
}

// Report is the full result of one scan run.
type Report struct {
	StartedAt  time.Time    `json:"started_at"`
	FinishedAt time.Time    `json:"finished_at"`
	Hosts      []HostReport `json:"hosts"`
	Errors     []string     `json:"errors,omitempty"`
}

// HostReport is the inventory of one Docker host.
type HostReport struct {
	Name          string `json:"name"`
	Endpoint      string `json:"endpoint"`
	DockerVersion string `json:"docker_version,omitempty"`
	Error         string `json:"error,omitempty"`
	Apps          []App  `json:"apps"`
}

// App is a group of containers (usually one docker compose project).
type App struct {
	Name       string      `json:"name"`
	Host       string      `json:"host"`
	Containers []Container `json:"containers"`
	Components []Component `json:"components"`
	Vulns      []Vuln      `json:"vulns,omitempty"`
	Summary    VulnSummary `json:"summary"`
	Status     Status      `json:"status"`
}

// Container is one Docker container.
type Container struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Service string `json:"service,omitempty"`
	Image   string `json:"image"`
	ImageID string `json:"image_id"`
	State   string `json:"state"`
	Status  string `json:"status"`
}

// Component is a piece of software detected in an app (php, nginx, postgresql...).
type Component struct {
	Product    string     `json:"product"`
	Version    string     `json:"version"`
	Source     string     `json:"source"`
	Containers []string   `json:"containers"`
	Lifecycle  *Lifecycle `json:"lifecycle,omitempty"`
	Status     Status     `json:"status"`
}

// Lifecycle tells whether a version is up to date and supported.
type Lifecycle struct {
	Known         bool   `json:"known"`
	Source        string `json:"source"`
	Cycle         string `json:"cycle,omitempty"`
	LatestInCycle string `json:"latest_in_cycle,omitempty"`
	Latest        string `json:"latest,omitempty"`
	LatestCycle   string `json:"latest_cycle,omitempty"`
	PatchUpToDate bool   `json:"patch_up_to_date"`
	MajorUpToDate bool   `json:"major_up_to_date"`
	EOL           bool   `json:"eol"`
	EOLDate       string `json:"eol_date,omitempty"`
	LTS           bool   `json:"lts"`
	ProductHasLTS bool   `json:"product_has_lts"`
	Note          string `json:"note,omitempty"`
}

// Vuln is one known vulnerability affecting an app.
type Vuln struct {
	ID        string `json:"id"`
	Severity  string `json:"severity"`
	Package   string `json:"package"`
	Installed string `json:"installed"`
	Fixed     string `json:"fixed,omitempty"`
	Title     string `json:"title,omitempty"`
	URL       string `json:"url,omitempty"`
	Source    string `json:"source"` // trivy, scout, cve, or osv
	Target    string `json:"target,omitempty"`
}

// VulnSummary counts vulnerabilities by severity.
type VulnSummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
	Fixable  int `json:"fixable"`
}

// Total returns the total number of vulnerabilities.
func (s VulnSummary) Total() int { return s.Critical + s.High + s.Medium + s.Low + s.Unknown }

// Add counts one vulnerability.
func (s *VulnSummary) Add(v Vuln) {
	switch v.Severity {
	case "CRITICAL":
		s.Critical++
	case "HIGH":
		s.High++
	case "MEDIUM":
		s.Medium++
	case "LOW":
		s.Low++
	default:
		s.Unknown++
	}
	if v.Fixed != "" {
		s.Fixable++
	}
}

// SeverityRank orders severities, CRITICAL first.
func SeverityRank(s string) int {
	switch s {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM":
		return 2
	case "LOW":
		return 3
	}
	return 4
}
