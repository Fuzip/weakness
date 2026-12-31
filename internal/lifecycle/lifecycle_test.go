package lifecycle

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"weakness/internal/model"
)

var now = time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)

func load(t *testing.T, name string) *Product {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var w struct {
		Result Product `json:"result"`
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		t.Fatal(err)
	}
	return &w.Result
}

func TestPHP(t *testing.T) {
	php := load(t, "php")
	cases := []struct {
		v      string
		status model.Status
		cycle  string
	}{
		{"8.1.34", model.StatusBad, "8.1"},  // EOL
		{"8.5.12", model.StatusOK, "8.5"},   // latest patch
		{"8.5.3", model.StatusWarn, "8.5"},  // patch missing
		{"8.4.28", model.StatusOK, "8.4"},   // newer than endoflife.date knows
		{"8.2.35", model.StatusWarn, "8.2"}, // EOL in < 6 months
		{"8.3", model.StatusOK, "8.3"},      // tag only, patch unknown
	}
	for _, c := range cases {
		lc := EvaluateReleases(php.Releases, c.v, now)
		if got := StatusOf(lc, now); got != c.status || lc.Cycle != c.cycle {
			t.Errorf("php %s: status %s cycle %q, want %s %q (%+v)", c.v, got, lc.Cycle, c.status, c.cycle, lc)
		}
	}
	if lc := EvaluateReleases(php.Releases, "8.1.34", now); lc.ProductHasLTS || lc.EOLDate != "2025-12-31" {
		t.Errorf("php has no LTS, got %+v", lc)
	}
	if got := load(t, "php").CPEs(); len(got) == 0 || got[0] != "cpe:2.3:a:php:php" {
		t.Errorf("CPEs = %v", got)
	}
}

func TestPostgresMajorOnlyCycles(t *testing.T) {
	pg := load(t, "postgresql")
	lc := EvaluateReleases(pg.Releases, "13.4", now)
	if lc.Cycle != "13" || !lc.EOL || lc.MajorUpToDate {
		t.Errorf("pg 13.4: %+v", lc)
	}
	lc = EvaluateReleases(pg.Releases, "17.12", now)
	if lc.Cycle != "17" || lc.EOL || !lc.PatchUpToDate || lc.Latest != "19.0" {
		t.Errorf("pg 17.12: %+v", lc)
	}
}

func TestSymfonyLTS(t *testing.T) {
	sf := load(t, "symfony")
	lc := EvaluateReleases(sf.Releases, "6.4.50", now)
	if !lc.LTS || !lc.ProductHasLTS || StatusOf(lc, now) != model.StatusOK {
		t.Errorf("symfony 6.4: %+v", lc)
	}
}

func TestGitHub(t *testing.T) {
	if lc := EvaluateGitHub("v1.13.6", "1.13.6"); !lc.PatchUpToDate || StatusOf(lc, now) != model.StatusOK {
		t.Errorf("up to date: %+v", lc)
	}
	if lc := EvaluateGitHub("v1.13.6", "1.12.0"); lc.PatchUpToDate || lc.MajorUpToDate {
		t.Errorf("old: %+v", lc)
	}
	if lc := EvaluateGitHub("v1.13.6", "1"); !lc.PatchUpToDate {
		t.Errorf("tag 1: %+v", lc)
	}
}
