package store

import (
	"path/filepath"
	"testing"
	"time"

	"weakness/internal/model"
)

func TestRoundTrip(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if sc, rep, err := s.Latest(); err != nil || sc != nil || rep != nil {
		t.Fatalf("empty store: %v %v %v", sc, rep, err)
	}
	for i := 0; i < 3; i++ {
		id, err := s.Begin(time.Now())
		if err != nil {
			t.Fatal(err)
		}
		rep := &model.Report{Hosts: []model.HostReport{{Name: "srv", Apps: []model.App{{Name: "app", Status: model.StatusOK}}}}}
		rep.Hosts[0].Apps[0].Name = []string{"a", "b", "c"}[i]
		if err := s.Finish(id, rep, "ok", ""); err != nil {
			t.Fatal(err)
		}
	}
	sc, rep, err := s.Latest()
	if err != nil || sc.Status != "ok" || rep.Hosts[0].Apps[0].Name != "c" {
		t.Fatalf("latest: %+v %+v %v", sc, rep, err)
	}
	if err := s.Prune(2); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.List(10); len(l) != 2 {
		t.Fatalf("after prune: %d scans", len(l))
	}
}
