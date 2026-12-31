package store

import (
	"os"
	"path/filepath"
	"testing"

	"weakness/internal/config"
)

func TestImportLegacyOnce(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.db")
	certs := filepath.Join(dir, "certs")
	if err := os.Mkdir(certs, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ca.pem", "cert.pem", "key.pem"} {
		if err := os.WriteFile(filepath.Join(certs, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	legacy := []config.Host{{Name: "old", Endpoint: "tcp://example:2376", TLSDir: certs}}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ImportLegacy(legacy); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	hosts, err := s.Hosts()
	if err != nil || len(hosts) != 1 || hosts[0].KeyPEM != "key.pem" {
		t.Fatalf("import: %+v %v", hosts, err)
	}
	if err := s.DeleteHost(hosts[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("database permissions: %v %v", info, err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := os.Remove(filepath.Join(certs, "key.pem")); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportLegacy(legacy); err != nil {
		t.Fatal(err)
	}
	hosts, err = s.Hosts()
	if err != nil || len(hosts) != 0 {
		t.Fatalf("deleted host reimported: %+v %v", hosts, err)
	}
}

func TestImportFailureRollsBack(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	legacy := []config.Host{{Name: "first", Endpoint: "unix:///a"}, {Name: "bad", Endpoint: "tcp://bad", TLSDir: "/nonexistent"}}
	if err := s.ImportLegacy(legacy); err == nil {
		t.Fatal("expected import failure")
	}
	if hosts, err := s.Hosts(); err != nil || len(hosts) != 0 {
		t.Fatalf("partial import: %+v %v", hosts, err)
	}
	if err := s.ImportLegacy(legacy[:1]); err != nil {
		t.Fatal(err)
	}
	if hosts, err := s.Hosts(); err != nil || len(hosts) != 1 {
		t.Fatalf("retry: %+v %v", hosts, err)
	}
}
