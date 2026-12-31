// Package store persists scan reports in SQLite (one gzipped JSON snapshot per scan).
package store

import (
	"bytes"
	"compress/gzip"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	_ "modernc.org/sqlite"

	"weakness/internal/model"
)

// Store wraps the SQLite database.
type Store struct{ db *sql.DB }

// Scan is the metadata of one scan run.
type Scan struct {
	ID         int64
	StartedAt  time.Time
	FinishedAt *time.Time
	Status     string // running, ok, partial, failed
	Error      string
}

const schema = `
CREATE TABLE IF NOT EXISTS scans (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	started_at  TIMESTAMP NOT NULL,
	finished_at TIMESTAMP,
	status      TEXT NOT NULL,
	error       TEXT NOT NULL DEFAULT '',
	report      BLOB
);
CREATE INDEX IF NOT EXISTS scans_status ON scans(status, id);
CREATE TABLE IF NOT EXISTS hosts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL UNIQUE,
	endpoint TEXT NOT NULL,
	ca_pem TEXT NOT NULL DEFAULT '',
	cert_pem TEXT NOT NULL DEFAULT '',
	key_pem TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
`

// Open opens (and migrates) the database at path.
func Open(path string) (*Store, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Chmod(path+suffix, 0o600); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	// Scans left "running" were interrupted by a restart.
	if _, err := db.Exec(`UPDATE scans SET status='failed', error='interrupted (restart)' WHERE status='running'`); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Begin records a running scan and returns its id.
func (s *Store) Begin(started time.Time) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO scans(started_at, status) VALUES(?, 'running')`, started.UTC())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// Finish stores the report of scan id.
func (s *Store) Finish(id int64, rep *model.Report, status, errMsg string) error {
	var blob []byte
	if rep != nil {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if err := json.NewEncoder(zw).Encode(rep); err != nil {
			return err
		}
		if err := zw.Close(); err != nil {
			return err
		}
		blob = buf.Bytes()
	}
	_, err := s.db.Exec(`UPDATE scans SET finished_at=?, status=?, error=?, report=? WHERE id=?`,
		time.Now().UTC(), status, errMsg, blob, id)
	return err
}

// Latest returns the most recent scan that produced a report.
func (s *Store) Latest() (*Scan, *model.Report, error) {
	row := s.db.QueryRow(`SELECT id FROM scans WHERE report IS NOT NULL ORDER BY id DESC LIMIT 1`)
	var id int64
	if err := row.Scan(&id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	return s.Get(id)
}

// Get returns one scan and its report.
func (s *Store) Get(id int64) (*Scan, *model.Report, error) {
	row := s.db.QueryRow(`SELECT id, started_at, finished_at, status, error, report FROM scans WHERE id=?`, id)
	var sc Scan
	var finished sql.NullTime
	var blob []byte
	if err := row.Scan(&sc.ID, &sc.StartedAt, &finished, &sc.Status, &sc.Error, &blob); err != nil {
		return nil, nil, err
	}
	if finished.Valid {
		sc.FinishedAt = &finished.Time
	}
	if len(blob) == 0 {
		return &sc, nil, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(blob))
	if err != nil {
		return nil, nil, err
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		return nil, nil, err
	}
	var rep model.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, nil, err
	}
	return &sc, &rep, nil
}

// List returns the most recent scans, newest first.
func (s *Store) List(limit int) ([]Scan, error) {
	rows, err := s.db.Query(`SELECT id, started_at, finished_at, status, error FROM scans ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Scan{}
	for rows.Next() {
		var sc Scan
		var finished sql.NullTime
		if err := rows.Scan(&sc.ID, &sc.StartedAt, &finished, &sc.Status, &sc.Error); err != nil {
			return nil, err
		}
		if finished.Valid {
			sc.FinishedAt = &finished.Time
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// Prune deletes all but the keep most recent scans.
func (s *Store) Prune(keep int) error {
	_, err := s.db.Exec(`DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY id DESC LIMIT ?)`, keep)
	return err
}
