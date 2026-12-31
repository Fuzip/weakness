package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"weakness/internal/config"
)

type Host struct {
	ID int64
	config.Host
}

func (s *Store) Hosts() ([]Host, error) {
	rows, err := s.db.Query(`SELECT id, name, endpoint, ca_pem, cert_pem, key_pem FROM hosts ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hosts := []Host{}
	for rows.Next() {
		var h Host
		if err := rows.Scan(&h.ID, &h.Name, &h.Endpoint, &h.CAPEM, &h.CertPEM, &h.KeyPEM); err != nil {
			return nil, err
		}
		hosts = append(hosts, h)
	}
	return hosts, rows.Err()
}

func (s *Store) Host(id int64) (Host, error) {
	var h Host
	err := s.db.QueryRow(`SELECT id, name, endpoint, ca_pem, cert_pem, key_pem FROM hosts WHERE id=?`, id).
		Scan(&h.ID, &h.Name, &h.Endpoint, &h.CAPEM, &h.CertPEM, &h.KeyPEM)
	return h, err
}

func (s *Store) CreateHost(h config.Host) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO hosts(name, endpoint, ca_pem, cert_pem, key_pem) VALUES(?,?,?,?,?)`, h.Name, h.Endpoint, h.CAPEM, h.CertPEM, h.KeyPEM)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) UpdateHost(id int64, h config.Host) error {
	res, err := s.db.Exec(`UPDATE hosts SET name=?, endpoint=?, ca_pem=?, cert_pem=?, key_pem=? WHERE id=?`, h.Name, h.Endpoint, h.CAPEM, h.CertPEM, h.KeyPEM, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}

func (s *Store) DeleteHost(id int64) error {
	res, err := s.db.Exec(`DELETE FROM hosts WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}

// ImportLegacy imports configured hosts once, transactionally, including their TLS files.
func (s *Store) ImportLegacy(hosts []config.Host) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var done string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key='hosts_imported'`).Scan(&done)
	if err == nil {
		return tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	for _, h := range hosts {
		if h.TLSDir != "" {
			for _, f := range []struct {
				name string
				dest *string
			}{{"ca.pem", &h.CAPEM}, {"cert.pem", &h.CertPEM}, {"key.pem", &h.KeyPEM}} {
				b, err := os.ReadFile(filepath.Join(h.TLSDir, f.name))
				if err != nil {
					return fmt.Errorf("import host %s: %w", h.Name, err)
				}
				*f.dest = string(b)
			}
		}
		if _, err := tx.Exec(`INSERT INTO hosts(name, endpoint, ca_pem, cert_pem, key_pem) VALUES(?,?,?,?,?)`, h.Name, h.Endpoint, h.CAPEM, h.CertPEM, h.KeyPEM); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES('hosts_imported','1')`); err != nil {
		return err
	}
	return tx.Commit()
}
