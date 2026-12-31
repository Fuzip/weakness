// Package vuln finds known vulnerabilities: Trivy for image contents,
// OSV for runtimes Trivy cannot see.
package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"weakness/internal/model"
)

// Trivy runs the trivy binary.
type Trivy struct {
	Binary        string
	CacheDir      string
	Timeout       time.Duration
	Severities    []string
	IgnoreUnfixed bool
}

func (t *Trivy) run(ctx context.Context, env []string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, t.Timeout)
	defer cancel()
	args = append(args, "--cache-dir", t.CacheDir, "--quiet")
	cmd := exec.CommandContext(ctx, t.Binary, args...)
	cmd.Env = append(cleanEnv(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 800 {
			msg = msg[len(msg)-800:]
		}
		return nil, fmt.Errorf("trivy %s: %w: %s", args[0], err, msg)
	}
	return stdout.Bytes(), nil
}

// cleanEnv drops inherited DOCKER_* variables so each host gets exactly its own settings.
func cleanEnv() []string {
	out := []string{"TRIVY_NO_PROGRESS=true"}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "DOCKER_") {
			out = append(out, kv)
		}
	}
	return out
}

// Version returns `trivy --version` output.
func (t *Trivy) Version(ctx context.Context) (string, error) {
	out, err := exec.CommandContext(ctx, t.Binary, "--version").Output()
	return strings.TrimSpace(string(out)), err
}

// UpdateDB downloads the vulnerability database once per scan run.
func (t *Trivy) UpdateDB(ctx context.Context) error {
	_, err := t.run(ctx, nil, "image", "--download-db-only")
	return err
}

// SBOM exports imageID from the Docker daemon at endpoint (through the Docker API,
// no registry access needed) and writes a CycloneDX SBOM to out.
func (t *Trivy) SBOM(ctx context.Context, endpoint, tlsDir, imageID, out string) error {
	env := []string{"DOCKER_HOST=" + endpoint}
	if tlsDir != "" {
		env = append(env, "DOCKER_TLS_VERIFY=1", "DOCKER_CERT_PATH="+tlsDir)
	}
	tmp := out + ".tmp"
	// The memory cache backend avoids the fs cache lock, which would serialise parallel
	// trivy processes; SBOMs are already cached per image ID by the caller.
	if _, err := t.run(ctx, env, "image", "--image-src", "docker", "--cache-backend", "memory",
		"--format", "cyclonedx", "--output", tmp, imageID); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, out)
}

// ScanSBOM matches an SBOM against the (already downloaded) vulnerability database.
func (t *Trivy) ScanSBOM(ctx context.Context, sbomPath string) ([]model.Vuln, error) {
	args := t.scanArgs(sbomPath)
	out, err := t.run(ctx, nil, args...)
	if err != nil {
		return nil, err
	}
	return ParseTrivyJSON(out)
}

func (t *Trivy) scanArgs(sbomPath string) []string {
	args := []string{"sbom", "--cache-backend", "memory", "--format", "json", "--scanners", "vuln",
		"--skip-db-update"}
	if len(t.Severities) > 0 {
		args = append(args, "--severity", strings.Join(t.Severities, ","))
	}
	if t.IgnoreUnfixed {
		args = append(args, "--ignore-unfixed")
	}
	args = append(args, sbomPath)
	return args
}

// ParseTrivyJSON extracts vulnerabilities from `trivy --format json` output.
func ParseTrivyJSON(raw []byte) ([]model.Vuln, error) {
	var rep struct {
		Results []struct {
			Target          string `json:"Target"`
			Vulnerabilities []struct {
				VulnerabilityID  string `json:"VulnerabilityID"`
				PkgName          string `json:"PkgName"`
				InstalledVersion string `json:"InstalledVersion"`
				FixedVersion     string `json:"FixedVersion"`
				Severity         string `json:"Severity"`
				Title            string `json:"Title"`
				PrimaryURL       string `json:"PrimaryURL"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, fmt.Errorf("parse trivy output: %w", err)
	}
	out := []model.Vuln{}
	for _, r := range rep.Results {
		for _, v := range r.Vulnerabilities {
			if strings.HasPrefix(v.VulnerabilityID, "TEMP-") {
				continue
			}
			out = append(out, model.Vuln{
				ID:        v.VulnerabilityID,
				Severity:  strings.ToUpper(v.Severity),
				Package:   v.PkgName,
				Installed: v.InstalledVersion,
				Fixed:     v.FixedVersion,
				Title:     v.Title,
				URL:       v.PrimaryURL,
				Source:    "trivy",
				Target:    r.Target,
			})
		}
	}
	return out, nil
}
