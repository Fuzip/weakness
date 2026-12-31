package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"weakness/internal/model"
)

// Scout runs the Docker Scout CLI plugin.
type Scout struct {
	Binary  string
	Timeout time.Duration
}

func (s *Scout) Version(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, s.Binary, "scout", "version").Output()
	return strings.TrimSpace(string(out)), err
}

// CVEs analyzes an image already available on the Docker host and parses Scout's SARIF output.
func (s *Scout) CVEs(ctx context.Context, env []string, image string) ([]model.Vuln, error) {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, s.Binary, "scout", "cves", "--format", "sarif", "local://"+image)
	cmd.Env = append(cleanEnv(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 800 {
			msg = msg[len(msg)-800:]
		}
		return nil, fmt.Errorf("docker scout cves: %w: %s", err, msg)
	}
	return ParseScoutSARIF(stdout.Bytes(), image)
}

type scoutSARIF struct {
	Runs []struct {
		Results []struct {
			RuleID  string `json:"ruleId"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
		} `json:"results"`
	} `json:"runs"`
}

var scoutField = regexp.MustCompile(`(?m)^\s*(Severity|Package|Fixed version)\s*:\s*(.+?)\s*$`)

// ParseScoutSARIF converts Docker Scout SARIF results into application vulnerabilities.
func ParseScoutSARIF(raw []byte, target string) ([]model.Vuln, error) {
	var report scoutSARIF
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, fmt.Errorf("parse docker scout SARIF: %w", err)
	}

	var out []model.Vuln
	for _, run := range report.Runs {
		for _, result := range run.Results {
			fields := map[string]string{}
			for _, match := range scoutField.FindAllStringSubmatch(result.Message.Text, -1) {
				fields[match[1]] = strings.TrimSpace(match[2])
			}
			severity := strings.ToUpper(fields["Severity"])
			if severity == "UNSPECIFIED" || severity == "" {
				severity = "UNKNOWN"
			}
			fixed := fields["Fixed version"]
			if strings.EqualFold(fixed, "not fixed") {
				fixed = ""
			}
			out = append(out, model.Vuln{
				ID:       result.RuleID,
				Severity: severity,
				Package:  fields["Package"],
				Fixed:    fixed,
				Title:    strings.TrimSpace(result.Message.Text),
				URL:      "https://scout.docker.com/v/" + result.RuleID,
				Source:   "scout",
				Target:   target,
			})
		}
	}
	return out, nil
}
