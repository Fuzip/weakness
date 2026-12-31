// Package scan orchestrates one inventory run: Docker hosts → apps → versions → lifecycle → CVEs.
package scan

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"weakness/internal/config"
	"weakness/internal/detect"
	"weakness/internal/dockerapi"
	"weakness/internal/lifecycle"
	"weakness/internal/model"
	"weakness/internal/version"
	"weakness/internal/vuln"
)

// Labels a container can carry to steer the inventory.
const (
	LabelApp     = "weakness.app"    // force the application name
	LabelIgnore  = "weakness.ignore" // "true" excludes the container
	labelProject = "com.docker.compose.project"
	labelService = "com.docker.compose.service"
)

// Scanner runs scans. Trivy, Docker Scout and OSV may be nil to disable them.
type Scanner struct {
	Cfg       *config.Config
	Lifecycle *lifecycle.Checker
	Trivy     *vuln.Trivy
	Scout     *vuln.Scout
	OSV       *vuln.OSV
	Log       *slog.Logger

	progress atomic.Value // string
}

// Progress returns a human readable description of the current step.
func (s *Scanner) Progress() string {
	if v, ok := s.progress.Load().(string); ok {
		return v
	}
	return ""
}

func (s *Scanner) step(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	s.progress.Store(msg)
	s.Log.Info(msg)
}

type hostInventory struct {
	host          config.Host
	dockerVersion string
	containers    []dockerapi.Container
	images        map[string]dockerapi.Image
	err           error
}

type imageResult struct {
	found []detect.Found
	vulns []model.Vuln
}

type productVersion struct{ product, version string }

// Run performs a full scan. It always returns a report; errors are recorded inside it.
func (s *Scanner) Run(ctx context.Context) *model.Report {
	return s.RunHosts(ctx, s.Cfg.Hosts)
}

// RunHosts scans a stable snapshot of hosts.
func (s *Scanner) RunHosts(ctx context.Context, hosts []config.Host) *model.Report {
	rep := &model.Report{StartedAt: time.Now()}
	defer func() { rep.FinishedAt = time.Now(); s.progress.Store("") }()
	var errMu sync.Mutex
	addErr := func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		s.Log.Warn(msg)
		errMu.Lock()
		rep.Errors = append(rep.Errors, msg)
		errMu.Unlock()
	}

	// 1. Inventory every host in parallel.
	s.step("Inventorying %d host(s)", len(hosts))
	invs := make([]hostInventory, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			invs[i] = inventory(ctx, h)
		}()
	}
	wg.Wait()

	// 2. Images to analyse with Trivy, fetched from the first host that has them.
	type imageSource struct {
		host config.Host
		ref  string
	}
	sources := map[string]imageSource{}
	for _, inv := range invs {
		for _, c := range inv.containers {
			if _, ok := sources[c.ImageID]; !ok && c.ImageID != "" {
				sources[c.ImageID] = imageSource{inv.host, c.Image}
			}
		}
	}
	images := map[string]*imageResult{}
	for id := range sources {
		images[id] = &imageResult{}
	}
	if (s.Trivy != nil || s.Scout != nil) && len(sources) > 0 {
		if s.Trivy != nil {
			s.step("Updating Trivy database")
			if err := s.Trivy.UpdateDB(ctx); err != nil {
				addErr("trivy: database update: %v", err)
			}
		}
		ids := make([]string, 0, len(sources))
		for id := range sources {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		var done atomic.Int32
		sem := make(chan struct{}, s.Cfg.Trivy.Concurrency)
		for _, id := range ids {
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				src := sources[id]
				res := &imageResult{}
				if s.Trivy != nil {
					var err error
					res, err = s.analyseImage(ctx, src.host, id)
					if err != nil {
						addErr("%s: image %s: %v", src.host.Name, src.ref, err)
					}
				}
				if s.Scout != nil {
					env := []string{"DOCKER_HOST=" + src.host.Endpoint}
					if src.host.TLSDir != "" {
						env = append(env, "DOCKER_TLS_VERIFY=1", "DOCKER_CERT_PATH="+src.host.TLSDir)
					}
					vs, err := s.Scout.CVEs(ctx, env, src.ref)
					if err != nil {
						addErr("%s: Scout image %s: %v", src.host.Name, src.ref, err)
					} else {
						res.vulns = append(res.vulns, vs...)
					}
				}
				images[id] = res
				s.step("Image analysis %d/%d", done.Add(1), len(ids))
			}()
		}
		wg.Wait()
	}

	// 3. Build apps and their components.
	for _, inv := range invs {
		hr := model.HostReport{Name: inv.host.Name, Endpoint: inv.host.Endpoint, DockerVersion: inv.dockerVersion}
		if inv.err != nil {
			hr.Error = inv.err.Error()
			addErr("%s: %v", inv.host.Name, inv.err)
		}
		hr.Apps = buildApps(inv, images)
		rep.Hosts = append(rep.Hosts, hr)
	}

	// 4. Lifecycle and runtime CVEs, once per product/version.
	pvs := map[productVersion]bool{}
	for _, hr := range rep.Hosts {
		for _, a := range hr.Apps {
			for _, c := range a.Components {
				pvs[productVersion{c.Product, c.Version}] = true
			}
		}
	}
	s.step("Lifecycle of %d component(s)", len(pvs))
	lcs := map[productVersion]*model.Lifecycle{}
	for pv := range pvs {
		lc, err := s.Lifecycle.Evaluate(ctx, pv.product, pv.version)
		if err != nil {
			addErr("lifecycle %s %s: %v", pv.product, pv.version, err)
			continue
		}
		lcs[pv] = lc
	}
	runtimeVulns := s.runtimeVulns(ctx, rep, lcs, addErr)

	// 5. Attach results and compute statuses.
	now := time.Now()
	for hi := range rep.Hosts {
		for ai := range rep.Hosts[hi].Apps {
			a := &rep.Hosts[hi].Apps[ai]
			a.Status = model.StatusOK
			for ci := range a.Components {
				c := &a.Components[ci]
				pv := productVersion{c.Product, c.Version}
				c.Lifecycle = lcs[pv]
				c.Status = lifecycle.StatusOf(c.Lifecycle, now)
				if c.Source != "sbom" {
					a.Vulns = append(a.Vulns, runtimeVulns[pv]...)
					c.Status = model.Worst(c.Status, vulnStatus(runtimeVulns[pv]))
				}
				a.Status = model.Worst(a.Status, c.Status)
			}
			a.Vulns = dedupe(a.Vulns)
			for _, v := range a.Vulns {
				a.Summary.Add(v)
			}
			a.Status = model.Worst(a.Status, vulnStatus(a.Vulns))
		}
	}
	return rep
}

// vulnStatus only escalates on vulnerabilities that have a fix: those are actionable.
func vulnStatus(vs []model.Vuln) model.Status {
	st := model.StatusOK
	for _, v := range vs {
		if v.Fixed == "" {
			continue
		}
		switch v.Severity {
		case "CRITICAL":
			return model.StatusBad
		case "HIGH":
			st = model.StatusWarn
		}
	}
	return st
}

func inventory(ctx context.Context, h config.Host) hostInventory {
	inv := hostInventory{host: h, images: map[string]dockerapi.Image{}}
	cli, err := dockerapi.New(h.Endpoint, h.TLSDir)
	if err != nil {
		inv.err = err
		return inv
	}
	dockerVersion, err := cli.Version(ctx)
	if err != nil {
		inv.err = fmt.Errorf("daemon version: %w", err)
		return inv
	}
	inv.dockerVersion = dockerVersion.Version
	cs, err := cli.Containers(ctx)
	if err != nil {
		inv.err = fmt.Errorf("list containers: %w", err)
		return inv
	}
	for _, c := range cs {
		if strings.EqualFold(c.Labels[LabelIgnore], "true") {
			continue
		}
		inv.containers = append(inv.containers, c)
		if _, ok := inv.images[c.ImageID]; ok || c.ImageID == "" {
			continue
		}
		img, err := cli.Image(ctx, c.ImageID)
		if err != nil {
			inv.err = fmt.Errorf("image %s: %w", c.Image, err)
			continue
		}
		inv.images[c.ImageID] = img
	}
	return inv
}

func (s *Scanner) analyseImage(ctx context.Context, h config.Host, imageID string) (*imageResult, error) {
	dir := filepath.Join(s.Cfg.DataDir, "sboms")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, strings.TrimPrefix(imageID, "sha256:")+".cdx.json")
	if _, err := os.Stat(path); err != nil {
		if err := s.Trivy.SBOM(ctx, h.Endpoint, h.TLSDir, imageID, path); err != nil {
			return nil, err
		}
	} else {
		// Touch so unused SBOMs can be garbage-collected by age.
		now := time.Now()
		_ = os.Chtimes(path, now, now)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	found, err := detect.FromSBOM(raw)
	if err != nil {
		return nil, err
	}
	vulns, err := s.Trivy.ScanSBOM(ctx, path)
	if err != nil {
		return nil, err
	}
	return &imageResult{found: found, vulns: vulns}, nil
}

func appName(c dockerapi.Container) string {
	if v := c.Labels[LabelApp]; v != "" {
		return v
	}
	if v := c.Labels[labelProject]; v != "" {
		return v
	}
	return c.Name()
}

func buildApps(inv hostInventory, images map[string]*imageResult) []model.App {
	byName := map[string]*model.App{}
	compIdx := map[string]map[productVersion]int{}
	for _, c := range inv.containers {
		name := appName(c)
		a, ok := byName[name]
		if !ok {
			a = &model.App{Name: name, Host: inv.host.Name}
			byName[name] = a
			compIdx[name] = map[productVersion]int{}
		}
		a.Containers = append(a.Containers, model.Container{
			ID: c.ID[:12], Name: c.Name(), Service: c.Labels[labelService],
			Image: c.Image, ImageID: c.ImageID, State: c.State, Status: c.Status,
		})

		img := inv.images[c.ImageID]
		found := detect.FromImage(detect.Image{Ref: c.Image, Tags: img.RepoTags, Env: img.Config.Env, Labels: img.Config.Labels})
		seen := map[string]bool{}
		for _, f := range found {
			seen[f.Product] = true
		}
		if r := images[c.ImageID]; r != nil {
			for _, f := range r.found {
				if !seen[f.Product] {
					found = append(found, f)
				}
			}
			for _, v := range r.vulns {
				v.Target = c.Image
				a.Vulns = append(a.Vulns, v)
			}
		}
		for _, f := range found {
			pv := productVersion{f.Product, f.Version}
			if i, ok := compIdx[name][pv]; ok {
				a.Components[i].Containers = appendUnique(a.Components[i].Containers, c.Name())
				continue
			}
			compIdx[name][pv] = len(a.Components)
			a.Components = append(a.Components, model.Component{
				Product: f.Product, Version: f.Version, Source: f.Source, Containers: []string{c.Name()},
			})
		}
	}
	out := make([]model.App, 0, len(byName))
	for _, a := range byName {
		sort.Slice(a.Components, func(i, j int) bool {
			if a.Components[i].Product != a.Components[j].Product {
				return a.Components[i].Product < a.Components[j].Product
			}
			return version.Compare(a.Components[i].Version, a.Components[j].Version) > 0
		})
		sort.Slice(a.Containers, func(i, j int) bool { return a.Containers[i].Name < a.Containers[j].Name })
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

func (s *Scanner) runtimeVulns(ctx context.Context, rep *model.Report, lcs map[productVersion]*model.Lifecycle,
	addErr func(string, ...any)) map[productVersion][]model.Vuln {
	targets := map[productVersion]bool{}
	for _, hr := range rep.Hosts {
		for _, a := range hr.Apps {
			for _, c := range a.Components {
				if c.Source != "sbom" {
					targets[productVersion{c.Product, c.Version}] = true
				}
			}
		}
	}
	out := map[productVersion][]model.Vuln{}
	i := 0
	for pv := range targets {
		i++
		lc := lcs[pv]
		// A version from a tag ("8.3") cannot be matched against version ranges.
		if lc != nil && lc.LatestInCycle != "" && version.Precision(pv.version) < version.Precision(lc.LatestInCycle) {
			continue
		}
		if pkg, ok := vuln.OSVPackages[pv.product]; ok && s.OSV != nil {
			vs, err := s.OSV.Query(ctx, pkg[0], pkg[1], pv.version)
			if err != nil {
				addErr("osv %s %s: %v", pv.product, pv.version, err)
			}
			for j := range vs {
				vs[j].Package = pv.product
			}
			out[pv] = append(out[pv], vs...)
		}
		out[pv] = dedupe(out[pv])
	}
	return out
}

// dedupe removes duplicates (same CVE on the same package version) and sorts by severity.
func dedupe(vs []model.Vuln) []model.Vuln {
	seen := map[string]bool{}
	out := vs[:0:0]
	for _, v := range vs {
		k := v.ID + "|" + v.Package + "|" + v.Installed
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := model.SeverityRank(out[i].Severity), model.SeverityRank(out[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return out[i].ID > out[j].ID
	})
	return out
}

func appendUnique(xs []string, x string) []string {
	for _, y := range xs {
		if y == x {
			return xs
		}
	}
	return append(xs, x)
}
