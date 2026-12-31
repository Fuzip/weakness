// Package lifecycle tells whether a product version is up to date, LTS and supported,
// using endoflife.date and, for products it does not list, GitHub releases.
package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"weakness/internal/httpcache"
	"weakness/internal/model"
	"weakness/internal/version"
)

// githubRepos lists products absent from endoflife.date, checked against GitHub releases.
var githubRepos = map[string]string{
	"frankenphp": "php/frankenphp",
	"memcached":  "memcached/memcached",
}

// Release is one endoflife.date release cycle.
type Release struct {
	Name     string  `json:"name"`
	IsLTS    bool    `json:"isLts"`
	IsEOL    bool    `json:"isEol"`
	EOLFrom  *string `json:"eolFrom"`
	IsMaint  bool    `json:"isMaintained"`
	Released string  `json:"releaseDate"`
	Latest   *struct {
		Name string `json:"name"`
	} `json:"latest"`
}

// Product is an endoflife.date product.
type Product struct {
	Name        string    `json:"name"`
	Releases    []Release `json:"releases"`
	Identifiers []struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	} `json:"identifiers"`
}

// CPEs returns the cpe:2.3 identifiers endoflife.date knows for the product.
func (p *Product) CPEs() []string {
	out := []string{}
	for _, id := range p.Identifiers {
		if id.Type == "cpe" && strings.HasPrefix(id.ID, "cpe:2.3:") {
			out = append(out, id.ID)
		}
	}
	return out
}

// Checker evaluates versions. It is safe for concurrent use.
type Checker struct {
	HTTP        *httpcache.Client
	GitHubToken string
	Now         func() time.Time

	mu       sync.Mutex
	products map[string]*Product
	missing  map[string]bool
}

// New returns a Checker using the given HTTP cache.
func New(c *httpcache.Client, githubToken string) *Checker {
	return &Checker{HTTP: c, GitHubToken: githubToken, Now: time.Now,
		products: map[string]*Product{}, missing: map[string]bool{}}
}

// Product loads an endoflife.date product, nil when the product is unknown.
func (c *Checker) Product(ctx context.Context, slug string) (*Product, error) {
	c.mu.Lock()
	if p, ok := c.products[slug]; ok {
		c.mu.Unlock()
		return p, nil
	}
	if c.missing[slug] {
		c.mu.Unlock()
		return nil, nil
	}
	c.mu.Unlock()

	body, err := c.HTTP.Get(ctx, "https://endoflife.date/api/v1/products/"+slug, nil)
	var nf httpcache.ErrNotFound
	if errors.As(err, &nf) {
		c.mu.Lock()
		c.missing[slug] = true
		c.mu.Unlock()
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var wrap struct {
		Result Product `json:"result"`
	}
	if err := json.Unmarshal(body, &wrap); err != nil {
		return nil, fmt.Errorf("endoflife.date %s: %w", slug, err)
	}
	p := &wrap.Result
	c.mu.Lock()
	c.products[slug] = p
	c.mu.Unlock()
	return p, nil
}

// Evaluate returns the lifecycle of product at version v.
func (c *Checker) Evaluate(ctx context.Context, product, v string) (*model.Lifecycle, error) {
	if repo, ok := githubRepos[product]; ok {
		return c.evaluateGitHub(ctx, repo, v)
	}
	p, err := c.Product(ctx, product)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return &model.Lifecycle{Known: false, Note: "product unknown to endoflife.date"}, nil
	}
	return EvaluateReleases(p.Releases, v, c.Now()), nil
}

// EvaluateReleases is the pure part of Evaluate, exposed for tests.
func EvaluateReleases(releases []Release, v string, now time.Time) *model.Lifecycle {
	lc := &model.Lifecycle{Source: "endoflife.date"}
	if len(releases) == 0 {
		lc.Note = "no known release"
		return lc
	}
	rels := append([]Release(nil), releases...)
	sort.SliceStable(rels, func(i, j int) bool { return version.Compare(rels[i].Name, rels[j].Name) > 0 })
	newest := rels[0]
	lc.LatestCycle = newest.Name
	if newest.Latest != nil {
		lc.Latest = newest.Latest.Name
	}
	for _, r := range rels {
		if r.IsLTS {
			lc.ProductHasLTS = true
		}
	}

	// Longest matching cycle name wins (handles "8.4" vs "8").
	var match *Release
	for i := range rels {
		if version.InCycle(v, rels[i].Name) && (match == nil || len(rels[i].Name) > len(match.Name)) {
			match = &rels[i]
		}
	}
	if match == nil {
		lc.Note = fmt.Sprintf("cycle not found for %s", v)
		return lc
	}

	lc.Known = true
	lc.Cycle = match.Name
	lc.LTS = match.IsLTS
	lc.MajorUpToDate = match.Name == newest.Name
	if match.EOLFrom != nil {
		lc.EOLDate = *match.EOLFrom
	}
	lc.EOL = match.IsEOL
	if !lc.EOL && lc.EOLDate != "" {
		if d, err := time.Parse("2006-01-02", lc.EOLDate); err == nil && !now.Before(d) {
			lc.EOL = true
		}
	}
	if match.Latest != nil {
		lc.LatestInCycle = match.Latest.Name
	}

	switch {
	case lc.LatestInCycle == "":
		lc.PatchUpToDate = true
	case version.Precision(v) < version.Precision(lc.LatestInCycle):
		// Only "8.3" is known (from a tag): the patch level cannot be checked.
		lc.Note = "patch version unknown (inferred from tag)"
		lc.PatchUpToDate = true
	default:
		lc.PatchUpToDate = version.Compare(v, lc.LatestInCycle) >= 0
	}
	return lc
}

// StatusOf turns a lifecycle into a colour.
func StatusOf(lc *model.Lifecycle, now time.Time) model.Status {
	if lc == nil || !lc.Known {
		return model.StatusUnknown
	}
	if lc.EOL {
		return model.StatusBad
	}
	if !lc.PatchUpToDate {
		return model.StatusWarn
	}
	if lc.EOLDate != "" {
		if d, err := time.Parse("2006-01-02", lc.EOLDate); err == nil && d.Sub(now) < 180*24*time.Hour {
			return model.StatusWarn
		}
	}
	return model.StatusOK
}

func (c *Checker) evaluateGitHub(ctx context.Context, repo, v string) (*model.Lifecycle, error) {
	headers := map[string]string{"Accept": "application/vnd.github+json"}
	if c.GitHubToken != "" {
		headers["Authorization"] = "Bearer " + c.GitHubToken
	}
	body, err := c.HTTP.Get(ctx, "https://api.github.com/repos/"+repo+"/releases/latest", headers)
	if err != nil {
		return nil, err
	}
	var rel struct {
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, fmt.Errorf("github %s: %w", repo, err)
	}
	return EvaluateGitHub(rel.TagName, v), nil
}

// EvaluateGitHub compares v to the latest GitHub release tag. Projects without a
// published support policy only patch their latest release, so anything older is
// "not up to date" but not flagged EOL.
func EvaluateGitHub(latestTag, v string) *model.Lifecycle {
	latest := version.Normalize(latestTag)
	lc := &model.Lifecycle{
		Known:       latest != "",
		Source:      "github",
		Latest:      latest,
		LatestCycle: cycleOf(latest),
		Cycle:       cycleOf(v),
		Note:        "no LTS policy: only the latest release is patched",
	}
	if !lc.Known {
		return lc
	}
	lc.LatestInCycle = latest
	lc.MajorUpToDate = lc.Cycle == lc.LatestCycle
	if version.Precision(v) < version.Precision(latest) {
		lc.PatchUpToDate = version.InCycle(latest, version.Normalize(v))
		lc.Note = "patch version unknown (inferred from tag)"
	} else {
		lc.PatchUpToDate = version.Compare(v, latest) >= 0
	}
	return lc
}

func cycleOf(v string) string {
	p := strings.Split(version.Normalize(v), ".")
	if len(p) >= 2 {
		return p[0] + "." + p[1]
	}
	return strings.Join(p, ".")
}
