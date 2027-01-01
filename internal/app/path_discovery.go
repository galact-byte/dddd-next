package app

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/url"
	"strings"

	"dddd-next/internal/discovery/dirscan"
	"dddd-next/internal/discovery/httpprobe"
	"dddd-next/internal/types"
)

// pathDiscover records distinct pages independently of product recognition.
// Only explicit, already-live origins are used; redirects are not followed.
func (p *Pipeline) pathDiscover(ctx context.Context, liveURLs []string, knownHits map[string][]string) ([]string, map[string][]string) {
	hits := make(map[string][]string)
	if !p.cfg.DiscoverPaths || ctx.Err() != nil {
		return nil, hits
	}
	paths := dirscan.DiscoveryPaths(p.cfg.DiscoverPathsLimit)
	if len(paths) == 0 {
		return nil, hits
	}
	origins := make([]string, 0)
	seenOrigins, seenURLs := make(map[string]bool), make(map[string]bool)
	remember := func(raw string) {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return
		}
		u.RawQuery, u.Fragment = "", ""
		seenURLs[u.String()] = true
		origin := u.Scheme + "://" + strings.ToLower(u.Host)
		if !seenOrigins[origin] {
			seenOrigins[origin] = true
			origins = append(origins, origin)
		}
	}
	for _, raw := range liveURLs {
		remember(raw)
	}
	// Fingerprinted secondary probes may have URLs not present in liveURLs.
	for raw := range knownHits {
		remember(raw)
	}
	if len(origins) == 0 {
		return nil, hits
	}
	infof("path discovery: %d origin(s), up to %d candidate(s) + 2 baselines each...\n", len(origins), len(paths))
	progress := p.progress(ctx, "页面路径发现", "结果事件", -1)
	defer progress.Close()
	probe := func(targets []string) []httpprobe.Response {
		opts := buildHTTPProbeOptions(p.cfg, targets, nil)
		opts.FollowRedirects = false
		opts.NoFallbackScheme = true
		opts.DisableFavicon = true
		opts.MaxBodyBytes = 256 << 10
		opts.OnComplete = progress.Advance
		responses, err := httpprobe.New(opts).Run(ctx)
		if err != nil {
			if ctx.Err() == nil {
				warnf("path discovery: %v\n", err)
			}
			return nil
		}
		var out []httpprobe.Response
		for response := range responses {
			out = append(out, response)
		}
		return out
	}
	var discovered []string
	for _, origin := range origins {
		if ctx.Err() != nil {
			break
		}
		var targets []string
		for _, path := range paths {
			target := origin + path
			if !seenURLs[target] {
				targets = append(targets, target)
			}
		}
		if len(targets) == 0 {
			continue
		}
		var nonce [12]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			warnf("path discovery baseline: %v\n", err)
			continue
		}
		missing := []string{fmt.Sprintf("%s/dddd-missing-%x-1", origin, nonce), fmt.Sprintf("%s/dddd-missing-%x-2", origin, nonce)}
		baselines := probe(missing)
		if ctx.Err() != nil {
			break
		}
		if len(baselines) != len(missing) {
			warnf("path discovery: incomplete missing-page baselines for %s; skipping candidates\n", origin)
			continue
		}
		for _, resp := range probe(targets) {
			if ctx.Err() != nil {
				break
			}
			if seenURLs[resp.URL] || !dirscan.IsPathDiscovery(resp, baselines) {
				continue
			}
			seenURLs[resp.URL] = true
			discovered = append(discovered, resp.URL)
			p.recordHostIPs(resp.Host, resp.A)
			p.recordHTTPFingerprints(resp, hits)
			p.recordWebInformation(resp, "路径发现", "HTTP 2xx 页面内容与两个随机错误页基线不同；不代表信息泄露")
			p.recordAsset(types.Asset{URL: resp.URL, Fingerprints: []string{"路径发现"}, Source: "discovery"})
			_ = p.auditor.LogResponse(resp.URL, "path-discovery", map[string]any{"status": resp.StatusCode, "title": resp.Title})
			webLine(resp.StatusCode, resp.URL, resp.Title, append([]string{"路径发现"}, hits[resp.URL]...))
		}
	}
	infof("path discovery: %d distinct page(s)\n", len(discovered))
	return discovered, hits
}
