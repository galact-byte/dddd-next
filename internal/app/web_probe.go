package app

import (
	"context"
	"net"
	"net/url"
	"path/filepath"
	"strings"

	"dddd-next/internal/discovery/dirscan"
	"dddd-next/internal/discovery/httpprobe"
	"dddd-next/internal/types"
)

func (p *Pipeline) recordHTTPFingerprints(resp httpprobe.Response, hits map[string][]string) (active, passive int) {
	write := func(fp types.Fingerprint) {
		fp.Target = resp.URL
		if err := p.reporter.WriteFingerprint(resp.URL, fp); err != nil {
			warnf("report: %v\n", err)
		}
		hits[resp.URL] = append(hits[resp.URL], fp.Name)
	}
	for _, fp := range p.finger.Match(httpprobe.ToFingerprintContext(resp)) {
		write(fp)
		active++
	}
	for _, tech := range resp.Technologies {
		if tech != "" {
			write(types.Fingerprint{Name: tech, Source: "wappalyzer", Confidence: 75})
			passive++
		}
	}
	labels := append([]string(nil), hits[resp.URL]...)
	if evidence := httpprobe.LoginEvidence(resp); evidence != "" {
		p.recordWebInformation(resp, "登录页面", evidence)
		labels = append(labels, "登录页面")
	}
	p.recordWebAsset(resp, labels)
	return active, passive
}

func (p *Pipeline) recordWebInformation(resp httpprobe.Response, name, evidence string) {
	fp := types.Fingerprint{Name: name, Target: resp.URL, Source: "discovery", Confidence: 90, Evidence: evidence}
	if err := p.reporter.WriteFingerprint(resp.URL, fp); err != nil {
		warnf("report: %v\n", err)
	}
}

// probeAndFingerprint returns the live URLs plus a map of URL → matched product
// names, which the precise nuclei stage uses to pick each target's POCs.
func (p *Pipeline) probeAndFingerprint(ctx context.Context, inputs []string) ([]string, map[string][]string) {
	infof("HTTP probing %d target(s)...\n", len(inputs))
	progress := p.progress(ctx, "HTTP 探测", "结果事件", -1)
	defer progress.Close()
	probeOpts := buildHTTPProbeOptions(p.cfg, inputs, nil)
	probeOpts.OnComplete = progress.Advance
	probe := httpprobe.New(probeOpts)
	ch, err := probe.Run(ctx)
	if err != nil {
		warnf("httpx: %v\n", err)
		return nil, nil
	}

	var live []string
	hits := make(map[string][]string)
	active, passive := 0, 0
	var redirectTargets []string
	seenRedirectTargets := make(map[string]struct{})
	handleResponse := func(resp httpprobe.Response, collectRedirects bool) {
		live = append(live, resp.URL)
		p.recordHostIPs(resp.Host, resp.A)
		_ = p.auditor.LogResponse(resp.URL, "http-probe", map[string]any{
			"status": resp.StatusCode, "title": resp.Title,
		})
		a, b := p.recordHTTPFingerprints(resp, hits)
		active += a
		passive += b
		if names := dedup(hits[resp.URL]); len(names) > 0 {
			webLine(resp.StatusCode, resp.URL, resp.Title, names)
		} else {
			webLine(resp.StatusCode, resp.URL, resp.Title, nil)
		}
		if !collectRedirects {
			return
		}
		next := sameOriginRedirectTarget(resp)
		if next == "" {
			return
		}
		if _, ok := seenRedirectTargets[next]; ok {
			return
		}
		seenRedirectTargets[next] = struct{}{}
		redirectTargets = append(redirectTargets, next)
	}
	for resp := range ch {
		handleResponse(resp, true)
		if resp.FinalURL != "" {
			if next := sameOriginRedirectTarget(resp); next != "" {
				// Reuse the followed response instead of requesting its URL again.
				resp.URL = next
				handleResponse(resp, false)
			}
		}
	}
	if len(redirectTargets) > 0 {
		seenLive := make(map[string]struct{}, len(live))
		for _, u := range live {
			seenLive[u] = struct{}{}
		}
		var targets []string
		for _, u := range redirectTargets {
			if _, ok := seenLive[u]; ok {
				continue
			}
			targets = append(targets, u)
		}
		if len(targets) > 0 {
			infof("HTTP redirect follow-up probing %d target(s)...\n", len(targets))
			redirectOpts := buildHTTPProbeOptions(p.cfg, targets, nil)
			redirectOpts.OnComplete = progress.Advance
			redirectProbe := httpprobe.New(redirectOpts)
			redirectCh, redirectErr := redirectProbe.Run(ctx)
			if redirectErr != nil {
				warnf("httpx redirect follow-up: %v\n", redirectErr)
			} else {
				for resp := range redirectCh {
					handleResponse(resp, false)
				}
			}
		}
	}
	infof("live web: %d, fingerprint hits: %d active + %d passive(tech)\n", len(live), active, passive)
	return live, hits
}

func sameOriginRedirectTarget(resp httpprobe.Response) string {
	loc := resp.FinalURL
	if loc == "" {
		if resp.StatusCode < 300 || resp.StatusCode > 399 {
			return ""
		}
		loc = responseHeaderValue(resp.RawHeaders, "Location")
	}
	if loc == "" {
		return ""
	}
	base, err := url.Parse(resp.URL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return ""
	}
	if base.Path == "" {
		base.Path = "/"
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return ""
	}
	next := base.ResolveReference(ref)
	if next.Scheme != base.Scheme || !strings.EqualFold(next.Host, base.Host) {
		return ""
	}
	if next.String() == resp.URL {
		return ""
	}
	return next.String()
}

func responseHeaderValue(rawHeaders, name string) string {
	for _, line := range strings.Split(strings.ReplaceAll(rawHeaders, "\r\n", "\n"), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), name) {
			continue
		}
		return strings.TrimSpace(value)
	}
	return ""
}

// dirProbe requests well-known product paths (/nacos/, /druid/, ...) on each
// live root and fingerprints the responses, catching products on a sub-path the
// homepage probe missed. Returns matched path URLs and their hits for nuclei.
func (p *Pipeline) dirProbe(ctx context.Context, baseURLs []string, known map[string][]string) ([]string, map[string][]string) {
	// A product path counts only if it reveals a NEW product; the root's own
	// generic stack (Apache/PHP/...) re-matching every path is a false positive.
	knownByRoot := make(map[string]map[string]struct{})
	for u, names := range known {
		root := rootURL(u)
		if knownByRoot[root] == nil {
			knownByRoot[root] = make(map[string]struct{})
		}
		for _, n := range names {
			knownByRoot[root][n] = struct{}{}
		}
	}

	db, err := dirscan.Load(configuredPath(p.cfg.DirSearchYaml, filepath.Join(p.configDir, "dir.yaml")))
	if err != nil {
		warnf("dirscan: %v; skipping product-path probe\n", err)
		return nil, nil
	}
	paths := db.Paths()
	if len(paths) == 0 {
		return nil, nil
	}
	infof("product-path probe: %d path(s) across %d root(s)...\n", len(paths), len(baseURLs))
	progress := p.progress(ctx, "产品路径探测", "结果事件", -1)
	defer progress.Close()

	probe := httpprobe.New(httpprobe.Options{
		Targets:          baseURLs,
		RequestPaths:     paths,
		TechDetect:       true,
		FollowRedirects:  true,
		Proxy:            p.cfg.ProxyURL,
		NoFallbackScheme: p.cfg.NoFallbackScheme,
		// Modest concurrency: hammering one root with many paths can overwhelm a
		// fragile target into dropping connections, which read as false negatives.
		Threads:    15,
		OnComplete: progress.Advance,
	})
	ch, err := probe.Run(ctx)
	if err != nil {
		warnf("dirscan httpx: %v\n", err)
		return nil, nil
	}

	var urls []string
	hits := make(map[string][]string)
	for resp := range ch {
		if !shouldFingerprintDirProbeResponse(resp) {
			continue
		}
		var matched bool
		root := rootURL(resp.URL)
		for _, fp := range p.finger.Match(httpprobe.ToFingerprintContext(resp)) {
			if _, seen := knownByRoot[root][fp.Name]; seen {
				continue
			}
			fp.Target = resp.URL
			if werr := p.reporter.WriteFingerprint(resp.URL, fp); werr != nil {
				warnf("report: %v\n", werr)
			}
			hits[resp.URL] = append(hits[resp.URL], fp.Name)
			matched = true
		}
		if matched {
			p.recordWebAsset(resp, hits[resp.URL])
			urls = append(urls, resp.URL)
			webLine(resp.StatusCode, resp.URL, resp.Title, dedup(hits[resp.URL]))
		}
	}
	infof("product-path probe: %d path(s) matched a fingerprint\n", len(urls))
	return urls, hits
}

func shouldFingerprintDirProbeResponse(resp httpprobe.Response) bool {
	return resp.StatusCode != 404
}

// vhostProbe re-requests IP-based live roots with each domain known to resolve
// to that IP (Host = domain), surfacing virtual hosts that answer only by name —
// notably on non-standard ports a bare-IP probe can't attribute.
func (p *Pipeline) vhostProbe(ctx context.Context, liveURLs []string) ([]string, map[string][]string) {
	if len(p.ipDomains) == 0 {
		return nil, nil
	}

	seen := make(map[string]struct{})
	var targets []string
	for _, u := range liveURLs {
		scheme, host, port := splitURL(u)
		if host == "" || net.ParseIP(host) == nil {
			continue
		}
		for _, d := range p.ipDomains[host] {
			vu := scheme + "://" + d
			if port != "" {
				vu += ":" + port
			}
			if _, ok := seen[vu]; ok {
				continue
			}
			seen[vu] = struct{}{}
			targets = append(targets, vu)
		}
	}
	if len(targets) == 0 {
		return nil, nil
	}
	consolePrintf("\x1b[32m[*]\x1b[0m vhost probe: %d domain-bound candidate(s)...\n", len(targets))

	progress := p.progress(ctx, "Host 绑定探测", "结果事件", -1)
	defer progress.Close()
	probe := httpprobe.New(httpprobe.Options{
		Targets:          targets,
		TechDetect:       true,
		FollowRedirects:  true,
		Proxy:            p.cfg.ProxyURL,
		NoFallbackScheme: p.cfg.NoFallbackScheme,
		Threads:          50,
		OnComplete:       progress.Advance,
	})
	ch, err := probe.Run(ctx)
	if err != nil {
		consolePrintf("\x1b[31m[!]\x1b[0m vhost httpx: %v\n", err)
		return nil, nil
	}

	var urls []string
	hits := make(map[string][]string)
	for resp := range ch {
		urls = append(urls, resp.URL)
		_ = p.auditor.LogInfo("vhost", map[string]any{"url": resp.URL, "status": resp.StatusCode, "title": resp.Title})
		p.recordHTTPFingerprints(resp, hits)
	}
	consolePrintf("\x1b[32m[*]\x1b[0m vhost probe: %d live domain-bound root(s)\n", len(urls))
	return urls, hits
}
