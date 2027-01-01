// Package app wires the discovery and scanning modules into one scan pipeline
// driven by config.Config. It is the workflow layer the CLI calls.
//
// Stage flow:
//
//	targets -> classify -> [CIDR/range port scan | search-query recon]
//	        -> brute force -> [subdomain enum] -> DNS resolve -> HTTP probe
//	        -> fingerprint -> nuclei -> report
package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"dddd-next/internal/audit"
	"dddd-next/internal/classifier"
	"dddd-next/internal/config"
	"dddd-next/internal/discovery/cdn"
	"dddd-next/internal/discovery/dnsx"
	"dddd-next/internal/discovery/hostalive"
	"dddd-next/internal/discovery/hunter"
	"dddd-next/internal/discovery/portscan"
	"dddd-next/internal/discovery/servicedetect"
	"dddd-next/internal/discovery/subbrute"
	"dddd-next/internal/discovery/subfinder"
	"dddd-next/internal/discovery/synscan"
	"dddd-next/internal/discovery/uncover"
	"dddd-next/internal/fingerprint"
	"dddd-next/internal/netguard"
	"dddd-next/internal/reporter"
	"dddd-next/internal/scanner/gopocs"
	"dddd-next/internal/scanner/nuclei"
	"dddd-next/internal/scanner/shiro"
	"dddd-next/internal/types"
	"dddd-next/pkg/fingerdsl"
)

type Pipeline struct {
	cfg       config.Config
	configDir string
	finger    *fingerprint.Engine
	reporter  reporter.Reporter
	assets    *reporter.AssetCSV
	assetErr  error
	auditor   *audit.Auditor

	// ipDomains maps an IP to the domains known to resolve to it, feeding the
	// vhost probe (re-request IP-based roots with each domain's Host header).
	ipDomains map[string][]string

	counts *countingReporter // tallies for the end-of-run summary

	// freshIdx maps a template basename (lowercased, no .yaml) to its path in
	// the updated nuclei-templates dir, so precise mode prefers the maintained
	// v3-compatible template over the frozen legacy/ copy. Built lazily once.
	freshIdx      map[string]string
	freshIdxBuilt bool
}

// New loads the fingerprint database and sets up the reporter/auditor sinks.
// configDir is where finger.yaml and nuclei-templates live (next to the binary).
func New(cfg config.Config, configDir string) (*Pipeline, error) {
	fingerPath := configuredPath(cfg.FingerConfigFilePath, filepath.Join(configDir, "fingers", "finger.yaml"))
	eng, _, err := fingerprint.LoadYAML(fingerPath)
	if err != nil {
		return nil, fmt.Errorf("app: load fingerprints from %s: %w", fingerPath, err)
	}

	rep, err := buildReporter(cfg)
	if err != nil {
		return nil, err
	}

	var assetCSV *reporter.AssetCSV
	if cfg.CSVOutput != "" {
		assetCSV, err = reporter.NewAssetCSVFile(cfg.CSVOutput)
		if err != nil {
			_ = rep.Close()
			return nil, fmt.Errorf("app: asset CSV: %w", err)
		}
	}

	aud := audit.Disabled()
	if cfg.AuditLog {
		a, aerr := audit.NewFile(cfg.AuditLogFile)
		if aerr != nil {
			_ = rep.Close()
			_ = assetCSV.Close()
			return nil, fmt.Errorf("app: open audit log: %w", aerr)
		}
		aud = a
	}

	infof("fingerprints loaded: %d rules\n", eng.Size())
	counter := newCountingReporter(rep)
	return &Pipeline{cfg: cfg, configDir: configDir, finger: eng, reporter: counter, assets: assetCSV, auditor: aud, ipDomains: make(map[string][]string), counts: counter}, nil
}

func (p *Pipeline) Run(ctx context.Context) (runErr error) {
	defer func() {
		if err := ctx.Err(); err != nil && !errors.Is(runErr, err) {
			runErr = errors.Join(runErr, err)
		}
	}()
	defer p.printSummary()
	if err := ctx.Err(); err != nil {
		return err
	}

	probeInputs, directPorts, domains, portscanSpecs, searchQueries, fingerImports := p.parseTargets()

	if p.cfg.LowPerception {
		return p.runLowPerception(ctx, searchQueries)
	}

	for _, ep := range directPorts {
		p.recordAsset(types.Asset{Host: ep.Host, Port: ep.Port, Source: "input", Status: "provided"})
	}
	openPorts := append([]portscan.Result(nil), directPorts...)
	if len(portscanSpecs) > 0 {
		ports, err := p.scanPorts(ctx, portscanSpecs)
		if err != nil {
			return err
		}
		openPorts = append(openPorts, ports...)
	}
	if len(searchQueries) > 0 {
		openPorts = append(openPorts, p.recon(ctx, searchQueries)...)
	}
	if len(openPorts) > 0 {
		services := p.detectServices(ctx, openPorts)
		probeInputs = append(probeInputs, webProbeInputs(openPorts, services)...)
		if shouldRunGoPocs(p.cfg) {
			p.bruteForce(ctx, openPorts, services)
		}
	}
	if p.cfg.Subdomain && len(domains) > 0 {
		domains = p.enumerateSubdomains(ctx, domains)
	}
	if len(domains) > 0 {
		domains = p.identifyCDN(ctx, domains)
	}
	if len(domains) > 0 {
		probeInputs = append(probeInputs, p.resolveDomains(ctx, domains)...)
	}

	probeInputs = dedup(probeInputs)
	if len(probeInputs) == 0 && len(fingerImports) == 0 {
		warnln("no probeable targets after discovery")
		return nil
	}

	var liveURLs []string
	fpHits := make(map[string][]string)
	if len(probeInputs) > 0 {
		liveURLs, fpHits = p.probeAndFingerprint(ctx, probeInputs)
		if len(liveURLs) > 0 && !p.cfg.SkipDir {
			dirURLs, dirHits := p.dirProbe(ctx, stripPaths(liveURLs), fpHits)
			liveURLs = dedup(append(liveURLs, dirURLs...))
			for u, names := range dirHits {
				fpHits[u] = append(fpHits[u], names...)
			}
		}
		if len(liveURLs) > 0 && !p.cfg.NoHostBind {
			vhostURLs, vhostHits := p.vhostProbe(ctx, liveURLs)
			liveURLs = dedup(append(liveURLs, vhostURLs...))
			for u, names := range vhostHits {
				fpHits[u] = append(fpHits[u], names...)
			}
		}
		if len(liveURLs) > 0 && p.cfg.DiscoverPaths {
			discoveredURLs, discoveredHits := p.pathDiscover(ctx, liveURLs, fpHits)
			liveURLs = dedup(append(liveURLs, discoveredURLs...))
			for u, names := range discoveredHits {
				fpHits[u] = append(fpHits[u], names...)
			}
		}
	}

	// Re-imported fingerprints (fscan/dddd resume): feed POC selection directly,
	// no probing — the fingerprint was already known from the prior run.
	for target, names := range fingerImports {
		for _, n := range names {
			_ = p.reporter.WriteFingerprint(target, types.Fingerprint{Name: n, Target: target, Source: "import"})
		}
		p.recordAsset(types.Asset{URL: target, Fingerprints: names, Source: "import", Status: "imported"})
		fpHits[target] = append(fpHits[target], names...)
		liveURLs = append(liveURLs, target)
	}
	liveURLs = dedup(liveURLs)

	if len(liveURLs) > 0 && !p.cfg.NoPoc && !p.cfg.NoWebPoc {
		runErr = p.runNuclei(ctx, liveURLs, fpHits)
		if shouldRunShiro(p.cfg) {
			p.shiroScan(ctx, liveURLs)
		}
	}
	return runErr
}

func (p *Pipeline) Close() error {
	errs := []error{p.assetErr}
	if err := p.assets.Close(); err != nil {
		errs = append(errs, err)
	}
	if p.reporter != nil {
		if err := p.reporter.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if p.auditor != nil {
		if err := p.auditor.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// parseTargets classifies each -t value into a directly-probeable input, a bare
// domain that needs enumeration/resolution first, a CIDR/range that needs a
// port scan, or a search query that needs the recon engines.
func (p *Pipeline) parseTargets() (probeInputs []string, directPorts []portscan.Result, domains, portscanSpecs, searchQueries []string, fingerImports map[string][]string) {
	fingerImports = make(map[string][]string)
	for _, raw := range p.cfg.Targets {
		t, err := classifier.Parse(raw)
		if err != nil {
			warnf("skip %q: %v\n", raw, err)
			continue
		}
		switch t.Type {
		case types.InputURL:
			probeInputs = append(probeInputs, t.URL)
		case types.InputIPPort, types.InputDomainPort:
			directPorts = append(directPorts, portscan.Result{Host: t.Host, Port: t.Port})
		case types.InputDomain:
			domains = append(domains, t.Host)
		case types.InputIP, types.InputCIDR, types.InputIPRange:
			portscanSpecs = append(portscanSpecs, t.Raw)
		case types.InputSearchQuery:
			searchQueries = append(searchQueries, t.Raw)
		case types.InputFingerImport:
			if t.URL != "" {
				fingerImports[t.URL] = append(fingerImports[t.URL], t.Fingers...)
			}
		default:
			warnf("%q: unrecognized input, skipped\n", raw)
		}
	}
	return probeInputs, directPorts, domains, portscanSpecs, searchQueries, fingerImports
}

// scanPorts expands CIDR/IP-range specs into hosts, optionally pre-filters by
// liveness, then scans ports via TCP connect (default) or SYN (-st syn).
func (p *Pipeline) scanPorts(ctx context.Context, specs []string) ([]portscan.Result, error) {
	hosts, err := portscan.ExpandHosts(specs)
	if err != nil {
		return nil, fmt.Errorf("app: portscan: %w", err)
	}

	if !p.cfg.SkipHostDiscovery && (p.cfg.PingFirst || p.cfg.TCPPing) {
		hosts = p.hostDiscovery(ctx, hosts)
		if len(hosts) == 0 {
			return nil, nil
		}
	}

	var open []portscan.Result
	if p.cfg.ScanType == "syn" {
		if results, ok := p.synScan(ctx, hosts); ok {
			open = results
		} else if netguard.Enabled() {
			return nil, fmt.Errorf("app: controlled SYN probe failed; TCP-connect fallback is disabled")
		} else {
			consolePrintln("\x1b[31m[!]\x1b[0m SYN scan unavailable (needs npcap/admin); falling back to TCP connect")
			open = p.tcpScan(ctx, hosts)
		}
	} else {
		open = p.tcpScan(ctx, hosts)
	}

	open = p.retainPortsWithWarnings(open)
	for _, r := range open {
		p.recordAsset(types.Asset{Host: r.Host, Port: r.Port, Source: "portscan", Status: "open"})
		_ = p.auditor.LogInfo("port-open", map[string]any{"host": r.Host, "port": r.Port})
	}
	consolePrintf("\x1b[32m[*]\x1b[0m open ports: %d\n", len(open))
	return open, nil
}

// tcpScan runs the dependency-free TCP connect scanner over the configured port
// set (curated default, -p override, minus -np exclusions).
func (p *Pipeline) tcpScan(ctx context.Context, hosts []string) []portscan.Result {
	opts := portscan.DefaultOptions()
	if p.cfg.TCPPortScanThreads > 0 {
		opts.Threads = p.cfg.TCPPortScanThreads
	}
	if p.cfg.PortScanTimeout > 0 {
		opts.TimeoutSeconds = p.cfg.PortScanTimeout
	}
	var err error
	opts.Ports, err = p.scanPortList()
	if err != nil {
		warnf("%v\n", err)
		return nil
	}
	if len(opts.Ports) == 0 {
		return nil
	}

	consolePrintf("\x1b[32m[*]\x1b[0m TCP port scanning %d host(s) x %d ports...\n", len(hosts), len(opts.Ports))
	progress := p.progress(ctx, "TCP 端口扫描", "端点", int64(len(hosts))*int64(len(opts.Ports)))
	defer func() { progress.Close() }()
	var failures portscanFailures
	opts.OnAttempt = func(err error) { progress.Advance(err) }
	opts.OnRetry = func(total int) {
		progress.Close()
		progress = p.progress(ctx, "TCP 超时复扫", "端点", int64(total))
		_ = p.auditor.LogInfo("portscan-timeout-retry", map[string]any{"count": total})
	}
	opts.OnComplete = failures.Observe
	sc := portscan.New(opts)
	var open []portscan.Result
	for r := range sc.Scan(ctx, hosts) {
		portLine(r.Host, r.Port)
		open = append(open, r)
	}
	progress.Close()
	if count, first := failures.Snapshot(); count > 0 {
		warnf("TCP: %d endpoint(s) had connection errors other than refusal/timeout; results may be incomplete; first error: %v\n", count, first)
		_ = p.auditor.LogInfo("portscan-connection-errors", map[string]any{"count": count, "first_error": first.Error()})
	}
	return open
}

// hostDiscovery pre-filters hosts by ICMP (-ping) and/or TCP connect (-tp); a
// host is kept if either probe answers.
func (p *Pipeline) hostDiscovery(ctx context.Context, hosts []string) []string {
	if (!p.cfg.PingFirst || p.cfg.NoICMPPing) && !p.cfg.TCPPing {
		return hosts
	}
	before := len(hosts)
	aliveSet := make(map[string]struct{})

	if p.cfg.PingFirst && !p.cfg.NoICMPPing {
		for _, h := range hostalive.CheckLive(ctx, hosts, false) {
			aliveSet[h] = struct{}{}
		}
		consolePrintf("\x1b[32m[*]\x1b[0m ICMP liveness: %d/%d responded\n", len(aliveSet), before)
	}

	if p.cfg.TCPPing {
		var pending []string
		if p.cfg.PingFirst {
			for _, h := range hosts {
				if _, ok := aliveSet[h]; !ok {
					pending = append(pending, h)
				}
			}
		} else {
			pending = hosts
		}
		added := hostalive.CheckLiveTCP(ctx, pending, nil, p.cfg.PortScanTimeout)
		for _, h := range added {
			aliveSet[h] = struct{}{}
		}
		consolePrintf("\x1b[32m[*]\x1b[0m TCP liveness: +%d host(s)\n", len(added))
	}

	alive := make([]string, 0, len(aliveSet))
	for _, h := range hosts {
		if _, ok := aliveSet[h]; ok {
			alive = append(alive, h)
			delete(aliveSet, h)
		}
	}
	consolePrintf("\x1b[32m[*]\x1b[0m host discovery: %d/%d alive\n", len(alive), before)
	return alive
}

// synScan runs a naabu SYN scan; ok is false when raw sockets are unavailable
// (no npcap/privilege), signalling the caller to fall back to TCP connect.
func (p *Pipeline) synScan(ctx context.Context, hosts []string) ([]portscan.Result, bool) {
	spec, err := p.synPortSpec()
	if err != nil {
		warnf("%v\n", err)
		return nil, true
	}
	if spec == "" {
		return nil, true
	}
	consolePrintf("\x1b[36m[SYN]\x1b[0m scanning %d host(s)...\n", len(hosts))
	opts := synscan.DefaultOptions()
	opts.Rate = p.cfg.SYNScanRate
	progress := p.progress(ctx, "SYN 端口扫描", "批次", 1)
	defer progress.Close()
	results, err := synscan.Scan(ctx, hosts, spec, opts)
	if ctx.Err() == nil {
		progress.Advance(err)
	}
	if err != nil {
		consolePrintf("\x1b[31m[!]\x1b[0m synscan: %v\n", err)
		return nil, false
	}
	open := make([]portscan.Result, 0, len(results))
	for _, r := range results {
		portLine(r.Host, r.Port)
		open = append(open, portscan.Result{Host: r.Host, Port: r.Port})
	}
	return open, true
}

// scanPortList applies the same selection and exclusions to TCP and SYN.
// An empty result means scan nothing, never restore the scanner's defaults.
func (p *Pipeline) scanPortList() ([]int, error) {
	ports := append([]int(nil), portscan.DefaultPorts...)
	if strings.TrimSpace(p.cfg.Ports) != "" {
		var err error
		ports, err = portscan.ParsePortSpec(p.cfg.Ports)
		if err != nil {
			return nil, err
		}
	}
	if p.cfg.ExcludePorts != "" {
		excluded, err := portscan.ParsePortSpec(p.cfg.ExcludePorts)
		if err != nil {
			return nil, fmt.Errorf("exclude ports: %w", err)
		}
		ports = excludeFrom(ports, excluded)
	}
	return ports, nil
}

func (p *Pipeline) synPortSpec() (string, error) {
	ports, err := p.scanPortList()
	if err != nil {
		return "", err
	}
	if len(ports) == 65535 {
		return "1-65535", nil
	}
	parts := make([]string, len(ports))
	for i, port := range ports {
		parts[i] = strconv.Itoa(port)
	}
	return strings.Join(parts, ","), nil
}

// bruteForce attempts weak credentials against the service ports the scanner
// found (ssh/mysql/postgresql/redis/ftp), writing each hit to the report. It
// runs independently of the web probe chain; non-service ports are ignored by
// the engine's routing.
func (p *Pipeline) bruteForce(ctx context.Context, openPorts []portscan.Result, services map[string]string) {
	endpoints := make([]gopocs.Endpoint, 0, len(openPorts))
	for _, r := range openPorts {
		ep := gopocs.Endpoint{Host: r.Host, Port: r.Port}
		if svc := services[fmt.Sprintf("%s:%d", r.Host, r.Port)]; svc != "" {
			ep.Service = svc
		}
		endpoints = append(endpoints, ep)
	}

	dictDir := filepath.Join(p.configDir, "dict")
	infof("weak-credential brute force on %d open port(s)...\n", len(endpoints))
	opts := buildGoPocOptions(p.cfg, dictDir)
	eng := gopocs.New(opts)
	progress := p.progress(ctx, "GoPoC", "漏洞结果", -1)
	defer progress.Close()

	n := 0
	for f := range eng.Run(ctx, endpoints) {
		progress.Advance(nil)
		printFinding(f)
		if werr := p.reporter.WriteFinding(f); werr != nil {
			warnf("report: %v\n", werr)
		}
		_ = p.auditor.LogInfo("weak-cred", map[string]any{
			"id": f.ID, "target": f.Target, "desc": f.Description,
		})
		n++
	}
	infof("weak credentials: %d\n", n)
}

// detectServices fingerprints each open port so brute forcing routes by the
// real service, not just the port number. Returns host:port → service name.
func (p *Pipeline) detectServices(ctx context.Context, openPorts []portscan.Result) map[string]string {
	eps := make([]servicedetect.Endpoint, 0, len(openPorts))
	for _, r := range openPorts {
		eps = append(eps, servicedetect.Endpoint{Host: r.Host, Port: r.Port})
	}
	infof("fingerprinting %d open port(s)...\n", len(eps))

	svcOpts := servicedetect.DefaultOptions()
	svcOpts.Threads = p.cfg.ServiceDetectThreads
	svcOpts.TimeoutSeconds = p.cfg.ServiceDetectTimeout
	progress := p.progress(ctx, "服务识别", "端点", int64(len(eps)))
	defer progress.Close()
	svcOpts.OnComplete = progress.Advance
	det := servicedetect.New(svcOpts)
	out := make(map[string]string)
	for res := range det.Detect(ctx, eps) {
		if res.Service == "" {
			continue
		}
		out[fmt.Sprintf("%s:%d", res.Host, res.Port)] = res.Service
		p.recordAsset(types.Asset{Host: res.Host, Port: res.Port, Service: res.Service, Source: "service-probe", Status: "service-detected"})
		svcLine(res.Service, res.Host, res.Port)
		_ = p.auditor.LogInfo("service", map[string]any{
			"host": res.Host, "port": res.Port, "service": res.Service, "version": res.Version,
		})
	}
	infof("services identified: %d\n", len(out))
	return out
}

// recon resolves search-query targets through the uncover engines (fofa/hunter/
// quake) into open host:port assets, feeding the same downstream path as the
// port scanner. It needs internet egress and API keys (env vars); a missing-key
// error is reported per query, not fatal.
func (p *Pipeline) recon(ctx context.Context, queries []string) []portscan.Result {
	infof("recon: %d search query(ies) via fofa/hunter/quake...\n", len(queries))
	opts := buildReconOptions(p.cfg)
	if opts.HunterFofa {
		infof("recon: Hunter seeds -> FOFA port enrichment (up to %d assets per seed IP)\n", opts.Limit)
	}
	src := uncover.New(opts)
	progress := p.progress(ctx, "测绘查询", "查询", int64(len(queries)))
	defer progress.Close()

	seen := make(map[string]struct{})
	var results []portscan.Result
	for _, q := range queries {
		if ctx.Err() != nil {
			break
		}
		assets, err := src.Query(ctx, q, p.cfg.ReconLimit)
		progress.Advance(err)
		if err != nil {
			warnf("recon %q: %v\n", q, err)
		}
		for _, a := range assets {
			if a.IP != "" && !p.cfg.AllowLocalAreaDomain && isPrivateIP(a.IP) {
				continue
			}
			host := a.Host
			if p.cfg.OnlyIPPort && a.IP != "" {
				host = a.IP
			}
			if host == "" {
				host = a.IP
			}
			if host == "" || a.Port == 0 {
				continue
			}
			a.Host = host
			a.Status = "reported"
			p.recordAsset(a)
			key := fmt.Sprintf("%s:%d", host, a.Port)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			results = append(results, portscan.Result{Host: host, Port: a.Port})
			_ = p.auditor.LogInfo("recon", map[string]any{"source": a.Source, "host": host, "port": a.Port, "url": a.URL})
		}
	}
	infof("recon assets: %d\n", len(results))
	return results
}

func (p *Pipeline) enumerateSubdomains(ctx context.Context, domains []string) []string {
	infof("subdomain enumeration for %d domain(s)...\n", len(domains))

	set := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		set[d] = struct{}{}
	}

	// Active brute first — it catches subdomains absent from passive sources.
	if !p.cfg.NoSubBrute {
		for _, h := range p.subdomainBrute(ctx, domains) {
			set[h] = struct{}{}
		}
	}

	if shouldRunPassiveSubfinder(p.cfg) {
		opts := subfinder.DefaultOptions()
		opts.Domains = domains
		opts.Proxy = p.cfg.ProxyURL
		results, errCh, err := subfinder.New(opts).Run(ctx)
		if err != nil {
			warnf("subfinder: %v\n", err) // keep brute results; don't abort enum
		} else {
			for r := range results {
				set[r.Host] = struct{}{}
			}
			for e := range errCh {
				if e != nil {
					warnf("subfinder: %v\n", e)
				}
			}
		}
	}

	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	infof("subdomains: %d total\n", len(out))
	return out
}

// subdomainBrute resolves "<word>.<domain>" candidates and keeps those that
// answer. Wildcard-DNS domains (a sentinel label still resolves) are skipped,
// else every word "resolves" and floods the scan with non-existent hosts.
func (p *Pipeline) subdomainBrute(ctx context.Context, domains []string) []string {
	words, err := subbrute.LoadWordlist(configuredPath(p.cfg.SubdomainWordListFile, filepath.Join(p.configDir, "dict", "subdomains.txt")))
	if err != nil {
		warnf("subbrute: %v; skipping brute-force\n", err)
		return nil
	}

	dnsOpts := dnsx.DefaultOptions()
	if p.cfg.SubdomainBruteThreads > 0 {
		dnsOpts.Threads = p.cfg.SubdomainBruteThreads
	}
	r, err := dnsx.New(dnsOpts)
	if err != nil {
		warnf("subbrute dnsx: %v; skipping brute-force\n", err)
		return nil
	}

	var bruteable []string
	for _, d := range domains {
		if ips, _ := r.Resolve("zzqx9k7wildcardprobe." + d); len(ips) > 0 {
			infof("subbrute: %s has wildcard DNS, skipping brute-force\n", d)
			continue
		}
		bruteable = append(bruteable, d)
	}
	if len(bruteable) == 0 {
		return nil
	}

	candidates := subbrute.Candidates(bruteable, words)
	infof("subbrute: resolving %d candidate(s) across %d domain(s)...\n", len(candidates), len(bruteable))

	var found []string
	for res := range r.ResolveMany(ctx, candidates) {
		if res.Err == "" && len(res.IPs) > 0 {
			found = append(found, res.Host)
		}
	}
	infof("subbrute: %d subdomain(s) resolved\n", len(found))
	return found
}

// identifyCDN flags domains behind a CDN/WAF so the operator knows the resolved
// IP is an edge, not the origin. Flagged domains are still probed by default
// (probing through a CDN reaches the app); -skip-cdn excludes them.
func (p *Pipeline) identifyCDN(ctx context.Context, domains []string) []string {
	infof("CDN identification on %d domain(s)...\n", len(domains))

	results := make([]cdn.Result, len(domains))
	sem := make(chan struct{}, 20)
	var wg sync.WaitGroup
	for i, d := range domains {
		select {
		case <-ctx.Done():
			wg.Wait()
			return domains // cancelled: don't drop anything
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(i int, d string) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = cdn.Check(d)
		}(i, d)
	}
	wg.Wait()

	keep := make([]string, 0, len(domains))
	flagged := 0
	for i, d := range domains {
		if results[i].IsCDN {
			flagged++
			_ = p.auditor.LogInfo("cdn", map[string]any{"domain": d, "provider": results[i].Provider})
			_ = p.reporter.WriteFingerprint(d, types.Fingerprint{
				Name: "CDN: " + results[i].Provider, Target: d, Source: "cdn", Confidence: 80,
			})
			if shouldDropCDN(p.cfg) {
				continue
			}
		}
		keep = append(keep, d)
	}
	if shouldDropCDN(p.cfg) {
		infof("CDN: %d flagged and dropped (-skip-cdn), %d kept\n", flagged, len(keep))
	} else {
		infof("CDN: %d flagged (still probed; -skip-cdn to exclude)\n", flagged)
	}
	return keep
}

// resolveDomains keeps only domains that resolve to at least one IP and records
// the host->IP mapping in the audit log. Dead names are dropped here so httpx
// does not waste connections on them.
func (p *Pipeline) resolveDomains(ctx context.Context, domains []string) []string {
	infof("resolving %d domain(s)...\n", len(domains))
	r, err := dnsx.New(dnsx.DefaultOptions())
	if err != nil {
		warnf("dnsx: %v; passing domains through unresolved\n", err)
		return domains
	}

	var live []string
	for res := range r.ResolveMany(ctx, domains) {
		if res.Err != "" || len(res.IPs) == 0 {
			continue
		}
		live = append(live, res.Host)
		p.recordHostIPs(res.Host, res.IPs)
		_ = p.auditor.LogInfo("resolve", map[string]any{"host": res.Host, "ips": res.IPs})
	}
	infof("resolved (live): %d\n", len(live))
	return live
}

// shiroScan brute-forces the Shiro rememberMe key on each live web root. The
// per-target key loop is sequential; only the targets run in parallel, so a
// vulnerable host isn't hit by the whole key list at once.
func (p *Pipeline) shiroScan(ctx context.Context, urls []string) {
	urls = shiroTargets(urls)
	if len(urls) == 0 {
		return
	}
	keys, err := shiro.LoadKeys(filepath.Join(p.configDir, "dict", "shirokeys.txt"))
	if err != nil {
		warnf("shiro: %v; skipping shiro check\n", err)
		return
	}
	sc := shiro.New(keys, 10*time.Second, p.cfg.ProxyURL)
	progress := p.progress(ctx, "Shiro 检测", "目标", int64(len(urls)))
	defer progress.Close()
	infof("shiro key check on %d web root(s) (%d keys)...\n", len(urls), len(keys))

	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup
	var mu sync.Mutex
	hits := 0
	for _, u := range urls {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			defer func() { <-sem }()
			f, err := sc.Scan(ctx, u)
			progress.Advance(err)
			if err != nil || f == nil {
				return
			}
			printFinding(*f)
			if werr := p.reporter.WriteFinding(*f); werr != nil {
				warnf("report: %v\n", werr)
			}
			_ = p.auditor.LogInfo("finding", map[string]any{"id": f.ID, "severity": string(f.Severity), "target": f.Target})
			mu.Lock()
			hits++
			mu.Unlock()
		}(u)
	}
	wg.Wait()
	infof("shiro: %d weak key(s) found\n", hits)
}

func shiroTargets(urls []string) []string {
	normalized := make([]string, 0, len(urls))
	hasRoot := make(map[string]bool)
	for _, raw := range urls {
		target, root, isRoot := normalizeShiroTarget(raw)
		if target == "" {
			continue
		}
		normalized = append(normalized, target)
		if isRoot {
			hasRoot[root] = true
		}
	}

	seen := make(map[string]struct{}, len(normalized))
	out := make([]string, 0, len(normalized))
	for _, target := range normalized {
		_, root, _ := normalizeShiroTarget(target)
		if hasRoot[root] {
			target = root
		}
		if _, ok := seen[target]; ok {
			continue
		}
		seen[target] = struct{}{}
		out = append(out, target)
	}
	return out
}

func normalizeShiroTarget(raw string) (target, root string, isRoot bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", "", false
	}
	root = u.Scheme + "://" + u.Host
	u.RawQuery = ""
	u.Fragment = ""
	u.Path = stripPathParams(u.Path)
	if u.Path == "" || u.Path == "/" {
		return root, root, true
	}
	return u.String(), root, false
}

func stripPathParams(path string) string {
	if path == "" {
		return ""
	}
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if idx := strings.IndexByte(part, ';'); idx >= 0 {
			parts[i] = part[:idx]
		}
	}
	return strings.Join(parts, "/")
}

// runNuclei scans the live URLs. Precise mode (default) loads only the POC
// files the fingerprint hits map to; full mode (-full) runs the whole
// nuclei-templates directory.
func (p *Pipeline) runNuclei(ctx context.Context, urls []string, fpHits map[string][]string) (err error) {
	defer func() {
		if errors.Is(err, nuclei.ErrTemplatesFiltered) {
			err = nil
		}
	}()
	opts := buildNucleiOptions(p.cfg)
	opts.TemplatesDir = p.nucleiTemplateDir()

	if p.cfg.FullScan {
		tmplDir := opts.TemplatesDir
		if info, err := os.Stat(tmplDir); err != nil || !info.IsDir() {
			return fmt.Errorf("nuclei templates unavailable at %s; run `dddd update` first", tmplDir)
		}
		infof("nuclei full scan: %d target(s) x all templates...\n", len(urls))
	} else if strings.TrimSpace(p.cfg.PocName) != "" {
		pocs := p.resolvePOCsByQuery(p.cfg.PocName)
		targets := directPOCTargets(urls)
		if len(pocs) == 0 || len(targets) == 0 {
			infoln("nuclei fuzzy POC: no matched POC or target, skipping vuln scan")
			return nil
		}
		opts.Templates = pocs
		infof("nuclei fuzzy POC scan: %d target(s) x %d POC(s)...\n", len(targets), len(pocs))
		return p.runNucleiBatch(ctx, opts, targets)
	} else {
		targetPOCs := p.resolvePOCTargets(fpHits, urls...)
		if len(targetPOCs) == 0 {
			infoln("nuclei precise: no fingerprint-matched POCs, skipping vuln scan")
			return nil
		}
		return p.runPreciseNuclei(ctx, opts, targetPOCs)
	}

	return p.runNucleiBatch(ctx, opts, urls)
}

func (p *Pipeline) runPreciseNuclei(ctx context.Context, baseOpts nuclei.Options, targetPOCs map[string][]string) error {
	var failures []error
	completed := false
	groups := groupTargetsByTemplates(targetPOCs)
	infof("nuclei precise scan: %d target group(s) across %d target(s)...\n", len(groups), len(targetPOCs))
	for i, group := range groups {
		opts := baseOpts
		opts.Templates = group.templates
		infof("nuclei precise group %d/%d: %d target(s) x %d POC(s)...\n", i+1, len(groups), len(group.targets), len(group.templates))
		err := p.runNucleiBatch(ctx, opts, group.targets)
		switch {
		case err == nil:
			completed = true
		case !errors.Is(err, nuclei.ErrTemplatesFiltered):
			failures = append(failures, err)
		}
	}
	if !completed {
		return errors.Join(failures...)
	}
	return nil
}

func (p *Pipeline) runNucleiBatch(ctx context.Context, opts nuclei.Options, urls []string) (batchErr error) {
	progress := p.progress(ctx, "Nuclei", "批次", 1)
	matched := 0
	defer func() {
		switch {
		case ctx.Err() != nil:
			infoln("nuclei outcome: canceled")
		case errors.Is(batchErr, nuclei.ErrTemplatesFiltered):
			infoln("nuclei outcome: skipped (all candidate templates filtered out)")
		case batchErr != nil:
			warnf("nuclei outcome: failed: %v\n", batchErr)
		case matched == 0:
			infoln("nuclei outcome: completed with no findings")
		default:
			infof("nuclei outcome: completed with %d match(es)\n", matched)
		}
		if ctx.Err() == nil && !errors.Is(batchErr, nuclei.ErrTemplatesFiltered) {
			progress.Advance(batchErr)
		}
		progress.Close()
	}()
	sc, err := nuclei.New(ctx, opts)
	if err != nil {
		warnf("nuclei init: %v\n", err)
		return err
	}
	defer sc.Close()

	findings, errCh, err := sc.Scan(ctx, urls)
	if err != nil {
		warnf("nuclei scan: %v\n", err)
		return err
	}

	versions := newNacosVersions(p.cfg.ProxyURL, time.Duration(p.cfg.WebTimeout)*time.Second)
	defer versions.client.CloseIdleConnections()
	n := 0
	for f := range findings {
		matched++
		if p.counts.SeenFinding(f) {
			continue
		}
		f = versions.enrich(ctx, f)
		printFinding(f)
		if werr := p.reporter.WriteFinding(f); werr != nil {
			warnf("report: %v\n", werr)
		}
		_ = p.auditor.LogInfo("finding", map[string]any{
			"id": f.ID, "severity": string(f.Severity), "target": f.Target,
		})
		n++
	}
	for e := range errCh {
		if e != nil {
			batchErr = errors.Join(batchErr, e)
			if !errors.Is(e, nuclei.ErrTemplatesFiltered) {
				warnf("nuclei: %v\n", e)
			}
		}
	}
	infof("findings: %d\n", n)
	return batchErr
}

func buildReporter(cfg config.Config) (reporter.Reporter, error) {
	var sinks []reporter.Reporter
	switch cfg.OutputType {
	case "json":
		jr, err := reporter.NewJSONFile(cfg.Output)
		if err != nil {
			return nil, fmt.Errorf("app: json reporter: %w", err)
		}
		sinks = append(sinks, jr)
	default:
		tr, err := reporter.NewTextFile(cfg.Output)
		if err != nil {
			return nil, fmt.Errorf("app: text reporter: %w", err)
		}
		sinks = append(sinks, tr)
	}
	if cfg.HTMLOutput != "" {
		sinks = append(sinks, reporter.NewHTML(cfg.HTMLOutput))
	}
	return reporter.NewMulti(sinks...), nil
}

func stripPaths(urls []string) []string {
	out := make([]string, 0, len(urls))
	seen := make(map[string]struct{})
	for _, u := range urls {
		i := strings.Index(u, "://")
		if i < 0 {
			continue
		}
		hostStart := i + 3
		if j := strings.IndexByte(u[hostStart:], '/'); j >= 0 {
			u = u[:hostStart+j]
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	return out
}

var httpProbePorts = map[int]struct{}{
	80: {}, 81: {}, 88: {}, 443: {}, 300: {}, 1080: {}, 3000: {},
	4443: {}, 4567: {}, 5000: {}, 5100: {}, 5800: {}, 5985: {}, 5986: {},
	7001: {}, 7070: {}, 7443: {}, 7777: {}, 8000: {}, 8001: {},
	8008: {}, 8043: {}, 8080: {}, 8081: {}, 8088: {}, 8089: {}, 8090: {},
	8180: {}, 8443: {}, 8448: {}, 8888: {}, 9000: {}, 9001: {}, 9043: {},
	8848: {}, 9060: {}, 9080: {}, 9090: {}, 9200: {}, 9443: {}, 9999: {}, 10000: {},
	18080: {},
}

func shouldHTTPProbe(port int, key string, services map[string]string) bool {
	if svc := services[key]; svc != "" {
		switch svc {
		case "http", "https", "http-alt", "ssl", "unknown":
			return true
		case "ssh", "ftp", "smtp", "mysql", "mssql", "oracle", "redis",
			"mongodb", "smb", "rdp", "telnet", "netbios", "rpc", "adb",
			"memcached", "jdwp", "postgresql":
			return false
		}
	}
	_, ok := httpProbePorts[port]
	return ok
}

func webProbeInputs(openPorts []portscan.Result, services map[string]string) []string {
	var out []string
	for _, r := range openPorts {
		key := fmt.Sprintf("%s:%d", r.Host, r.Port)
		if shouldHTTPProbe(r.Port, key, services) {
			out = append(out, key)
		}
	}
	return out
}

// retainPortsWithWarnings is shared by TCP and SYN results. Neither port count
// nor layout proves the absence of a real service, so diagnostics must not filter.
func (p *Pipeline) retainPortsWithWarnings(results []portscan.Result) []portscan.Result {
	for host, n := range portscan.DetectContiguousRuns(results, p.cfg.FirewallRunLen) {
		warnf("%s: %d ports in long consecutive blocks; service identity is unconfirmed, all ports retained for detection\n", host, n)
		_ = p.auditor.LogInfo("port-anomaly", map[string]any{"host": host, "reason": "contiguous", "ports": n, "threshold": p.cfg.FirewallRunLen, "action": "retained"})
	}
	if p.cfg.PortsThreshold <= 0 {
		return results
	}
	counts := make(map[string]int)
	for _, r := range results {
		counts[r.Host]++
	}
	for host, n := range counts {
		if n > p.cfg.PortsThreshold {
			warnf("%s: %d open ports exceeds warning threshold %d; all ports retained, service detection may take longer\n", host, n, p.cfg.PortsThreshold)
			_ = p.auditor.LogInfo("port-anomaly", map[string]any{"host": host, "reason": "count", "ports": n, "threshold": p.cfg.PortsThreshold, "action": "retained"})
		}
	}
	return results
}

func excludeFrom(ports, exclude []int) []int {
	exm := make(map[int]struct{}, len(exclude))
	for _, p := range exclude {
		exm[p] = struct{}{}
	}
	var out []int
	for _, p := range ports {
		if _, ok := exm[p]; !ok {
			out = append(out, p)
		}
	}
	return out
}

func dedup(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// recordHostIPs maps each resolved IP back to a hostname (IP-literal hosts are
// skipped) so vhostProbe can re-request IP roots by domain.
func (p *Pipeline) recordHostIPs(host string, ips []string) {
	if host == "" || net.ParseIP(host) != nil {
		return
	}
	for _, ip := range ips {
		if ip == "" {
			continue
		}
		p.ipDomains[ip] = appendUnique(p.ipDomains[ip], host)
	}
}

func splitURL(raw string) (scheme, host, port string) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", ""
	}
	return u.Scheme, u.Hostname(), u.Port()
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func isPrivateIP(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

func rootURL(raw string) string {
	roots := stripPaths([]string{raw})
	if len(roots) == 0 {
		return raw
	}
	return roots[0]
}

// runLowPerception pulls assets from Hunter and fingerprints each web asset from
// the banner Hunter returns — no packet reaches the target. Web roots go to
// nuclei, non-web services to gopocs (the exploit phase itself still sends).
func (p *Pipeline) runLowPerception(ctx context.Context, queries []string) error {
	if len(queries) == 0 {
		fmt.Println("\x1b[31m[!]\x1b[0m low-perception (-lpm) needs a Hunter query as -t, e.g. -t 'app=\"seeyon\"'")
		return nil
	}

	client, err := hunter.New(hunter.Options{
		APIKey:   os.Getenv("HUNTER_API_KEY"),
		PageSize: p.cfg.HunterPageSize,
		MaxPages: p.cfg.HunterMaxPages,
		Proxy:    p.cfg.ProxyURL,
	})
	if err != nil {
		return fmt.Errorf("app: low-perception: %w", err)
	}

	var liveURLs []string
	fpHits := make(map[string][]string)
	var openPorts []portscan.Result
	services := make(map[string]string)

	progress := p.progress(ctx, "Hunter 低感知", "查询", int64(len(queries)))
	defer progress.Close()
	for _, q := range queries {
		if ctx.Err() != nil {
			break
		}
		fmt.Printf("\x1b[32m[*]\x1b[0m hunter low-perception query: %s\n", q)
		assets, qerr := client.Search(ctx, q)
		progress.Advance(qerr)
		if qerr != nil {
			fmt.Printf("\x1b[31m[!]\x1b[0m hunter: %v\n", qerr)
			continue
		}
		for _, a := range assets {
			p.recordAsset(types.Asset{Host: a.IP, IP: a.IP, Port: a.Port, Title: a.Title, Service: a.Protocol, Source: "hunter", Status: "reported"})
			if a.IsWeb {
				rootURL := fmt.Sprintf("%s://%s:%d", webScheme(a.Protocol), a.IP, a.Port)
				b := hunter.ParseBanner(a.Banner)
				fctx := fingerdsl.Context{
					"body":     b.Body,
					"header":   b.Header,
					"title":    a.Title,
					"banner":   b.Server,
					"protocol": webScheme(a.Protocol),
				}
				for _, fp := range p.finger.Match(fctx) {
					fp.Target = rootURL
					if werr := p.reporter.WriteFingerprint(rootURL, fp); werr != nil {
						fmt.Printf("\x1b[31m[!]\x1b[0m report: %v\n", werr)
					}
					fpHits[rootURL] = append(fpHits[rootURL], fp.Name)
				}
				p.recordAsset(types.Asset{Host: a.IP, IP: a.IP, Port: a.Port, URL: rootURL, Title: a.Title, Service: a.Protocol, Fingerprints: fpHits[rootURL], Source: "hunter", Status: "reported"})
				liveURLs = append(liveURLs, rootURL)
				_ = p.auditor.LogInfo("hunter-web", map[string]any{"url": rootURL, "title": a.Title})
			} else {
				openPorts = append(openPorts, portscan.Result{Host: a.IP, Port: a.Port})
				if a.Protocol != "" {
					services[fmt.Sprintf("%s:%d", a.IP, a.Port)] = a.Protocol
				}
				_ = p.auditor.LogInfo("hunter-service", map[string]any{"host": a.IP, "port": a.Port, "protocol": a.Protocol})
			}
		}
	}

	progress.Close()
	liveURLs = dedup(liveURLs)
	fmt.Printf("\x1b[32m[*]\x1b[0m low-perception: %d web root(s), %d service(s) — no packet sent to targets\n", len(liveURLs), len(openPorts))

	if len(openPorts) > 0 && shouldRunGoPocs(p.cfg) {
		p.bruteForce(ctx, openPorts, services)
	}
	if len(liveURLs) > 0 && !p.cfg.NoPoc && !p.cfg.NoWebPoc {
		err := p.runNuclei(ctx, liveURLs, fpHits)
		if shouldRunShiro(p.cfg) {
			p.shiroScan(ctx, liveURLs)
		}
		return err
	}
	return nil
}

func webScheme(proto string) string {
	if strings.EqualFold(proto, "https") {
		return "https"
	}
	return "http"
}

func configuredPath(custom, fallback string) string {
	if strings.TrimSpace(custom) != "" {
		return custom
	}
	return fallback
}

func (p *Pipeline) nucleiTemplateDir() string {
	return configuredPath(p.cfg.NucleiTemplateDir, configuredPath(p.cfg.SavedNucleiTemplateDir, filepath.Join(p.configDir, "nuclei-templates")))
}

func (p *Pipeline) workflowYamlPath() string {
	return configuredPath(p.cfg.WorkflowYamlPath, filepath.Join(p.configDir, "pocs", "mapping.yaml"))
}

func (p *Pipeline) legacyPOCDir() string {
	if strings.TrimSpace(p.cfg.NucleiTemplateDir) != "" {
		return p.cfg.NucleiTemplateDir
	}
	return filepath.Join(p.configDir, "pocs", "legacy")
}
