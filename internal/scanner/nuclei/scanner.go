// Package nuclei wraps projectdiscovery/nuclei/v3 lib SDK with a
// channel-based, dddd-next-friendly API.
//
// The original dddd called into a forked exportrunner.ExportRunnerNew that
// exposed nuclei internals; we use the upstream public lib SDK instead. That
// constrains us to: NewNucleiEngineCtx → LoadAllTemplates → LoadTargets →
// ExecuteCallbackWithCtx → Close. Anything outside this contract has to be
// rebuilt on top of the SDK rather than reaching into private packages.
//
// Design notes:
//   - We project nuclei's output.ResultEvent onto types.Finding so callers
//     never import any nuclei package directly. Upstream field churn stops at
//     the toFinding boundary.
//   - The callback-based SDK is wrapped into a channel of findings, mirroring
//     how internal/discovery/httpprobe surfaces httpx results — same mental
//     model across the project.
//   - DisableUpdateCheck() + SetTemplatesDir pin nuclei to dddd-next's own
//     templates and skip the startup phone-home; `dddd update` owns updates.
package nuclei

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"dddd-next/internal/netguard"
	_ "dddd-next/internal/nucleiinit"
	"dddd-next/internal/types"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/writer"
	nucleilib "github.com/projectdiscovery/nuclei/v3/lib"
	nucleiconfig "github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/index"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// Options configures a Scanner. Use DefaultOptions() for safe baseline values.
type Options struct {
	// TemplatesDir is required even with explicit Templates: it also resolves
	// payloads and other resources referenced relative to the template root.
	TemplatesDir string

	// Templates is an explicit list of POC file paths. When set, nuclei loads
	// exactly these instead of walking TemplatesDir — the fingerprint→POC path.
	Templates []string

	// TemplateIDs filters templates by their `id:` field. This is the bridge
	// between dddd-next's fingerprint engine and targeted POC execution —
	// fingerprint hits → list of template IDs → only those templates run.
	TemplateIDs []string

	// Tags / ExcludeTags filter templates by tag membership.
	Tags        []string
	ExcludeTags []string

	// Severities is a CSV string accepted by nuclei (e.g. "high,critical").
	Severities        string
	ExcludeSeverities string

	// Concurrency tuning. Zero values fall back to library defaults.
	Concurrency     int // template concurrency (per host)
	HostConcurrency int // host concurrency (per template)

	// Proxy is a list of proxy URLs (e.g. ["http://127.0.0.1:7890"]).
	Proxy []string

	Headless         bool
	Code             bool
	NoInteractsh     bool
	InteractshServer string
	InteractshToken  string

	// DisableUpdate stops nuclei from trying to upgrade templates on startup.
	// Default true — `dddd update` owns template lifecycle.
	DisableUpdate bool

	// Silent / Verbose / Debug control nuclei's internal log verbosity.
	// Default Silent=true so SDK callers don't get raw banners on stdout.
	Silent  bool
	Verbose bool
	Debug   bool

	// ResponseReadSize caps the bytes read from each response body.
	// Default 5 MiB matches nuclei CLI behavior.
	ResponseReadSize int
}

// DefaultOptions returns the recommended baseline for SDK consumers.
func DefaultOptions() Options {
	return Options{
		Concurrency:      25,
		HostConcurrency:  25,
		DisableUpdate:    true,
		Silent:           true,
		ResponseReadSize: 5 * 1024 * 1024,
	}
}

// Scanner runs nuclei templates against a set of targets and emits findings.
//
// One Scanner can be reused across multiple Scan calls but is NOT safe for
// concurrent calls, including Close. Use multiple Scanners for parallel scans.
type Scanner struct {
	opts   Options
	ctx    context.Context
	engine *nucleilib.NucleiEngine
	closed bool
}

// New constructs a Scanner. The provided ctx is bound to the underlying
// nuclei engine — canceling it tears down in-flight scans.
//
// Errors are wrapped with the "nuclei:" prefix for easy log grepping.
func New(ctx context.Context, opts Options) (*Scanner, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if netguard.Enabled() && (opts.Headless || opts.Code) {
		if err := netguard.VerifyIsolation(); err != nil {
			return nil, fmt.Errorf("nuclei: kernel isolation required: %w", err)
		}
	}
	if strings.TrimSpace(opts.TemplatesDir) == "" {
		return nil, errors.New("nuclei: template root directory is required")
	}
	root, err := filepath.Abs(opts.TemplatesDir)
	if err != nil {
		return nil, fmt.Errorf("nuclei: resolve template root: %w", err)
	}
	opts.TemplatesDir = root
	if err := ensureIgnoreFile(); err != nil {
		return nil, fmt.Errorf("nuclei: prepare ignore file: %w", err)
	}
	// Explicit POC files still resolve shared resources through this global.
	nucleiconfig.DefaultConfig.SetTemplatesDir(root)
	sdkOpts := buildSDKOptions(opts)
	sdkOpts = append(sdkOpts, func(e *nucleilib.NucleiEngine) error {
		e.Options().ControlledContext = ctx
		return nil
	})
	engine, err := nucleilib.NewNucleiEngineCtx(ctx, sdkOpts...)
	if err != nil {
		return nil, fmt.Errorf("nuclei: init engine: %w", err)
	}
	return &Scanner{opts: opts, ctx: ctx, engine: engine}, nil
}

// Scan executes nuclei against targets, sending each match to the returned
// channel. The channel closes after execution and pending OOB callbacks finish.
// Cancellation stops result delivery. Any fatal scan error is delivered exactly once before
// errCh is closed.
//
// Caller must drain `findings` to completion (otherwise the producer
// goroutine leaks) and invoke Close() once finished with this Scanner.
func (s *Scanner) Scan(ctx context.Context, targets []string) (findings <-chan types.Finding, errCh <-chan error, err error) {
	if len(targets) == 0 {
		return nil, nil, errors.New("nuclei: no targets")
	}
	if s.closed {
		return nil, nil, errors.New("nuclei: scanner is closed")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if s.engine == nil {
		fresh, err := New(s.ctx, s.opts)
		if err != nil {
			return nil, nil, err
		}
		s.engine = fresh.engine
	}

	// LoadAllTemplates may take seconds — front-load it so the caller fails
	// fast on a misconfigured templates directory rather than seeing an
	// empty findings channel.
	if err := s.engine.LoadAllTemplates(); err != nil {
		return nil, nil, fmt.Errorf("nuclei: load templates: %w", err)
	}
	s.engine.LoadTargets(targets, false)

	out := make(chan types.Finding, 16)
	errs := make(chan error, 1)
	go func() {
		defer close(out)
		defer close(errs)
		defer func() {
			// ExecuteCallbackWithCtx waits for template execution, not OOB polling.
			// Close drains the polling client before its result stream can close.
			s.engine.Close()
			s.engine = nil
		}()

		callback := func(ev *output.ResultEvent) {
			if ev == nil {
				return
			}
			select {
			case out <- toFinding(ev):
			case <-ctx.Done():
			}
		}

		if execErr := s.engine.ExecuteCallbackWithCtx(ctx, callback); execErr != nil {
			if errors.Is(execErr, nucleilib.ErrNoTemplatesAvailable) && ctx.Err() == nil && s.allTemplatesFiltered(ctx) {
				errs <- ErrTemplatesFiltered
				return
			}
			errs <- fmt.Errorf("nuclei: execute: %w", execErr)
		}
	}()

	return out, errs, nil
}

// ErrTemplatesFiltered means a batch had candidates but none passed its configured filters.
var ErrTemplatesFiltered = errors.New("nuclei: all candidate templates filtered out")

// The SDK reports the same empty-store error for bad templates and filtered templates.
// Inspect metadata only, and preserve the error unless every candidate is accounted for.
func (s *Scanner) allTemplatesFiltered(ctx context.Context) bool {
	exec := s.engine.GetExecuterOptions()
	opts := exec.Options
	filter := index.Filter{Tags: opts.Tags, IncludeTags: opts.IncludeTags, ExcludeTags: opts.ExcludeTags, IDs: opts.IncludeIds, ExcludeIDs: opts.ExcludeIds, Severities: opts.Severities, ExcludeSeverities: opts.ExcludeSeverities}
	if filter.IsEmpty() {
		return false
	}
	paths, failures := exec.Catalog.GetTemplatesPath(opts.Templates)
	if len(paths) == 0 || len(failures) > 0 {
		return false
	}
	for _, path := range paths {
		if ctx.Err() != nil {
			return false
		}
		value, err := s.engine.GetParser().ParseTemplate(path, exec.Catalog)
		if err != nil {
			return false
		}
		tpl, ok := value.(*templates.Template)
		if !ok || tpl == nil || filter.Matches(index.NewMetadataFromTemplate(path, tpl)) {
			return false
		}
	}
	return true
}

// Close releases resources held by the underlying nuclei engine. Safe to call
// multiple times; nil-safe.
func (s *Scanner) Close() error {
	if s == nil {
		return nil
	}
	s.closed = true
	if s.engine != nil {
		s.engine.Close()
		s.engine = nil
	}
	return nil
}

// ensureIgnoreFile creates the SDK's private ignore file without replacing
// existing rules.
func ensureIgnoreFile() error {
	ignore := nucleiconfig.DefaultConfig.GetIgnoreFilePath()
	file, err := os.OpenFile(ignore, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if os.IsExist(err) {
		info, statErr := os.Stat(ignore)
		if statErr != nil {
			return statErr
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("ignore path is not a regular file: %s", ignore)
		}
		return nil
	}
	if err != nil {
		return err
	}
	_, writeErr := file.WriteString("tags: []\nfiles: []\n")
	return errors.Join(writeErr, file.Close())
}

// buildSDKOptions translates dddd-next Options into the SDK's functional
// options slice. Kept as a free function so it's trivially testable without
// initializing a real engine.
func buildSDKOptions(o Options) []nucleilib.NucleiSDKOptions {
	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(writer.NewCLI())
	opts := []nucleilib.NucleiSDKOptions{nucleilib.WithLogger(logger)}
	if o.Headless {
		opts = append(opts, nucleilib.EnableHeadlessWithOpts(&nucleilib.HeadlessOpts{UseChrome: true, PageTimeout: 20}))
	}
	if o.Code {
		opts = append(opts, nucleilib.EnableCodeTemplates())
	}
	if netguard.Enabled() {
		opts = append(opts, nucleilib.WithControlledDialer(netguard.Dialer{Operation: "exploit"}.DialContext))
		oob := interactsh.DefaultOptions(nil, nil, nil)
		oob.NoInteractsh = o.NoInteractsh
		if !o.NoInteractsh {
			client, err := netguard.OobClient()
			if err != nil {
				opts = append(opts, func(*nucleilib.NucleiEngine) error { return err })
			} else {
				oob.HTTPClient = client
				oob.ServerURL = os.Getenv("TANDEMSEC_OOB_SERVER")
				oob.DisableHttpFallback = true
			}
		}
		opts = append(opts, nucleilib.WithInteractshOptions(nucleilib.InteractshOpts(*oob)))
	}

	switch {
	case len(o.Templates) > 0:
		opts = append(opts, nucleilib.WithTemplatesOrWorkflows(nucleilib.TemplateSources{
			Templates: o.Templates,
		}))
	case o.TemplatesDir != "":
		opts = append(opts, nucleilib.WithTemplatesOrWorkflows(nucleilib.TemplateSources{
			Templates: []string{o.TemplatesDir},
		}))
	}

	filters := nucleilib.TemplateFilters{
		IDs:               o.TemplateIDs,
		Tags:              o.Tags,
		ExcludeTags:       o.ExcludeTags,
		Severity:          o.Severities,
		ExcludeSeverities: o.ExcludeSeverities,
	}
	if hasFilters(filters) {
		opts = append(opts, nucleilib.WithTemplateFilters(filters))
	}

	if o.Concurrency > 0 || o.HostConcurrency > 0 {
		opts = append(opts, nucleilib.WithConcurrency(nucleilib.Concurrency{
			TemplateConcurrency:           orDefault(o.Concurrency, 25),
			HostConcurrency:               orDefault(o.HostConcurrency, 25),
			HeadlessHostConcurrency:       10,
			HeadlessTemplateConcurrency:   10,
			JavascriptTemplateConcurrency: 10,
			TemplatePayloadConcurrency:    25,
			ProbeConcurrency:              50,
		}))
	}

	opts = append(opts, nucleilib.WithVerbosity(nucleilib.VerbosityOptions{
		Silent: true,
	}))

	if o.NoInteractsh || o.InteractshServer != "" || o.InteractshToken != "" {
		opts = append(opts, func(e *nucleilib.NucleiEngine) error {
			// Mutate only these fields; WithOptions replaces the whole SDK config.
			config := e.Options()
			config.NoInteractsh = o.NoInteractsh
			if o.InteractshServer != "" {
				config.InteractshURL = o.InteractshServer
			}
			if o.InteractshToken != "" {
				config.InteractshToken = o.InteractshToken
			}
			return nil
		})
	}

	if o.DisableUpdate {
		// The startup update check phones home and aborts init on failure.
		opts = append(opts, nucleilib.DisableUpdateCheck())
	}

	if len(o.Proxy) > 0 {
		opts = append(opts, nucleilib.WithProxy(o.Proxy, false))
	}

	if o.ResponseReadSize > 0 {
		opts = append(opts, nucleilib.WithResponseReadSize(o.ResponseReadSize))
	}

	return opts
}

// hasFilters reports whether any TemplateFilters field is non-zero. Without
// this guard we'd register an empty filter, which nuclei treats as "match
// nothing" instead of "no filtering".
func hasFilters(f nucleilib.TemplateFilters) bool {
	return len(f.IDs) > 0 || len(f.Tags) > 0 || len(f.ExcludeTags) > 0 ||
		len(f.IncludeTags) > 0 || len(f.Authors) > 0 ||
		len(f.ExcludeIDs) > 0 || len(f.TemplateCondition) > 0 ||
		f.Severity != "" || f.ExcludeSeverities != "" ||
		f.ProtocolTypes != "" || f.ExcludeProtocolTypes != ""
}

func orDefault(v, d int) int {
	if v <= 0 {
		return d
	}
	return v
}

// toFinding projects a nuclei ResultEvent onto a dddd-next types.Finding.
// Slices are defensively copied so downstream consumers cannot mutate
// nuclei's internal state via shared backing arrays.
func toFinding(ev *output.ResultEvent) types.Finding {
	var refs []string
	if ev.Info.Reference != nil {
		refs = sliceCopy(ev.Info.Reference.ToSlice())
	}
	finding := types.Finding{
		ID:           ev.TemplateID,
		Name:         ev.Info.Name,
		Severity:     mapSeverity(ev.Info.SeverityHolder.Severity.String()),
		Target:       pickTarget(ev),
		Template:     ev.Template,
		Description:  ev.Info.Description,
		Detail:       findingDetail(ev),
		References:   refs,
		Request:      ev.Request,
		Response:     ev.Response,
		Tags:         sliceCopy(ev.Info.Tags.ToSlice()),
		DiscoveredAt: ev.Timestamp,
	}
	assessSpringEnv(&finding)
	return finding
}

// extractedDetail joins a nuclei template's extractor hits into a compact
// terminal summary. These are the values a template deliberately pulled out
// (tokens, versions, leaked identifiers), so they are the payoff worth showing
// inline; when a template extracts nothing the detail is empty.
func extractedDetail(results []string) string {
	var parts []string
	for _, r := range results {
		if r = strings.TrimSpace(r); r != "" {
			parts = append(parts, r)
		}
	}
	return strings.Join(parts, ", ")
}

// pickTarget chooses the most specific identifier for where the match landed.
// Priority: full matched-at locator > URL > Host:Port > Host. A scanner
// consumer cares most about the exact spot, hence the ordering.
func pickTarget(ev *output.ResultEvent) string {
	if ev.Matched != "" {
		return ev.Matched
	}
	if ev.URL != "" {
		return ev.URL
	}
	if ev.Host != "" && ev.Port != "" {
		return ev.Host + ":" + ev.Port
	}
	return ev.Host
}

// mapSeverity normalizes nuclei severity strings to dddd-next types.Severity.
// Empty / unknown values fall back to SeverityInfo so the report writer never
// receives a tier it doesn't know how to sort.
func mapSeverity(s string) types.Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return types.SeverityCritical
	case "high":
		return types.SeverityHigh
	case "medium":
		return types.SeverityMedium
	case "low":
		return types.SeverityLow
	}
	return types.SeverityInfo
}

// sliceCopy returns a defensive copy of the input slice. Returns nil for
// nil/empty inputs so JSON serialization stays clean (nil → omitted, []
// → "[]").
func sliceCopy(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	out := make([]string, len(s))
	copy(out, s)
	return out
}
