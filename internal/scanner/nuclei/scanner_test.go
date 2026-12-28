package nuclei

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dddd-next/internal/reporter"
	"dddd-next/internal/types"

	nucleilib "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
)

func TestScannerRejectsMissingTemplateRoot(t *testing.T) {
	opts := DefaultOptions()
	opts.NoInteractsh = true
	scanner, err := New(context.Background(), opts)
	if scanner != nil {
		defer scanner.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "template root directory is required") {
		t.Fatalf("missing template root: scanner=%v, error=%v", scanner != nil, err)
	}
}

func TestDefaultOptions(t *testing.T) {
	o := DefaultOptions()
	if !o.DisableUpdate {
		t.Error("DisableUpdate should default to true — dddd update owns templates")
	}
	if !o.Silent {
		t.Error("Silent should default to true so SDK callers don't get banner output")
	}
	if o.Concurrency <= 0 || o.HostConcurrency <= 0 {
		t.Errorf("concurrency defaults must be > 0, got Template=%d Host=%d",
			o.Concurrency, o.HostConcurrency)
	}
	if o.ResponseReadSize != 5*1024*1024 {
		t.Errorf("ResponseReadSize default = %d, want %d", o.ResponseReadSize, 5*1024*1024)
	}
}

func TestMapSeverity(t *testing.T) {
	cases := map[string]types.Severity{
		"critical":      types.SeverityCritical,
		"Critical":      types.SeverityCritical,
		"CRITICAL":      types.SeverityCritical,
		" high ":        types.SeverityHigh,
		"medium":        types.SeverityMedium,
		"low":           types.SeverityLow,
		"info":          types.SeverityInfo,
		"informational": types.SeverityInfo,
		"":              types.SeverityInfo,
		"garbage":       types.SeverityInfo,
		"unknown":       types.SeverityInfo,
	}
	for in, want := range cases {
		if got := mapSeverity(in); got != want {
			t.Errorf("mapSeverity(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestSliceCopy(t *testing.T) {
	src := []string{"a", "b"}
	dst := sliceCopy(src)
	src[0] = "MUTATED"
	if dst[0] != "a" {
		t.Errorf("sliceCopy did not isolate: dst[0]=%q after src mutation", dst[0])
	}
	if got := sliceCopy(nil); got != nil {
		t.Errorf("sliceCopy(nil) = %v, want nil", got)
	}
	if got := sliceCopy([]string{}); got != nil {
		t.Errorf("sliceCopy(empty) = %v, want nil for clean JSON output", got)
	}
}

func TestPickTarget(t *testing.T) {
	cases := []struct {
		name string
		ev   output.ResultEvent
		want string
	}{
		{
			name: "matched-at_wins",
			ev:   output.ResultEvent{Matched: "https://x.com/api/v1", URL: "https://x.com", Host: "x.com"},
			want: "https://x.com/api/v1",
		},
		{
			name: "url_wins_when_no_matched",
			ev:   output.ResultEvent{URL: "https://x.com", Host: "x.com", Port: "443"},
			want: "https://x.com",
		},
		{
			name: "host_port_wins_when_no_url",
			ev:   output.ResultEvent{Host: "1.2.3.4", Port: "8080"},
			want: "1.2.3.4:8080",
		},
		{
			name: "host_only",
			ev:   output.ResultEvent{Host: "1.2.3.4"},
			want: "1.2.3.4",
		},
		{
			name: "all_empty",
			ev:   output.ResultEvent{},
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := pickTarget(&tc.ev); got != tc.want {
				t.Errorf("pickTarget = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestToFinding(t *testing.T) {
	now := time.Date(2026, 5, 15, 10, 0, 0, 0, time.UTC)
	ev := &output.ResultEvent{
		TemplateID: "CVE-2024-1234",
		Template:   "cves/2024/CVE-2024-1234.yaml",
		Info: model.Info{
			Name:           "Demo RCE",
			Description:    "A demo finding",
			SeverityHolder: severity.Holder{Severity: severity.High},
			Tags:           stringslice.StringSlice{Value: []string{"cve", "rce"}},
			Reference:      stringslice.NewRawStringSlice("https://example.com/advisory"),
		},
		Host:      "example.com",
		Port:      "443",
		URL:       "https://example.com/vuln",
		Matched:   "https://example.com/vuln?id=1",
		Request:   "GET /vuln?id=1 HTTP/1.1",
		Response:  "HTTP/1.1 500",
		Timestamp: now,
	}
	f := toFinding(ev)

	if f.ID != "CVE-2024-1234" {
		t.Errorf("ID = %q", f.ID)
	}
	if f.Name != "Demo RCE" {
		t.Errorf("Name = %q", f.Name)
	}
	if f.Severity != types.SeverityHigh {
		t.Errorf("Severity = %s, want high", f.Severity)
	}
	if f.Target != "https://example.com/vuln?id=1" {
		t.Errorf("Target = %q", f.Target)
	}
	if f.Template != "cves/2024/CVE-2024-1234.yaml" {
		t.Errorf("Template = %q", f.Template)
	}
	if f.Description != "A demo finding" {
		t.Errorf("Description = %q", f.Description)
	}
	if len(f.References) != 1 || f.References[0] != "https://example.com/advisory" {
		t.Errorf("References = %v", f.References)
	}
	if len(f.Tags) != 2 || f.Tags[0] != "cve" || f.Tags[1] != "rce" {
		t.Errorf("Tags = %v", f.Tags)
	}
	if !f.DiscoveredAt.Equal(now) {
		t.Errorf("DiscoveredAt = %v, want %v", f.DiscoveredAt, now)
	}
}

func TestToFindingSpringEnvSeverityUsesResponse(t *testing.T) {
	for _, id := range []string{"springboot-env", "springboot-env-all-check", "hikivision-env"} {
		for _, tc := range []struct {
			name, body, evidence string
			original             severity.Severity
			want                 types.Severity
		}{
			{"basic", `{"activeProfiles":[],"propertySources":[{"properties":{"server.port":{"value":8080},"spring.datasource.password":{"value":"******"}}}]}`, "", severity.High, types.SeverityLow},
			{"masked-infrastructure", `{"activeProfiles":["prod"],"propertySources":[{"properties":{"spring.cloud.nacos.server-addr":{"value":"http://config.internal:8848"},"spring.datasource.password":{"value":"******"}}}]}`, "spring.cloud.nacos.server-addr", severity.Low, types.SeverityMedium},
			{"plaintext-password", `{"propertySources":[{"properties":{"spring.datasource.password":{"value":"fixture-password-not-valid"}}}]}`, "spring.datasource.password", severity.Low, types.SeverityHigh},
			{"numeric-password", `{"propertySources":[{"properties":{"spring.datasource.password":{"value":123456}}}]}`, "spring.datasource.password", severity.Low, types.SeverityHigh},
			{"url-userinfo", `{"propertySources":[{"properties":{"spring.datasource.url":{"value":"postgres://reader:fixture-password-not-valid@db.internal/app"}}}]}`, "spring.datasource.url", severity.Low, types.SeverityHigh},
			{"plaintext-key", `{"propertySources":[{"properties":{"storage.s3.accessKeySecret":{"value":"fixture-key-not-valid"}}}]}`, "storage.s3.accessKeySecret", severity.Low, types.SeverityHigh},
			{"legacy-env", `{"profiles":[],"applicationConfig: [classpath:/application.yml]":{"spring.redis.host":"redis.internal","spring.redis.password":"******"}}`, "spring.redis.host", severity.Low, types.SeverityMedium},
			{"legacy-secret", `{"systemEnvironment":{"DB_PASSWORD":"fixture-password-not-valid"}}`, "DB_PASSWORD", severity.Low, types.SeverityHigh},
			{"credential-url", `{"propertySources":[{"properties":{"spring.datasource.url":{"value":"jdbc:mysql://db.internal/app?user=reader&password=fixture-password-not-valid"}}}]}`, "spring.datasource.url", severity.Low, types.SeverityHigh},
			{"masked-url-password", `{"propertySources":[{"properties":{"spring.datasource.url":{"value":"jdbc:mysql://db.internal/app?password=******"}}}]}`, "spring.datasource.url", severity.Low, types.SeverityMedium},
			{"empty-secret", `{"propertySources":[{"properties":{"password":{"value":""},"token":{"value":null},"secret":{"value":"[REDACTED]"},"apiKey":{"value":"${API_KEY}"}}}]}`, "", severity.High, types.SeverityLow},
			{"working-directory-not-password", `{"systemEnvironment":{"PWD":"/srv/app","OLDPWD":"/srv","DB_PWD":"******"}}`, "PWD", severity.Low, types.SeverityMedium},
			{"setting-not-secret", `{"propertySources":[{"properties":{"security.password.enabled":{"value":true},"SYSTEM_GLOBAL_VARIABLES_KEYS":{"value":"[]"}}}]}`, "", severity.Low, types.SeverityLow},
			{"origin-not-value", `{"propertySources":[{"name":"password=fixture-password-not-valid","properties":{"password":{"value":"******","origin":"password=fixture-password-not-valid"}}}]}`, "", severity.High, types.SeverityLow},
			{"malformed-property", `{"propertySources":[{"properties":{"password":{"origin":"config"}}}]}`, "沿用模板等级", severity.High, types.SeverityHigh},
			{"truncated", `{"propertySources":[`, "沿用模板等级", severity.High, types.SeverityHigh},
			{"unrecognized-json", `{}`, "沿用模板等级", severity.Low, types.SeverityLow},
			{"absent-response", ``, "沿用模板等级", severity.High, types.SeverityHigh},
		} {
			t.Run(id+"/"+tc.name, func(t *testing.T) {
				ev := &output.ResultEvent{
					TemplateID: id,
					Info:       model.Info{SeverityHolder: severity.Holder{Severity: tc.original}},
					Response:   "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + tc.body,
				}
				f := toFinding(ev)
				if f.Severity != tc.want {
					t.Errorf("severity = %s, want %s", f.Severity, tc.want)
				}
				if tc.evidence != "" && !strings.Contains(f.Detail, tc.evidence) {
					t.Errorf("detail = %q, want evidence field %q", f.Detail, tc.evidence)
				}
				if strings.Contains(f.Detail, "fixture-") {
					t.Error("assessment exposed a secret value in the summary")
				}
				if f.Response != ev.Response || ev.Info.SeverityHolder.Severity != tc.original {
					t.Error("assessment mutated the original evidence")
				}
			})
		}
	}
	for _, id := range []string{"springboot-health", "springboot-info", "springboot-env-custom", "unrelated-env"} {
		ev := &output.ResultEvent{
			TemplateID: id,
			Info:       model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}},
			Response:   `{"systemEnvironment":{"DB_PASSWORD":"fixture-password-not-valid"}}`,
		}
		if got := toFinding(ev).Severity; got != types.SeverityLow {
			t.Errorf("%s severity = %s, want low", id, got)
		}
	}
}

func TestSpringEnvScanReportsAssessedSeverity(t *testing.T) {
	bodies := map[string]string{
		"/basic/env":  `{"activeProfiles":[],"propertySources":[{"properties":{"server.port":{"value":8080},"password":{"value":"******"}}}]}`,
		"/infra/env":  `{"activeProfiles":["prod"],"propertySources":[{"properties":{"server.port":{"value":8080},"spring.redis.host":{"value":"redis.internal"},"password":{"value":"******"}}}]}`,
		"/secret/env": `{"activeProfiles":["prod"],"propertySources":[{"properties":{"server.port":{"value":8080},"password":{"value":"fixture-password-not-valid"}}}]}`,
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := bodies[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.(http.Flusher).Flush()
		fmt.Fprint(w, body)
	}))
	defer target.Close()
	root, err := filepath.Abs("../../../configs/pocs/legacy")
	if err != nil {
		t.Fatal(err)
	}
	opts := DefaultOptions()
	opts.TemplatesDir = root
	opts.Templates = []string{filepath.Join(root, "springboot-env.yaml")}
	opts.NoInteractsh = true
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	scanner, err := New(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()
	findings, errs, err := scanner.Scan(ctx, []string{target.URL + "/basic", target.URL + "/infra", target.URL + "/secret"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	text, err := reporter.NewTextFile(filepath.Join(dir, "result.txt"))
	if err != nil {
		t.Fatal(err)
	}
	reports := reporter.NewMulti(text, reporter.NewHTML(filepath.Join(dir, "report.html")))
	t.Cleanup(func() { _ = reports.Close() })
	want := map[string]types.Severity{
		target.URL + "/basic/env":  types.SeverityLow,
		target.URL + "/infra/env":  types.SeverityMedium,
		target.URL + "/secret/env": types.SeverityHigh,
	}
	for f := range findings {
		if expected, ok := want[f.Target]; !ok || f.Severity != expected {
			t.Errorf("target %s severity = %s, want %s", f.Target, f.Severity, expected)
		}
		delete(want, f.Target)
		if err := reports.WriteFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	for err := range errs {
		t.Error(err)
	}
	if len(want) != 0 {
		t.Errorf("missing findings: %v", want)
	}
	if err := reports.Close(); err != nil {
		t.Fatal(err)
	}
	for file, markers := range map[string][]string{
		"result.txt":  {"[LOW]", "[MEDIUM]", "[HIGH]", "spring.redis.host", "未验证凭据有效性"},
		"report.html": {`data-severity="low"`, `data-severity="medium"`, `data-severity="high"`, "spring.redis.host", "未验证凭据有效性"},
	} {
		data, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		for _, marker := range markers {
			if !strings.Contains(string(data), marker) {
				t.Errorf("%s missing %q", file, marker)
			}
		}
	}
}

func TestToFindingMapsExtractedResults(t *testing.T) {
	ev := &output.ResultEvent{
		TemplateID: "info-leak",
		Info: model.Info{
			Name:           "Extractor demo",
			SeverityHolder: severity.Holder{Severity: severity.High},
		},
		ExtractedResults: []string{"admin", "token=abc123"},
	}
	f := toFinding(ev)
	if !strings.Contains(f.Detail, "admin") || !strings.Contains(f.Detail, "token=abc123") {
		t.Errorf("extracted results not surfaced in Detail: %q", f.Detail)
	}
}

func TestToFindingNoExtractedResultsEmptyDetail(t *testing.T) {
	ev := &output.ResultEvent{
		TemplateID: "x",
		Info:       model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}},
	}
	if f := toFinding(ev); f.Detail != "" {
		t.Errorf("Detail should be empty when no extracted results, got %q", f.Detail)
	}
}

func TestToFindingNilReference(t *testing.T) {
	ev := &output.ResultEvent{
		TemplateID: "x",
		Info: model.Info{
			SeverityHolder: severity.Holder{Severity: severity.Info},
			Tags:           stringslice.StringSlice{},
			Reference:      nil,
		},
		Host: "h",
	}
	f := toFinding(ev)
	if f.References != nil {
		t.Errorf("References should be nil when Reference is nil, got %v", f.References)
	}
	if f.Tags != nil {
		t.Errorf("Tags should be nil for empty StringSlice, got %v", f.Tags)
	}
}

func TestHasFilters(t *testing.T) {
	if hasFilters(nucleilib.TemplateFilters{}) {
		t.Error("empty filters should return false")
	}
	if !hasFilters(nucleilib.TemplateFilters{IDs: []string{"x"}}) {
		t.Error("IDs should mark filters non-empty")
	}
	if !hasFilters(nucleilib.TemplateFilters{Severity: "high"}) {
		t.Error("Severity should mark filters non-empty")
	}
	if !hasFilters(nucleilib.TemplateFilters{Tags: []string{"cve"}}) {
		t.Error("Tags should mark filters non-empty")
	}
}

func TestBuildSDKOptions(t *testing.T) {
	o := DefaultOptions()
	o.TemplatesDir = "/tmp/templates"
	o.TemplateIDs = []string{"CVE-2024-1234"}
	o.Severities = "high,critical"
	o.Proxy = []string{"http://127.0.0.1:7890"}
	opts := buildSDKOptions(o)
	// We can't deeply inspect closures, but we can assert the count grew
	// proportional to which fields were set: Logger, TemplatesDir, Filters,
	// Concurrency, Verbosity, Disable-update, Proxy, ResponseReadSize = 8.
	if len(opts) != 8 {
		t.Errorf("expected 8 SDK options, got %d", len(opts))
	}
}

func TestScanRejectsEmptyTargets(t *testing.T) {
	// We don't initialize a real engine — the empty-targets check happens
	// before LoadAllTemplates, so a bare struct is enough to exercise it.
	s := &Scanner{}
	_, _, err := s.Scan(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "no targets") {
		t.Errorf("expected 'no targets' error, got %v", err)
	}
	_, _, err = s.Scan(context.Background(), []string{})
	if err == nil {
		t.Error("expected error for empty target slice")
	}
}

func TestCloseNilSafe(t *testing.T) {
	var s *Scanner
	if err := s.Close(); err != nil {
		t.Errorf("Close on nil *Scanner should be no-op, got %v", err)
	}
	s2 := &Scanner{}
	if err := s2.Close(); err != nil {
		t.Errorf("Close with nil engine should be no-op, got %v", err)
	}
}
