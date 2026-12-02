package nuclei

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	nucleilib "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
)

// A fresh process makes the upstream global resolver pool deterministic.
func TestSDKDSLResolveUsesExecutionTransport(t *testing.T) {
	mode := os.Getenv("DDDD_DSL_RELAY_CASE")
	if mode == "" {
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"allow-variable", "deny-variable", "allow-path", "deny-path", "allow-matcher", "deny-matcher", "allow-extractor", "deny-extractor", "allow-word", "deny-word"} {
			t.Run(name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, binary, "-test.run=^TestSDKDSLResolveUsesExecutionTransport$", "-test.count=1", "-test.v")
				cmd.Env = isolationEnv(map[string]string{"DDDD_DSL_RELAY_CASE": name})
				if output, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("isolated DSL %s: %v\n%s", name, err, output)
				} else {
					t.Logf("%s", output)
				}
			})
		}
		return
	}
	permission, source, _ := strings.Cut(mode, "-")
	resolver, dnsHits := startSDKDNSTarget(t, "udp")
	address := strings.TrimPrefix(resolver, "udp:")
	var transportDNS, httpHits, findings, extracted atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		wantPath := "/"
		if source == "variable" || source == "path" {
			wantPath = "/203.0.113.7"
		}
		if r.URL.Path != wantPath {
			t.Errorf("resolved request path = %q", r.URL.Path)
		}
		_, _ = w.Write([]byte("203.0.113.7"))
	}))
	defer target.Close()
	root := t.TempDir()
	template := filepath.Join(root, "controlled-resolve.yaml")
	content := `id: controlled-resolve
info:
  name: Controlled DNS expression
  author: local-test
  severity: info
variables:
  resolved: "{{resolve('probe.invalid')}}"
http:
  - method: GET
    path:
      - "{{BaseURL}}/{{resolved}}"
    matchers:
      - type: status
        status: [200]
`
	if source != "variable" {
		content = strings.Replace(content, "variables:\n  resolved: \"{{resolve('probe.invalid')}}\"\n", "", 1)
		content = strings.Replace(content, "{{BaseURL}}/{{resolved}}", "{{BaseURL}}/", 1)
	}
	switch source {
	case "path":
		content = strings.Replace(content, "{{BaseURL}}/", "{{BaseURL}}/{{resolve('probe.invalid')}}", 1)
	case "matcher":
		content = strings.Replace(content, "- type: status\n        status: [200]", "- type: dsl\n        dsl:\n          - \"resolve('probe.invalid') == '203.0.113.7'\"", 1)
	case "extractor":
		content += "    extractors:\n      - type: dsl\n        dsl:\n          - \"resolve('probe.invalid')\"\n"
	case "word":
		content = strings.Replace(content, "- type: status\n        status: [200]", "- type: word\n        words:\n          - \"{{resolve('probe.invalid')}}\"", 1)
	}
	if err := os.WriteFile(template, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	opts := DefaultOptions()
	opts.NoInteractsh = true
	opts.TemplatesDir = root
	opts.Templates = []string{template}
	sdkOptions := buildSDKOptions(opts)
	sdkOptions = append(sdkOptions,
		nucleilib.WithControlledDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == address {
				transportDNS.Add(1)
				if permission == "deny" {
					return nil, fmt.Errorf("DNS denied by test execution transport")
				}
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}),
		func(e *nucleilib.NucleiEngine) error {
			e.Options().InternalResolversList = []string{address}
			e.Options().ControlledContext = ctx
			return nil
		},
	)
	engine, err := nucleilib.NewNucleiEngineCtx(ctx, sdkOptions...)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	if err := engine.LoadAllTemplates(); err != nil {
		t.Fatal(err)
	}
	engine.LoadTargets([]string{target.URL}, false)
	if err := engine.ExecuteCallbackWithCtx(ctx, func(event *output.ResultEvent) {
		if event != nil && event.MatcherStatus {
			findings.Add(1)
			for _, value := range event.ExtractedResults {
				if value == "203.0.113.7" {
					extracted.Add(1)
				}
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Logf("DNS target requests=%d, controlled DNS dials=%d, HTTP requests=%d, findings=%d", dnsHits.Load(), transportDNS.Load(), httpHits.Load(), findings.Load())
	if permission == "deny" {
		if dnsHits.Load() != 0 {
			t.Fatal("DSL resolve bypassed the denying execution transport")
		}
		if (source == "variable" || source == "path") && httpHits.Load() != 0 {
			t.Fatal("request was sent with denied DNS resolution")
		}
		if source != "extractor" && findings.Load() != 0 {
			t.Fatal("denied DNS resolution unexpectedly produced a finding")
		}
	} else if dnsHits.Load() == 0 || transportDNS.Load() == 0 || httpHits.Load() != 1 || findings.Load() != 1 || (source == "extractor" && extracted.Load() != 1) {
		t.Fatal("allowed DSL resolution did not traverse the execution transport and produce the expected finding")
	}
}
