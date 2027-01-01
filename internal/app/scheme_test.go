package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dddd-next/internal/audit"
	"dddd-next/internal/config"
	"dddd-next/internal/fingerprint"
	"dddd-next/internal/reporter"
)

func TestSecondaryProbesPreserveExplicitHTTPThroughProxy(t *testing.T) {
	for _, mode := range []string{"product-path", "vhost", "path-discovery"} {
		t.Run(mode, func(t *testing.T) {
			var connects atomic.Int32
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodConnect {
					connects.Add(1)
					http.Error(w, "unexpected HTTPS probe", http.StatusBadGateway)
					return
				}
				w.Header().Set("Content-Type", "text/html")
				if strings.HasPrefix(r.URL.Path, "/dddd-missing-") {
					http.NotFound(w, r)
					return
				}
				_, _ = io.WriteString(w, "<html><title>scheme-fixture</title></html>")
			}))
			defer proxy.Close()
			root := t.TempDir()
			finger := filepath.Join(root, "finger.yaml")
			if err := os.WriteFile(finger, []byte("Scheme-Fixture:\n  - 'title=\"scheme-fixture\"'\n"), 0600); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(root, "dir.yaml")
			if err := os.WriteFile(dir, []byte("Scheme-Fixture:\n  - '/scheme-fixture/'\n"), 0600); err != nil {
				t.Fatal(err)
			}
			engine, _, err := fingerprint.LoadYAML(finger)
			if err != nil {
				t.Fatal(err)
			}
			pipeline := &Pipeline{
				cfg: config.Config{
					NoFallbackScheme:   true,
					DiscoverPaths:      true,
					DiscoverPathsLimit: 1,
					ProxyURL:           proxy.URL,
					DirSearchYaml:      dir,
				},
				configDir: root,
				finger:    engine,
				reporter:  reporter.NewTextWriter(io.Discard),
				auditor:   audit.Disabled(),
				ipDomains: map[string][]string{"127.0.0.1": {"fixture.invalid"}},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			targets := []string{"http://127.0.0.1:19876/"}
			var urls []string
			if mode == "product-path" {
				urls, _ = pipeline.dirProbe(ctx, targets, nil)
			} else if mode == "path-discovery" {
				urls, _ = pipeline.pathDiscover(ctx, targets, nil)
			} else {
				urls, _ = pipeline.vhostProbe(ctx, targets)
			}
			if connects.Load() != 0 {
				t.Fatalf("explicit HTTP input triggered %d HTTPS CONNECTs", connects.Load())
			}
			if len(urls) != 1 || !strings.HasPrefix(urls[0], "http://") {
				t.Fatalf("HTTP fingerprint URL missing: %v", urls)
			}
		})
	}
}
