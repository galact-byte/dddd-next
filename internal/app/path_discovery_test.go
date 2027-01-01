package app

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"dddd-next/internal/config"
	"dddd-next/internal/discovery/httpprobe"
	"dddd-next/internal/types"
)

const loginFixture = `<html><title>Fixture sign in</title><form action="/session"><input name="username"><input type="password"></form></html>`

func newWebDiscoveryFixture(t *testing.T, target string, enabled bool, outputType string) (*Pipeline, config.Config) {
	t.Helper()
	root := t.TempDir()
	finger := filepath.Join(root, "finger.yaml")
	if err := os.WriteFile(finger, []byte("Unrelated:\n  - 'body=\"never-match-93717\"'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.Targets = []string{target}
	cfg.NoPoc, cfg.SkipDir, cfg.NoHostBind, cfg.NoBrute = true, true, true, true
	cfg.NoFallbackScheme = true
	cfg.DiscoverPaths, cfg.DiscoverPathsLimit = enabled, 1
	cfg.FingerConfigFilePath = finger
	cfg.OutputType, cfg.Output = outputType, filepath.Join(root, "result.txt")
	cfg.HTMLOutput, cfg.CSVOutput = filepath.Join(root, "report.html"), filepath.Join(root, "assets.csv")
	p, err := New(cfg, root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p, cfg
}

func discoveryRecords(t *testing.T, path string) map[string][]types.Fingerprint {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string][]types.Fingerprint)
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var record struct {
			Kind        string            `json:"kind"`
			Target      string            `json:"target"`
			Fingerprint types.Fingerprint `json:"fingerprint"`
		}
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatal(err)
		}
		if record.Kind == "finding" {
			t.Fatal("page discovery must not produce a vulnerability finding")
		}
		if record.Fingerprint.Source == "discovery" {
			out[record.Target] = append(out[record.Target], record.Fingerprint)
		}
	}
	return out
}

func TestLoginDiscoveryReusesResponseAndPreservesOutputFormats(t *testing.T) {
	for _, format := range []string{"text", "json"} {
		t.Run(format, func(t *testing.T) {
			var mu sync.Mutex
			requests := make(map[string]int)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				requests[r.URL.Path]++
				mu.Unlock()
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, loginFixture)
			}))
			defer srv.Close()
			p, cfg := newWebDiscoveryFixture(t, srv.URL, false, format)
			if err := p.Run(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{cfg.Output, cfg.HTMLOutput, cfg.CSVOutput} {
				data, err := os.ReadFile(path)
				if err != nil || !strings.Contains(string(data), "登录页面") {
					t.Fatalf("login label absent from %s: %v", path, err)
				}
			}
			if format == "json" {
				records := discoveryRecords(t, cfg.Output)
				if len(records[srv.URL]) != 1 || records[srv.URL][0].Name != "登录页面" {
					t.Fatalf("login discovery records = %v", records)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if requests["/"] != 1 {
				t.Fatalf("login identification added root requests: %v", requests)
			}
			for path := range requests {
				if path != "/" && path != "/favicon.ico" {
					t.Fatalf("disabled discovery requested %s", path)
				}
			}
		})
	}
}

func TestPathDiscoveryPipelineFiltersFalsePositives(t *testing.T) {
	for _, mode := range []string{"login", "wildcard", "soft404", "hidden-block-soft404", "redirect", "forbidden"} {
		t.Run(mode, func(t *testing.T) {
			var mu sync.Mutex
			paths := make(map[string]int)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				paths[r.URL.Path]++
				mu.Unlock()
				w.Header().Set("Content-Type", "text/html")
				if r.URL.Path == "/" {
					fmt.Fprint(w, "<html><title>Fixture home</title></html>")
					return
				}
				if r.URL.Path == "/favicon.ico" {
					w.WriteHeader(404)
					return
				}
				switch mode {
				case "wildcard":
					fmt.Fprint(w, loginFixture)
				case "soft404":
					fmt.Fprintf(w, "<html><title>Missing</title>Path %s request 12345</html>", r.URL.Path)
				case "hidden-block-soft404":
					if strings.HasPrefix(r.URL.Path, "/.") {
						http.Error(w, "Hidden paths are forbidden", http.StatusForbidden)
						return
					}
					fmt.Fprint(w, loginFixture)
				case "redirect":
					http.Redirect(w, r, "https://outside.invalid/login", http.StatusFound)
				case "forbidden":
					http.Error(w, "Forbidden", 403)
				default:
					if r.URL.Path == "/admin/" {
						fmt.Fprint(w, loginFixture)
					} else {
						http.NotFound(w, r)
					}
				}
			}))
			defer srv.Close()
			p, cfg := newWebDiscoveryFixture(t, srv.URL, true, "json")
			if err := p.Run(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
			records := discoveryRecords(t, cfg.Output)
			if mode == "login" {
				found := map[string]bool{}
				for _, fp := range records[srv.URL+"/admin/"] {
					found[fp.Name] = true
				}
				if !found["路径发现"] || !found["登录页面"] {
					t.Fatalf("unfingerprinted path information absent: %v", records)
				}
				data, err := os.ReadFile(cfg.CSVOutput)
				if err != nil {
					t.Fatal(err)
				}
				rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(data), "\ufeff"))).ReadAll()
				if err != nil || len(rows) != 3 {
					t.Fatalf("CSV should include root and discovered path: %v, %v", rows, err)
				}
			} else if len(records) != 0 {
				t.Fatalf("%s must not produce page discoveries: %v", mode, records)
			}
			mu.Lock()
			defer mu.Unlock()
			baselines := 0
			for path, count := range paths {
				if strings.HasPrefix(path, "/dddd-missing-") {
					baselines += count
				} else if path != "/" && path != "/favicon.ico" && path != "/admin/" {
					t.Fatalf("unexpected path outside budget: %s", path)
				}
			}
			if baselines != 2 || paths["/admin/"] != 1 {
				t.Fatalf("discovery budget should be 2 baselines + 1 candidate: %v", paths)
			}
		})
	}
}

func TestPathDiscoveryDeduplicatesOriginsAndHonorsCancellation(t *testing.T) {
	var mu sync.Mutex
	paths := make(map[string]int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/admin/" {
			fmt.Fprint(w, loginFixture)
		} else {
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	p, _ := newWebDiscoveryFixture(t, srv.URL, true, "json")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if urls, _ := p.pathDiscover(ctx, []string{srv.URL}, nil); len(urls) != 0 {
		t.Fatalf("canceled discovery returned %v", urls)
	}
	mu.Lock()
	if len(paths) != 0 {
		t.Fatalf("canceled discovery performed requests: %v", paths)
	}
	mu.Unlock()
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	urls, hits := p.pathDiscover(ctx, []string{srv.URL, srv.URL + "/other", srv.URL + "/"}, nil)
	if len(urls) != 1 || urls[0] != srv.URL+"/admin/" || len(hits[urls[0]]) != 0 {
		t.Fatalf("discoveries must not require or fabricate product fingerprints: %v %v", urls, hits)
	}
	mu.Lock()
	defer mu.Unlock()
	total := 0
	for _, count := range paths {
		total += count
	}
	if total != 3 {
		t.Fatalf("repeated origin exceeded 3-request budget: %v", paths)
	}
}

func TestLoginLabelDoesNotSelectProductPOCs(t *testing.T) {
	p, _ := newWebDiscoveryFixture(t, "http://fixture.invalid", false, "json")
	hits := make(map[string][]string)
	p.recordHTTPFingerprints(httpprobe.Response{URL: "http://fixture.invalid", StatusCode: 200, ContentType: "text/html", Body: loginFixture}, hits)
	if len(hits["http://fixture.invalid"]) != 0 {
		t.Fatalf("asset labels leaked into product routing: %v", hits)
	}
}
