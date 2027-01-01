package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dddd-next/internal/types"
)

func TestDiscoveryBinarySmoke(t *testing.T) {
	binary := os.Getenv("DDDD_SMOKE_BINARY")
	if binary == "" {
		t.Skip("set DDDD_SMOKE_BINARY to test a built executable")
	}
	payload, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	binary = filepath.Join(root, filepath.Base(binary))
	if err := os.WriteFile(binary, payload, 0755); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"} {
		t.Setenv(key, filepath.Join(root, "home"))
	}
	t.Setenv("NUCLEI_CONFIG_DIR", filepath.Join(root, "nuclei"))
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(key, "")
	}
	finger := filepath.Join(root, "finger.yaml")
	if err := os.WriteFile(finger, []byte("Unrelated:\n  - 'body=\"never-match-93717\"'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, work string, wantCode int, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Dir = work
		output, err := cmd.CombinedOutput()
		code := 0
		if err != nil {
			if cmd.ProcessState == nil {
				t.Fatalf("start: %v\n%s", err, output)
			}
			code = cmd.ProcessState.ExitCode()
		}
		if code != wantCode {
			t.Fatalf("args=%v exit=%d want=%d\n%s", args, code, wantCode, output)
		}
	}

	var wildcard atomic.Bool
	var mu sync.Mutex
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch {
		case r.URL.Path == "/":
			fmt.Fprint(w, "<html><title>Local home</title></html>")
		case r.URL.Path == "/favicon.ico":
			http.NotFound(w, r)
		case r.URL.Path == "/admin/" || wildcard.Load():
			fmt.Fprint(w, `<html><title>Local sign in</title><form action="/session"><input name="username"><input type="password"></form></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	for _, tc := range []struct {
		name     string
		enabled  bool
		wildcard bool
	}{
		{name: "enabled", enabled: true},
		{name: "disabled"},
		{name: "wildcard", enabled: true, wildcard: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wildcard.Store(tc.wildcard)
			mu.Lock()
			requests = nil
			mu.Unlock()
			work := t.TempDir()
			args := []string{"-t", server.URL, "-no-poc", "-no-dir", "-nhb", "-ns", "-no-fallback-scheme", "-fy", finger, "-ot", "json", "-o", "result.json", "-ho", "report.html", "-csv", "assets.csv"}
			if tc.enabled {
				args = append(args, "-discover-paths", "-discover-paths-limit", "1")
			}
			run(t, work, 0, args...)
			files, err := filepath.Glob(filepath.Join(work, "output", "*", "result.json"))
			if err != nil || len(files) != 1 {
				t.Fatalf("JSON reports=%v error=%v", files, err)
			}
			data, err := os.ReadFile(files[0])
			if err != nil {
				t.Fatal(err)
			}
			labels := make(map[string]bool)
			for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				var record struct {
					Kind        string            `json:"kind"`
					Fingerprint types.Fingerprint `json:"fingerprint"`
				}
				if err := json.Unmarshal([]byte(line), &record); err != nil {
					t.Fatal(err)
				}
				if record.Kind == "finding" {
					t.Fatalf("discovery must not create a vulnerability finding: %s", line)
				}
				if record.Fingerprint.Source == "discovery" {
					labels[record.Fingerprint.Name] = true
				}
			}
			wantDiscovery := tc.enabled && !tc.wildcard
			if wantDiscovery {
				if len(labels) != 2 || !labels["路径发现"] || !labels["登录页面"] {
					t.Fatalf("discovery labels=%v", labels)
				}
				html, err := os.ReadFile(filepath.Join(filepath.Dir(files[0]), "report.html"))
				if err != nil || !strings.Contains(string(html), "登录页面") {
					t.Fatalf("HTML login label missing: %v", err)
				}
				data, err := os.ReadFile(filepath.Join(filepath.Dir(files[0]), "assets.csv"))
				if err != nil {
					t.Fatal(err)
				}
				rows, err := csv.NewReader(strings.NewReader(string(data))).ReadAll()
				if err != nil || len(rows) != 3 || !strings.Contains(string(data), "路径发现") {
					t.Fatalf("CSV rows=%v error=%v", rows, err)
				}
			} else if len(labels) != 0 {
				t.Fatalf("unexpected discovery labels=%v", labels)
			}
			mu.Lock()
			paths := append([]string(nil), requests...)
			mu.Unlock()
			baselines, admin := 0, 0
			for _, path := range paths {
				if strings.HasPrefix(path, "/dddd-missing-") {
					baselines++
				}
				if path == "/admin/" {
					admin++
				}
			}
			wantBaselines, wantAdmin := 0, 0
			if tc.enabled {
				wantBaselines, wantAdmin = 2, 1
			}
			if baselines != wantBaselines || admin != wantAdmin {
				t.Fatalf("request budget: baselines=%d admin=%d paths=%v", baselines, admin, paths)
			}
		})
	}
	for _, limit := range []string{"0", "101"} {
		t.Run("invalid-limit-"+limit, func(t *testing.T) {
			run(t, t.TempDir(), 2, "-t", server.URL, "-discover-paths", "-discover-paths-limit", limit)
		})
	}
}
