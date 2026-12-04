package app

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dddd-next/internal/types"
)

func TestNacosVersionUsesControlledRelay(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		t.Run(fmt.Sprintf("allowed=%v", allowed), func(t *testing.T) {
			var targetHits, relayHits atomic.Int32
			var invalidHeader atomic.Bool
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targetHits.Add(1)
				fmt.Fprint(w, `{"version":"2.4.0"}`)
			}))
			defer target.Close()
			targetURL, _ := url.Parse(target.URL)
			host, portText, _ := net.SplitHostPort(targetURL.Host)
			port, _ := strconv.Atoi(portText)
			relay, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer relay.Close()
			const token = "0123456789abcdef0123456789abcdef"
			t.Setenv("TANDEMSEC_SCAN_GATE", relay.Addr().String())
			t.Setenv("TANDEMSEC_SCAN_TOKEN", token)
			go func() {
				for {
					conn, err := relay.Accept()
					if err != nil {
						return
					}
					go func() {
						defer conn.Close()
						_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
						reader := bufio.NewReader(conn)
						line, _ := reader.ReadBytes('\n')
						var header struct {
							Token, Operation, Network, Host string
							Port                            int
						}
						relayHits.Add(1)
						if json.Unmarshal(line, &header) != nil || header.Token != token || header.Operation != "exploit" || header.Network != "tcp" || header.Host != host || header.Port != port {
							invalidHeader.Store(true)
							return
						}
						if !allowed {
							fmt.Fprint(conn, "{\"ok\":false}\n")
							return
						}
						upstream, err := net.DialTimeout("tcp", targetURL.Host, time.Second)
						if err != nil {
							invalidHeader.Store(true)
							return
						}
						defer upstream.Close()
						fmt.Fprint(conn, "{\"ok\":true}\n")
						go func() { _, _ = io.Copy(upstream, reader); _ = upstream.Close() }()
						_, _ = io.Copy(conn, upstream)
					}()
				}
			}()
			// An explicit proxy must not replace the host's authorization relay.
			versions := newNacosVersions("http://127.0.0.1:1", time.Second)
			defer versions.client.CloseIdleConnections()
			finding := types.Finding{ID: "nacos-fixture", Target: target.URL}
			got := versions.enrich(context.Background(), finding)
			want := "nacos_version=unknown"
			if allowed {
				want = `nacos_version="2.4.0"`
			}
			if !strings.Contains(got.Detail, want) || relayHits.Load() == 0 || invalidHeader.Load() {
				t.Fatalf("detail=%q relayHits=%d invalidHeader=%v", got.Detail, relayHits.Load(), invalidHeader.Load())
			}
			if (targetHits.Load() > 0) != allowed {
				t.Fatalf("target hits=%d, allowed=%v", targetHits.Load(), allowed)
			}
		})
	}
}

func TestNacosFindingIncludesDetectedVersion(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"version", `{"version": "2.2.0.1-BETA", "standalone_mode":true}`, `nacos_version="2.2.0.1-BETA"`},
		{"unknown", `{"message":"forbidden"}`, `nacos_version=unknown`},
		{"invalid", `{"version":"1.0\nforged"}`, `nacos_version=unknown`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				if r.URL.Path != "/custom/v1/console/server/state" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(tc.body))
			}))
			defer server.Close()
			versions := newNacosVersions("", time.Second)
			defer versions.client.CloseIdleConnections()
			finding := types.Finding{ID: "CVE-2021-29441", Target: server.URL + "/custom/v1/cs/configs?dataId=test", Tags: []string{"nacos"}, Detail: "existing detail"}
			for i := 0; i < 2; i++ {
				got := versions.enrich(context.Background(), finding)
				if !strings.Contains(got.Detail, tc.want) || !strings.Contains(got.Detail, "existing detail") {
					t.Fatalf("detail = %q", got.Detail)
				}
				if i == 0 {
					continue
				}
				if requests > 3 {
					t.Fatalf("version lookup was not cached: %d requests", requests)
				}
			}
		})
	}
}

func TestNacosVersionProxyAndCancellation(t *testing.T) {
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Host != "nacos.invalid" {
			t.Errorf("proxy target = %s", r.URL)
		}
		w.Write([]byte(`{"version":"2.4.0"}`))
	}))
	defer proxy.Close()
	versions := newNacosVersions(proxy.URL, time.Second)
	defer versions.client.CloseIdleConnections()
	finding := types.Finding{ID: "nacos-fixture", Target: "http://nacos.invalid"}
	if got := versions.enrich(context.Background(), finding); !strings.Contains(got.Detail, `nacos_version="2.4.0"`) || hits.Load() != 1 {
		t.Fatalf("proxy result = %+v, hits = %d", got, hits.Load())
	}
	versions.cache = map[string]string{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := versions.enrich(ctx, finding); !strings.Contains(got.Detail, "nacos_version=unknown") || hits.Load() != 1 {
		t.Fatalf("canceled probe = %+v, hits = %d", got, hits.Load())
	}

	var directHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { directHits.Add(1) }))
	defer target.Close()
	invalid := newNacosVersions(":%invalid", time.Second)
	defer invalid.client.CloseIdleConnections()
	finding.Target = target.URL
	invalid.enrich(context.Background(), finding)
	if directHits.Load() != 0 {
		t.Fatal("invalid proxy silently bypassed")
	}
}

func TestNacosVersionDoesNotProbeOtherProductsOrFollowRedirect(t *testing.T) {
	hits := 0
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer dest.Close()
	sourceHits := 0
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { sourceHits++; http.Redirect(w, r, dest.URL, 302) }))
	defer source.Close()
	versions := newNacosVersions("", time.Second)
	defer versions.client.CloseIdleConnections()
	other := types.Finding{ID: "other", Target: source.URL}
	if got := versions.enrich(context.Background(), other); got.Detail != "" || sourceHits != 0 {
		t.Fatalf("unrelated product probed: %+v", got)
	}
	other.Tags = []string{"nacos"}
	versions.enrich(context.Background(), other)
	if hits != 0 {
		t.Fatal("version probe followed redirect outside target")
	}
}
