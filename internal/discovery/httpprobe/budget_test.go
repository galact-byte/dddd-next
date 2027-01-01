package httpprobe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestProbeCanDisableFaviconForBoundedPathDiscovery(t *testing.T) {
	var candidates, icons atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			icons.Add(1)
		} else {
			candidates.Add(1)
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Budget fixture</title><link rel="icon" href="/favicon.ico"></html>`)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	probe := New(Options{Targets: []string{server.URL + "/candidate"}, NoFallbackScheme: true, DisableFavicon: true, Threads: 1, TimeoutSeconds: 1})
	responses, err := probe.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for range responses {
		count++
	}
	if count != 1 || candidates.Load() != 1 || icons.Load() != 0 {
		t.Fatalf("bounded probe results=%d candidates=%d icons=%d", count, candidates.Load(), icons.Load())
	}
}
