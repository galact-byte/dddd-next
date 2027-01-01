package app

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPathDiscoverySkipsCandidatesAfterFailedBaseline(t *testing.T) {
	var candidates atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/dddd-missing-") {
			panic(http.ErrAbortHandler)
		}
		candidates.Add(1)
		fmt.Fprint(w, loginFixture)
	}))
	defer server.Close()
	p, _ := newWebDiscoveryFixture(t, server.URL, true, "json")
	p.cfg.WebTimeout = 1
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	urls, _ := p.pathDiscover(ctx, []string{server.URL}, nil)
	if len(urls) != 0 || candidates.Load() != 0 {
		t.Fatalf("failed baseline must stop candidate probing: urls=%v requests=%d", urls, candidates.Load())
	}
}

func TestPathDiscoveryStopsAfterBaselineCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var candidates atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/dddd-missing-") {
			cancel()
			http.NotFound(w, r)
			return
		}
		candidates.Add(1)
		fmt.Fprint(w, loginFixture)
	}))
	defer server.Close()
	p, _ := newWebDiscoveryFixture(t, server.URL, true, "json")
	p.cfg.WebTimeout = 1
	start := time.Now()
	urls, _ := p.pathDiscover(ctx, []string{server.URL}, nil)
	if len(urls) != 0 || candidates.Load() != 0 || time.Since(start) > 5*time.Second {
		t.Fatalf("cancellation did not stop before candidates: urls=%v requests=%d elapsed=%s", urls, candidates.Load(), time.Since(start))
	}
}

func TestPathDiscoveryDoesNotFollowCrossOriginRedirects(t *testing.T) {
	var outside atomic.Int32
	external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outside.Add(1)
		fmt.Fprint(w, loginFixture)
	}))
	defer external.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/dddd-missing-") {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, external.URL+"/login", http.StatusFound)
	}))
	defer server.Close()
	p, _ := newWebDiscoveryFixture(t, server.URL, true, "json")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	urls, _ := p.pathDiscover(ctx, []string{server.URL}, nil)
	if len(urls) != 0 || outside.Load() != 0 {
		t.Fatalf("discovery followed an external redirect: urls=%v outside requests=%d", urls, outside.Load())
	}
}
