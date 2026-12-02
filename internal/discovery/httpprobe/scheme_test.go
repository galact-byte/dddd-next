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

func TestRunPreservesHTTPInputSchemeThroughProxy(t *testing.T) {
	var connects atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			connects.Add(1)
			http.Error(w, "TLS must not be probed for an explicit HTTP input", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><title>HTTP target</title></html>")
	}))
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	probe := New(Options{
		Targets:          []string{"http://127.0.0.1:19876/"},
		Proxy:            proxy.URL,
		NoFallbackScheme: true,
		Threads:          1,
		TimeoutSeconds:   2,
	})
	responses, err := probe.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for response := range responses {
		count++
		if response.Scheme != "http" || response.StatusCode != 200 {
			t.Fatalf("unexpected response: %+v", response)
		}
	}
	if count != 1 || connects.Load() != 0 {
		t.Fatalf("responses=%d, unexpected HTTPS CONNECTs=%d", count, connects.Load())
	}
}
