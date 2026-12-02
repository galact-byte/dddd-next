package engine

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func TestControlledBrowserProxiesLoopback(t *testing.T) {
	if _, ok := launcher.LookPath(); !ok {
		t.Skip("installed Chromium required")
	}
	var directRequests, proxyRequests atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directRequests.Add(1)
		_, _ = w.Write([]byte("bypassed-proxy"))
	}))
	defer target.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.String() == target.URL+"/controlled-loopback" {
			proxyRequests.Add(1)
		}
		_, _ = w.Write([]byte("via-trusted-proxy"))
	}))
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	options := types.DefaultOptions()
	options.ControlledContext = ctx
	options.ControlledDialContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("unexpected non-HTTP dial")
	}
	options.AliveHttpProxy = proxy.URL
	browser, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	defer browser.Close()
	page, err := browser.engine.Context(ctx).Page(proto.TargetCreateTarget{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = page.Close() }()
	if err := page.Navigate(target.URL + "/controlled-loopback"); err != nil {
		t.Fatal(err)
	}
	if err := page.WaitLoad(); err != nil {
		t.Fatal(err)
	}
	html, err := page.HTML()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html, "via-trusted-proxy") || proxyRequests.Load() != 1 || directRequests.Load() != 0 {
		t.Fatalf("controlled browser bypassed proxy: proxy=%d direct=%d html=%s", proxyRequests.Load(), directRequests.Load(), html)
	}
	t.Run("native_response_interception", func(t *testing.T) {
		nativePage, err := browser.engine.Context(ctx).Page(proto.TargetCreateTarget{})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = nativePage.Close() }()
		p := &Page{page: nativePage, options: &Options{Options: options}, mutex: &sync.RWMutex{}}
		hijack := NewHijack(nativePage)
		hijack.SetPattern(&proto.FetchRequestPattern{URLPattern: "*", RequestStage: proto.FetchRequestStageResponse})
		run := hijack.Start(p.routingRuleHandlerNative)
		defer func() { _ = hijack.Stop() }()
		go func() { _ = run() }()
		if err := nativePage.Navigate(target.URL + "/controlled-loopback"); err != nil {
			t.Fatal(err)
		}
		if err := nativePage.WaitLoad(); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(p.DumpHistory(), "via-trusted-proxy") {
			t.Fatal("native interceptor did not record the proxied response")
		}
	})
}
