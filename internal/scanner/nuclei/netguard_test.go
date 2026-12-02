package nuclei

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	netjs "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/net"
	rsyncjs "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/rsync"
	sshjs "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/ssh"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpclientpool"
	"github.com/projectdiscovery/rawhttp"
)

func TestSDKNativeModulesCannotBypassDenyingGate(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	var hits atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			_ = c.Close()
		}
	}()
	defer func() { _ = target.Close(); <-done }()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }))
	defer proxy.Close()
	t.Setenv("TANDEMSEC_SCAN_GATE", "invalid-denying-relay")
	t.Setenv("TANDEMSEC_SCAN_TOKEN", "0123456789abcdef0123456789abcdef")
	opts := DefaultOptions()
	opts.TemplatesDir = t.TempDir()
	opts.NoInteractsh = true
	opts.Proxy = []string{proxy.URL}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	scanner, err := New(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()
	ctx = context.WithValue(ctx, "executionId", scanner.engine.GetExecuterOptions().Options.ExecutionId)
	client := &sshjs.SSHClient{}
	_, err = client.ConnectSSHInfoMode(ctx, "127.0.0.1", target.Addr().(*net.TCPAddr).Port)
	if err == nil {
		t.Error("denied SSH connection succeeded")
	}
	// Use the same public native module called by javascript templates.
	connection, err := netjs.Open(ctx, "tcp", target.Addr().String())
	if err == nil {
		if connection != nil {
			_ = connection.Close()
		}
		t.Error("denied native connection succeeded")
	}
	_, err = (&rsyncjs.RsyncClient{}).ListModules(ctx, "127.0.0.1", target.Addr().(*net.TCPAddr).Port, "", "")
	if err == nil {
		t.Error("denied rsync connection succeeded")
	}
	rawOptions := *rawhttp.DefaultOptions
	rawOptions.Timeout = time.Second
	// Per-request defaults must not remove the embedding application's proxy.
	_, _ = httpclientpool.GetRawHTTP(scanner.engine.GetExecuterOptions()).DoRawWithOptions("GET", "http://"+target.Addr().String(), "", nil, nil, &rawOptions)
	if hits.Load() != 0 {
		t.Fatalf("SDK bypassed gate: target received %d direct connections", hits.Load())
	}
}
