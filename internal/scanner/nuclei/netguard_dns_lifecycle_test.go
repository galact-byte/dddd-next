package nuclei

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns/dnsclientpool"
)

func TestSDKDNSRejectsAllResolverTransports(t *testing.T) {
	t.Setenv("TANDEMSEC_SCAN_GATE", "invalid-denying-relay")
	t.Setenv("TANDEMSEC_SCAN_TOKEN", "0123456789abcdef0123456789abcdef")
	opts := DefaultOptions()
	opts.TemplatesDir = t.TempDir()
	opts.NoInteractsh = true
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	scanner, err := New(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()
	for _, network := range []string{"udp", "tcp", "dot", "doh"} {
		t.Run(network, func(t *testing.T) {
			resolver, hits := startSDKDNSTarget(t, network)
			client, err := dnsclientpool.Get(scanner.engine.Options(), &dnsclientpool.Configuration{Retries: 1, Resolvers: []string{resolver}})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_, err = client.Query("probe.invalid", dns.TypeA)
			if err == nil {
				t.Error("denied DNS query returned success")
			}
			if hits.Load() != 0 {
				t.Fatalf("denied resolver received %d connections/queries", hits.Load())
			}
		})
	}
}

func TestSDKDNSCloseAndCancellationInterruptPendingQueries(t *testing.T) {
	for _, action := range []string{"cancel", "close"} {
		t.Run(action, func(t *testing.T) {
			t.Setenv("TANDEMSEC_SCAN_GATE", "")
			t.Setenv("TANDEMSEC_SCAN_TOKEN", "")
			socket, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			received := make(chan struct{})
			readDone := make(chan struct{})
			go func() {
				defer close(readDone)
				p := make([]byte, 4096)
				if _, _, err := socket.ReadFrom(p); err == nil {
					close(received)
				}
			}()
			defer func() { _ = socket.Close(); <-readDone }()
			opts := DefaultOptions()
			opts.TemplatesDir = t.TempDir()
			opts.NoInteractsh = true
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			scanner, err := New(ctx, opts)
			if err != nil {
				t.Fatal(err)
			}
			defer scanner.Close()
			scanner.engine.Options().ControlledDialContext = (&net.Dialer{}).DialContext
			client, err := dnsclientpool.Get(scanner.engine.Options(), &dnsclientpool.Configuration{Retries: 1, Resolvers: []string{socket.LocalAddr().String()}})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			done := make(chan error, 1)
			go func() { _, err := client.Query("probe.invalid", dns.TypeA); done <- err }()
			select {
			case <-received:
			case <-time.After(2 * time.Second):
				t.Fatal("query never reached local resolver")
			}
			if action == "cancel" {
				cancel()
			} else {
				client.Close()
			}
			select {
			case err := <-done:
				if err == nil {
					t.Error("interrupted query returned success")
				}
			case <-time.After(500 * time.Millisecond):
				t.Error("pending DNS query survived execution/client stop")
				cancel()
				<-done
			}
		})
	}
}

func TestSDKDNSCancellationPreventsNewQueries(t *testing.T) {
	t.Setenv("TANDEMSEC_SCAN_GATE", "")
	t.Setenv("TANDEMSEC_SCAN_TOKEN", "")
	resolver, hits := startSDKDNSTarget(t, "udp")
	opts := DefaultOptions()
	opts.TemplatesDir = t.TempDir()
	opts.NoInteractsh = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scanner, err := New(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()
	// Use a real local transport so a missing execution context cannot hide behind
	// the authorization relay's refusal.
	scanner.engine.Options().ControlledDialContext = (&net.Dialer{}).DialContext
	client, err := dnsclientpool.Get(scanner.engine.Options(), &dnsclientpool.Configuration{Retries: 1, Resolvers: []string{resolver}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	cancel()
	_, err = client.Query("probe.invalid", dns.TypeA)
	if err == nil {
		t.Error("query after execution cancellation returned success")
	}
	if hits.Load() != 0 {
		t.Fatalf("cancelled execution sent %d DNS requests", hits.Load())
	}
}
