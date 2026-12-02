package nuclei

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/goja"
	kerberosjs "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/kerberos"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns/dnsclientpool"
)

func TestRemainingSDKNetworkBypasses(t *testing.T) {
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
	options := scanner.engine.GetExecuterOptions().Options
	t.Run("kerberos-service-ticket", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		var hits atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				c, err := listener.Accept()
				if err != nil {
					return
				}
				hits.Add(1)
				_ = c.Close()
			}
		}()
		defer func() { _ = listener.Close(); <-done }()
		vm := goja.New()
		vm.SetContextValue("executionId", options.ExecutionId)
		vm.SetContextValue("ctx", ctx)
		if err := vm.Set("KerberosClient", kerberosjs.NewKerberosClient); err != nil {
			t.Fatal(err)
		}
		value, err := vm.RunString(fmt.Sprintf("new KerberosClient('PROBE.INVALID', %q)", listener.Addr().String()))
		if err != nil {
			t.Fatal(err)
		}
		client, ok := value.Export().(*kerberosjs.Client)
		if !ok {
			t.Fatalf("constructor exported %T", value.Export())
		}
		client.Krb5Config.LibDefaults.UDPPreferenceLimit = 1
		_, _ = client.GetServiceTicket("local-probe", "not-a-real-password", "HOST/local-probe")
		t.Logf("denied-gateway target TCP connections: %d", hits.Load())
		if hits.Load() != 0 {
			t.Errorf("Kerberos bypassed the denying authorization gateway")
		}
	})
	t.Run("dns-template-client", func(t *testing.T) {
		socket, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		var hits atomic.Int32
		server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			hits.Add(1)
			response := new(dns.Msg)
			response.SetReply(r)
			_ = w.WriteMsg(response)
		})}
		done := make(chan struct{})
		go func() { defer close(done); _ = server.ActivateAndServe() }()
		defer func() { _ = socket.Close(); _ = server.Shutdown(); <-done }()
		client, err := dnsclientpool.Get(options, &dnsclientpool.Configuration{Retries: 1, Resolvers: []string{socket.LocalAddr().String()}})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = client.Query("probe.invalid", dns.TypeA)
		t.Logf("denied-gateway target DNS requests: %d", hits.Load())
		if hits.Load() != 0 {
			t.Errorf("DNS client bypassed the denying authorization gateway")
		}
	})
}
