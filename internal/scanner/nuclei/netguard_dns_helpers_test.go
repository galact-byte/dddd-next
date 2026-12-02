package nuclei

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

func startSDKDNSTarget(t *testing.T, network string) (string, *atomic.Int32) {
	t.Helper()
	hits := new(atomic.Int32)
	reply := func(request *dns.Msg) *dns.Msg {
		hits.Add(1)
		response := new(dns.Msg)
		response.SetReply(request)
		if len(request.Question) != 0 && request.Question[0].Qtype == dns.TypeA {
			response.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: net.IPv4(203, 0, 113, 7)}}
		}
		return response
	}
	if network == "doh" {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			packed, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			request := new(dns.Msg)
			if err := request.Unpack(packed); err != nil {
				t.Error(err)
				return
			}
			response, err := reply(request).Pack()
			if err != nil {
				t.Error(err)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(response)
		}))
		t.Cleanup(server.Close)
		return "doh:" + server.URL, hits
	}
	server := &dns.Server{Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) { _ = w.WriteMsg(reply(r)) })}
	var address string
	if network == "udp" {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server.PacketConn = conn
		address = conn.LocalAddr().String()
	} else {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if network == "dot" {
			source := httptest.NewTLSServer(http.NotFoundHandler())
			config := &tls.Config{Certificates: source.TLS.Certificates}
			source.Close()
			listener = tls.NewListener(listener, config)
		}
		server.Listener = &sdkCountingListener{Listener: listener, hits: hits}
		address = listener.Addr().String()
	}
	ready := make(chan struct{})
	done := make(chan struct{})
	server.NotifyStartedFunc = func() { close(ready) }
	go func() { defer close(done); _ = server.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = server.Shutdown(); <-done })
	return network + ":" + address, hits
}

type sdkCountingListener struct {
	net.Listener
	hits *atomic.Int32
}

func (l *sdkCountingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.hits.Add(1)
	}
	return conn, err
}
