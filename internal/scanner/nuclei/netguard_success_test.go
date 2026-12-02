package nuclei

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns/dnsclientpool"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/goja"
	kerberosjs "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/kerberos"
	netjs "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/net"
)

func TestSDKControlledNativeTCPUDPTLSAndHostname(t *testing.T) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		buffer := make([]byte, 65507)
		for {
			n, a, e := udp.ReadFrom(buffer)
			if e != nil {
				return
			}
			_, _ = udp.WriteTo(buffer[:n], a)
		}
	}()
	tlsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "controlled-tls") }))
	defer tlsTarget.Close()
	allowed := map[string]string{
		tcp.Addr().String():                tcp.Addr().String(),
		udp.LocalAddr().String():           udp.LocalAddr().String(),
		tlsTarget.Listener.Addr().String(): tlsTarget.Listener.Addr().String(),
	}
	dnsResolvers := make(map[string]string)
	for _, network := range []string{"udp", "tcp", "doh"} {
		resolver, _ := startSDKDNSTarget(t, network)
		address := strings.TrimPrefix(resolver, network+":")
		if network == "doh" {
			parsed, err := url.Parse(address)
			if err != nil {
				t.Fatal(err)
			}
			address = parsed.Host
		}
		allowed[address] = address
		_, port, _ := net.SplitHostPort(address)
		hostname := net.JoinHostPort("sdk-target.invalid", port)
		allowed[hostname] = address
		dnsResolvers[network] = strings.Replace(resolver, address, hostname, 1)
	}
	_, tcpPort, _ := net.SplitHostPort(tcp.Addr().String())
	allowed[net.JoinHostPort("sdk-target.invalid", tcpPort)] = tcp.Addr().String()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var requests, hostnameRequests atomic.Int32
	var wg sync.WaitGroup
	var connections sync.Map
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			conn, e := listener.Accept()
			if e != nil {
				return
			}
			connections.Store(conn, true)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer connections.Delete(conn)
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
				reader := bufio.NewReader(conn)
				line, e := reader.ReadBytes('\n')
				if e != nil {
					return
				}
				var header struct {
					Token, Operation, Network, Host string
					Port                            int
				}
				if json.Unmarshal(line, &header) != nil || header.Token != "0123456789abcdef0123456789abcdef" || header.Operation != "exploit" {
					return
				}
				address, ok := allowed[net.JoinHostPort(header.Host, strconv.Itoa(header.Port))]
				if !ok {
					return
				}
				upstream, e := net.DialTimeout(header.Network, address, time.Second)
				if e != nil {
					return
				}
				defer upstream.Close()
				requests.Add(1)
				if header.Host == "sdk-target.invalid" {
					hostnameRequests.Add(1)
				}
				_, _ = io.WriteString(conn, "{\"ok\":true}\n")
				if header.Network == "udp" {
					var size uint16
					if binary.Read(reader, binary.BigEndian, &size) != nil {
						return
					}
					packet := make([]byte, int(size))
					if _, e := io.ReadFull(reader, packet); e != nil {
						return
					}
					if _, e := upstream.Write(packet); e != nil {
						return
					}
					_ = upstream.SetReadDeadline(time.Now().Add(time.Second))
					buffer := make([]byte, 65507)
					n, e := upstream.Read(buffer)
					if e != nil {
						return
					}
					if binary.Write(conn, binary.BigEndian, uint16(n)) != nil {
						return
					}
					_, _ = conn.Write(buffer[:n])
					return
				}
				copied := make(chan struct{})
				go func() { _, _ = io.Copy(upstream, reader); _ = upstream.Close(); close(copied) }()
				_, _ = io.Copy(conn, upstream)
				_ = conn.Close()
				<-copied
			}()
		}
	}()
	defer func() {
		_ = listener.Close()
		<-acceptDone
		connections.Range(func(k, v interface{}) bool { _ = k.(net.Conn).Close(); return true })
		wg.Wait()
	}()
	t.Setenv("TANDEMSEC_SCAN_GATE", listener.Addr().String())
	t.Setenv("TANDEMSEC_SCAN_TOKEN", "0123456789abcdef0123456789abcdef")
	opts := DefaultOptions()
	opts.TemplatesDir = t.TempDir()
	opts.NoInteractsh = true
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	scanner, err := New(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()
	ctx = context.WithValue(ctx, "executionId", scanner.engine.GetExecuterOptions().Options.ExecutionId)
	for _, test := range []struct {
		name, network, address string
		secure                 bool
	}{
		{"tcp", "tcp", tcp.Addr().String(), false},
		{"udp", "udp", udp.LocalAddr().String(), false},
		{"hostname", "tcp", net.JoinHostPort("sdk-target.invalid", tcpPort), false},
		{"tls", "tcp", tlsTarget.Listener.Addr().String(), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := requests.Load()
			var connection *netjs.NetConn
			var err error
			if test.secure {
				connection, err = netjs.OpenTLS(ctx, test.network, test.address)
			} else {
				connection, err = netjs.Open(ctx, test.network, test.address)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Close()
			if test.secure {
				if err := connection.Send("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				got, err := connection.RecvString(4096)
				if err != nil {
					t.Fatal(err)
				}
				if len(got) == 0 {
					t.Fatal("TLS response missing")
				}
			} else {
				if err := connection.Send("relay-echo"); err != nil {
					t.Fatal(err)
				}
				got, err := connection.RecvFullString(10)
				if err != nil {
					t.Fatal(err)
				}
				if got != "relay-echo" {
					t.Fatalf("echo=%q", got)
				}
			}
			if requests.Load() != before+1 {
				t.Fatalf("expected exactly one gateway connection, got %d", requests.Load()-before)
			}
		})
	}
	for _, network := range []string{"udp", "tcp", "doh"} {
		t.Run("dns-"+network, func(t *testing.T) {
			before := requests.Load()
			client, err := dnsclientpool.Get(scanner.engine.Options(), &dnsclientpool.Configuration{Retries: 1, Resolvers: []string{dnsResolvers[network]}})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			answer, err := client.Query("probe.invalid", dns.TypeA)
			if err != nil {
				t.Fatal(err)
			}
			if len(answer.A) != 1 || answer.A[0] != "203.0.113.7" {
				t.Fatalf("DNS answer=%+v", answer)
			}
			if requests.Load() != before+1 {
				t.Fatalf("DNS gateway connections=%d", requests.Load()-before)
			}
		})
	}
	t.Run("kerberos-raw-request", func(t *testing.T) {
		vm := goja.New()
		vm.SetContextValue("executionId", scanner.engine.GetExecuterOptions().Options.ExecutionId)
		vm.SetContextValue("ctx", ctx)
		if err := vm.Set("KerberosClient", kerberosjs.NewKerberosClient); err != nil {
			t.Fatal(err)
		}
		if err := vm.Set("controller", tcp.Addr().String()); err != nil {
			t.Fatal(err)
		}
		value, err := vm.RunString("new KerberosClient('PROBE.INVALID',controller)")
		if err != nil {
			t.Fatal(err)
		}
		client, ok := value.Export().(*kerberosjs.Client)
		if !ok {
			t.Fatalf("constructor exported %T", value.Export())
		}
		response, err := kerberosjs.SendToKDC(client, "controlled-kerberos")
		if err != nil {
			t.Fatal(err)
		}
		if response != "controlled-kerberos" {
			t.Fatalf("Kerberos response = %q", response)
		}
	})
	t.Run("ssl-template", func(t *testing.T) {
		template := `id: controlled-ssl-transport
info:
  name: Controlled TLS transport regression
  author: local-test
  severity: info
ssl:
  - address: "{{Host}}:{{Port}}"
    matchers:
      - type: dsl
        dsl:
          - "true"
`
		if err := os.WriteFile(filepath.Join(opts.TemplatesDir, "ssl.yaml"), []byte(template), 0600); err != nil {
			t.Fatal(err)
		}
		_ = scanner.Close()
		tlsScanner, err := New(ctx, opts)
		if err != nil {
			t.Fatal(err)
		}
		defer tlsScanner.Close()
		if _, err := tlsScanner.engine.GetParser().ParseTemplate(filepath.Join(opts.TemplatesDir, "ssl.yaml"), tlsScanner.engine.GetExecuterOptions().Catalog); err != nil {
			t.Fatal(err)
		}
		before := requests.Load()
		findings, failures, err := tlsScanner.Scan(ctx, []string{tlsTarget.URL})
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for range findings {
			count++
		}
		for err := range failures {
			if err != nil {
				t.Error(err)
			}
		}
		if count == 0 {
			t.Error("TLS template returned no findings")
		}
		if requests.Load() <= before {
			t.Error("TLS template did not use the authorization gateway")
		}
	})
	if hostnameRequests.Load() != int32(1+len(dnsResolvers)) {
		t.Fatalf("original hostname was not preserved: %d", hostnameRequests.Load())
	}
}
