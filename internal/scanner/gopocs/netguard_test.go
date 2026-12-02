package gopocs

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// These tests verify routing and denial, not real service authentication.
// Every denied attempt must reach the relay and no attempt may hit the target.
func TestAllNativeChecksUseExploitRelay(t *testing.T) {
	var dnsRequests atomic.Int32
	originalResolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		dnsRequests.Add(1)
		return nil, errors.New("uncontrolled DNS is forbidden")
	}}
	t.Cleanup(func() { net.DefaultResolver = originalResolver })
	engine := New(DefaultOptions(""))
	checks := map[string]func(context.Context, string, int, time.Duration){}
	for name, cracker := range engine.crackers {
		checks["credential/"+name] = func(ctx context.Context, host string, port int, timeout time.Duration) {
			_, _ = cracker.Try(ctx, host, port, Credential{User: "test", Pass: "test"}, timeout)
		}
	}
	for name, probe := range engine.probes {
		checks["probe/"+name] = func(ctx context.Context, host string, port int, timeout time.Duration) {
			_, _ = probe(ctx, host, port, timeout)
		}
	}
	for name, check := range checks {
		for _, host := range []string{"127.0.0.1", "scanner-target.invalid"} {
			t.Run(name+"/"+host, func(t *testing.T) {
				target, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer target.Close()
				var targetConnections atomic.Int32
				go func() {
					for {
						c, err := target.Accept()
						if err != nil {
							return
						}
						targetConnections.Add(1)
						c.Close()
					}
				}()
				_, portText, _ := net.SplitHostPort(target.Addr().String())
				port, _ := strconv.Atoi(portText)
				relay, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer relay.Close()
				t.Setenv("TANDEMSEC_SCAN_GATE", relay.Addr().String())
				t.Setenv("TANDEMSEC_SCAN_TOKEN", "0123456789abcdef0123456789abcdef")
				var received atomic.Int32
				var badRole atomic.Bool
				var badHeader atomic.Value
				go func() {
					for {
						c, err := relay.Accept()
						if err != nil {
							return
						}
						c.SetDeadline(time.Now().Add(time.Second))
						line, _ := bufio.NewReader(c).ReadBytes('\n')
						var header struct {
							Operation string `json:"operation"`
							Host      string `json:"host"`
						}
						if json.Unmarshal(line, &header) == nil {
							received.Add(1)
							if header.Operation != "exploit" || header.Host != host {
								badRole.Store(true)
								badHeader.Store(string(line))
							}
						}
						_, _ = c.Write([]byte("{\"ok\":false}\n"))
						c.Close()
					}
				}()
				dnsBefore := dnsRequests.Load()
				ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
				defer cancel()
				check(ctx, host, port, 300*time.Millisecond)
				if dnsRequests.Load() != dnsBefore {
					t.Error("native check resolved the target outside the authorization relay")
				}
				if received.Load() == 0 {
					t.Error("native check bypassed the authorization relay")
				}
				if badRole.Load() {
					t.Errorf("native vulnerability check changed its host or exploit operation: %v", badHeader.Load())
				}
				if targetConnections.Load() != 0 {
					t.Error("denied operation reached the target directly")
				}
			})
		}
	}
}
