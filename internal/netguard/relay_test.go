package netguard

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

func relayProbe(t *testing.T, ctx context.Context, protocol string) error {
	t.Helper()
	switch protocol {
	case "tcp":
		conn, err := (Dialer{Operation: "exploit"}).DialContext(ctx, "tcp6", "example.invalid:443")
		if conn != nil {
			_ = conn.Close()
		}
		return err
	case "icmp":
		alive, err := ProbeICMP(ctx, "example.invalid")
		if err == nil && !alive {
			t.Error("successful ICMP response lost alive flag")
		}
		return err
	default:
		ports, err := ProbeSYN(ctx, "example.invalid", "80,443", 7)
		if err == nil && !reflect.DeepEqual(ports, []int{80}) {
			t.Errorf("successful SYN ports = %v", ports)
		}
		return err
	}
}

func relayResponseFixture(t *testing.T, response string) <-chan map[string]any {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TANDEMSEC_SCAN_GATE", listener.Addr().String())
	t.Setenv("TANDEMSEC_SCAN_TOKEN", "0123456789abcdef0123456789abcdef")
	headers := make(chan map[string]any, 1)
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = listener.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("relay fixture did not close")
		}
	})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var header map[string]any
		if err := json.NewDecoder(conn).Decode(&header); err != nil {
			return
		}
		headers <- header
		_, _ = io.WriteString(conn, response)
	}()
	return headers
}

func TestRelayProtocolsPreserveEnvelopesAndResponseLimits(t *testing.T) {
	const valid = `{"ok":true,"alive":true,"ports":[80]}`
	for _, protocol := range []string{"tcp", "icmp", "syn"} {
		limit := 4096
		if protocol == "syn" {
			limit = 524288
		}
		for _, tc := range []struct {
			name, response string
			wantErr        error
		}{
			{"accepted", valid + "\n", nil},
			{"exact-limit", valid + strings.Repeat(" ", limit-len(valid)-1) + "\n", nil},
			{"over-limit", valid + strings.Repeat(" ", limit-len(valid)) + "\n", ErrDenied},
			{"denied", "{\"ok\":false}\n", ErrDenied},
			{"missing-ok", "{\"alive\":true}\n", ErrDenied},
			{"malformed", "not-json\n", ErrDenied},
		} {
			t.Run(protocol+"/"+tc.name, func(t *testing.T) {
				headers := relayResponseFixture(t, tc.response)
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				if err := relayProbe(t, ctx, protocol); !errors.Is(err, tc.wantErr) {
					t.Fatalf("error = %v, want %v", err, tc.wantErr)
				}
				want := map[string]any{"token": "0123456789abcdef0123456789abcdef", "operation": "active_scan", "network": protocol, "host": "example.invalid", "port": float64(0)}
				if protocol == "tcp" {
					want["operation"], want["port"] = "exploit", float64(443)
				} else if protocol == "syn" {
					want["ports"], want["rate"] = "80,443", float64(7)
				}
				select {
				case got := <-headers:
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("request = %#v, want %#v", got, want)
					}
				case <-ctx.Done():
					t.Fatal("relay request not received")
				}
			})
		}
	}
}

func TestRelayConfigurationRejectsInvalidCredentialsForAllProtocols(t *testing.T) {
	for _, endpoint := range []string{"", "invalid", "192.0.2.1:1234", "localhost:1234"} {
		for _, protocol := range []string{"tcp", "icmp", "syn"} {
			t.Run(endpoint+"/"+protocol, func(t *testing.T) {
				t.Setenv("TANDEMSEC_SCAN_GATE", endpoint)
				t.Setenv("TANDEMSEC_SCAN_TOKEN", "0123456789abcdef0123456789abcdef")
				if err := relayProbe(t, context.Background(), protocol); !errors.Is(err, ErrDenied) {
					t.Fatalf("invalid gateway: %v", err)
				}
			})
		}
	}
	for _, protocol := range []string{"tcp", "icmp", "syn"} {
		t.Run("short-token/"+protocol, func(t *testing.T) {
			t.Setenv("TANDEMSEC_SCAN_GATE", "127.0.0.1:1")
			t.Setenv("TANDEMSEC_SCAN_TOKEN", strings.Repeat("x", 31))
			if err := relayProbe(t, context.Background(), protocol); !errors.Is(err, ErrDenied) {
				t.Fatalf("short token: %v", err)
			}
		})
	}
}

func TestTCPRelayPreservesCoalescedBytesAndClearsHandshakeDeadline(t *testing.T) {
	payload := strings.Repeat("payload", 2000)
	relayResponseFixture(t, "{\"ok\":true}\n"+payload)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	conn, err := (Dialer{Operation: "active_scan"}).DialContext(ctx, "tcp", "example.invalid:443")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer conn.Close()
	cancel()
	time.Sleep(120 * time.Millisecond)
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != payload {
		t.Fatalf("stream after handshake cancellation: bytes=%d, err=%v", len(got), err)
	}
}

func TestRelayCancellationClosesAllProtocolConnections(t *testing.T) {
	for _, protocol := range []string{"tcp", "icmp", "syn"} {
		t.Run(protocol, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			t.Setenv("TANDEMSEC_SCAN_GATE", listener.Addr().String())
			t.Setenv("TANDEMSEC_SCAN_TOKEN", "0123456789abcdef0123456789abcdef")
			started, closed := make(chan struct{}), make(chan struct{})
			go func() {
				defer close(closed)
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				reader := bufio.NewReader(conn)
				if _, err := reader.ReadBytes('\n'); err != nil {
					return
				}
				close(started)
				_, _ = io.Copy(io.Discard, reader)
			}()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := make(chan error, 1)
			go func() { result <- relayProbe(t, ctx, protocol) }()
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("handshake not started")
			}
			cancel()
			select {
			case err := <-result:
				if err == nil || (protocol != "tcp" && !errors.Is(err, context.Canceled)) {
					t.Fatalf("cancellation = %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("handshake did not cancel")
			}
			select {
			case <-closed:
			case <-time.After(time.Second):
				t.Fatal("cancelled relay connection leaked")
			}
		})
	}
}
