package hostalive

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"
)

func TestControlledICMPUsesExecutorEvenForLoopback(t *testing.T) {
	for _, forcePing := range []bool{false, true} {
		t.Run(map[bool]string{false: "raw", true: "system-ping"}[forcePing], func(t *testing.T) {
			for _, allowed := range []bool{false, true} {
				t.Run(map[bool]string{false: "denied", true: "allowed"}[allowed], func(t *testing.T) {
					listener, err := net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					defer listener.Close()
					t.Setenv("TANDEMSEC_SCAN_GATE", listener.Addr().String())
					t.Setenv("TANDEMSEC_SCAN_TOKEN", "0123456789abcdef0123456789abcdef")
					received := make(chan map[string]any, 1)
					done := make(chan struct{})
					go func() {
						defer close(done)
						connection, err := listener.Accept()
						if err != nil {
							return
						}
						defer connection.Close()
						_ = connection.SetDeadline(time.Now().Add(time.Second))
						var header map[string]any
						_ = json.NewDecoder(bufio.NewReader(connection)).Decode(&header)
						received <- header
						_ = json.NewEncoder(connection).Encode(map[string]bool{"ok": allowed, "alive": allowed})
					}()
					defer func() { listener.Close(); <-done }()
					ctx, cancel := context.WithTimeout(context.Background(), time.Second)
					defer cancel()
					alive := CheckLive(ctx, []string{"127.0.0.1"}, forcePing)
					if (len(alive) == 1) != allowed {
						t.Errorf("alive = %v, allowed = %v", alive, allowed)
					}
					select {
					case header := <-received:
						if header["network"] != "icmp" || header["host"] != "127.0.0.1" || header["operation"] != "active_scan" || header["port"] != float64(0) {
							t.Errorf("wrong probe request: %#v", header)
						}
					case <-time.After(100 * time.Millisecond):
						t.Error("ICMP liveness bypassed the controlled executor")
					}
				})
			}
		})
	}
}

func TestControlledICMPUnavailableExecutorDoesNotReportLoopbackAlive(t *testing.T) {
	t.Setenv("TANDEMSEC_SCAN_GATE", "127.0.0.1:0")
	t.Setenv("TANDEMSEC_SCAN_TOKEN", "0123456789abcdef0123456789abcdef")
	if got := CheckLive(context.Background(), []string{"localhost", "127.0.0.1"}, false); len(got) != 0 {
		t.Fatalf("unavailable executor must not fall back to loopback shortcut: %v", got)
	}
}
