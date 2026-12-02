package synscan

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"

	"dddd-next/internal/netguard"
)

func TestSYNUsesControlledExecutor(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		t.Run(map[bool]string{false: "denied", true: "allowed"}[allowed], func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			t.Setenv("TANDEMSEC_SCAN_GATE", listener.Addr().String())
			t.Setenv("TANDEMSEC_SCAN_TOKEN", "0123456789abcdef0123456789abcdef")
			header := make(chan map[string]any, 1)
			done := make(chan struct{})
			go func() {
				defer close(done)
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				defer connection.Close()
				_ = connection.SetDeadline(time.Now().Add(time.Second))
				var request map[string]any
				_ = json.NewDecoder(connection).Decode(&request)
				header <- request
				_ = json.NewEncoder(connection).Encode(map[string]any{"ok": allowed, "ports": []int{18080}})
			}()
			defer func() { listener.Close(); <-done }()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			results, err := Scan(ctx, []string{"127.0.0.1"}, "18080", DefaultOptions())
			if !allowed {
				if !errors.Is(err, netguard.ErrDenied) || len(results) != 0 {
					t.Errorf("refusal must not fall back: %v, %v", results, err)
				}
			} else if err != nil || len(results) != 1 || results[0].Host != "127.0.0.1" || results[0].Port != 18080 {
				t.Errorf("authorized executor results not preserved: %v, %v", results, err)
			}
			select {
			case got := <-header:
				if got["network"] != "syn" || got["operation"] != "active_scan" || got["host"] != "127.0.0.1" || got["ports"] != "18080" {
					t.Errorf("wrong probe request: %#v", got)
				}
			case <-time.After(100 * time.Millisecond):
				t.Error("SYN scan bypassed the controlled executor")
			}
		})
	}
}
