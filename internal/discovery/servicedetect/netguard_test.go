package servicedetect

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestDetectionUsesGateBeforeResolvingTarget(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "must-not-resolve.invalid"} {
		t.Run(host, func(t *testing.T) {
			gate, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer gate.Close()
			var requests atomic.Int32
			go func() {
				for {
					c, err := gate.Accept()
					if err != nil {
						return
					}
					go func() {
						defer c.Close()
						_ = c.SetDeadline(time.Now().Add(2 * time.Second))
						var header struct {
							Host      string
							Operation string
						}
						if json.NewDecoder(bufio.NewReader(c)).Decode(&header) == nil {
							if header.Host == host && header.Operation == "active_scan" {
								requests.Add(1)
							}
						}
						_, _ = fmt.Fprintln(c, `{"ok":false}`)
					}()
				}
			}()
			t.Setenv("TANDEMSEC_SCAN_GATE", gate.Addr().String())
			t.Setenv("TANDEMSEC_SCAN_TOKEN", "0123456789abcdef0123456789abcdef")
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			detector := New(Options{Threads: 1, TimeoutSeconds: 1, FastMode: true})
			for result := range detector.Detect(ctx, []Endpoint{{Host: host, Port: 80}}) {
				if result.Service != "" {
					t.Errorf("denied target detected: %+v", result)
				}
			}
			if requests.Load() == 0 {
				t.Fatal("fingerprint SDK bypassed gate or resolved hostname before authorization")
			}
		})
	}
}
