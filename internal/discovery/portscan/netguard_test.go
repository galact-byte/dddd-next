package portscan

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestConnectScanCannotBypassRelayDenial(t *testing.T) {
	for _, phase := range []string{"first-attempt", "deferred-retry"} {
		t.Run(phase, func(t *testing.T) {
			target, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			relay, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer relay.Close()
			t.Setenv("TANDEMSEC_SCAN_GATE", relay.Addr().String())
			t.Setenv("TANDEMSEC_SCAN_TOKEN", "0123456789abcdef0123456789abcdef")
			received := make(chan map[string]any, 1)
			done := make(chan struct{})
			go func() {
				defer close(done)
				c, err := relay.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(time.Second))
				line, _ := bufio.NewReader(c).ReadBytes('\n')
				var header map[string]any
				_ = json.Unmarshal(line, &header)
				received <- header
				_, _ = c.Write([]byte("{\"ok\":false}\n"))
			}()
			defer func() { relay.Close(); <-done }()
			host, portText, _ := net.SplitHostPort(target.Addr().String())
			port, _ := strconv.Atoi(portText)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			var completionErr error
			var retries int
			scanner := New(Options{Ports: []int{port}, TimeoutSeconds: 1,
				OnComplete: func(err error) { completionErr = err },
				OnRetry:    func(n int) { retries = n },
			})
			if phase == "deferred-retry" {
				dial := scanner.dialContext
				first := true
				scanner.dialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
					if first {
						first = false
						return nil, context.DeadlineExceeded
					}
					return dial(ctx, network, address)
				}
			}
			var results []Result
			for result := range scanner.Scan(ctx, []string{host}) {
				results = append(results, result)
			}
			if (phase == "deferred-retry" && retries != 1) || (phase == "first-attempt" && retries != 0) {
				t.Errorf("phase=%s retries=%d", phase, retries)
			}
			if len(results) != 0 || completionErr == nil {
				t.Errorf("denied port was reported open: results=%v error=%v", results, completionErr)
			}
			select {
			case header := <-received:
				if header["operation"] != "active_scan" || header["host"] != host || header["port"] != float64(port) {
					t.Errorf("wrong relay header: %#v", header)
				}
			case <-time.After(100 * time.Millisecond):
				t.Error("port scanner did not contact relay")
			}
			target.(*net.TCPListener).SetDeadline(time.Now().Add(30 * time.Millisecond))
			if c, err := target.Accept(); err == nil {
				c.Close()
				t.Error("denied port scan connected directly")
			}
		})
	}
}
