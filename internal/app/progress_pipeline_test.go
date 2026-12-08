package app

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"dddd-next/internal/audit"
	"dddd-next/internal/config"
)

// This opt-in sweep also runs directly from the compiled test executable to
// exercise real terminal detection and rendering without service/payload probes.
func TestTCPStageFullRangeLoopback(t *testing.T) {
	if os.Getenv("DDDD_PORTSCAN_FULL_RANGE") != "1" {
		t.Skip("set DDDD_PORTSCAN_FULL_RANGE=1 for the real 65535-port loopback sweep")
	}
	t.Setenv("TANDEMSEC_SCAN_GATE", "")
	t.Setenv("TANDEMSEC_SCAN_TOKEN", "")
	want := make(map[int]bool)
	for range 6 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		want[listener.Addr().(*net.TCPAddr).Port] = false
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				conn.Close()
			}
		}()
	}
	cfg := config.Defaults()
	cfg.Ports, cfg.PortScanTimeout, cfg.TCPPortScanThreads = "1-65535", 1, 1000
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var auditLog bytes.Buffer
	p := &Pipeline{cfg: cfg, auditor: audit.NewWriter(&auditLog)}
	for _, result := range p.tcpScan(ctx, []string{"127.0.0.1"}) {
		if _, ok := want[result.Port]; ok {
			want[result.Port] = true
		}
	}
	for port, found := range want {
		if !found {
			t.Errorf("missed listening port %d", port)
		}
	}
	if err := ctx.Err(); err != nil {
		t.Fatal(err)
	}
	t.Logf("six listeners=%v; terminal=%t; audit=%s", want, isProgressTerminal(os.Stderr), auditLog.String())
}

func TestTCPStageWarnsAndAuditsUnconfirmedConnectionFailures(t *testing.T) {
	t.Setenv("TANDEMSEC_SCAN_GATE", "invalid-gate")
	t.Setenv("TANDEMSEC_SCAN_TOKEN", "fixture-token")
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = writer, writer
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr; reader.Close(); writer.Close() }()
	cfg := config.Defaults()
	cfg.Ports = "5055,7680"
	var auditLog bytes.Buffer
	p := &Pipeline{cfg: cfg, auditor: audit.NewWriter(&auditLog)}
	result := p.tcpScan(context.Background(), []string{"127.0.0.1"})
	writer.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if len(result) != 0 || !strings.Contains(string(output), "2 endpoint(s) had connection errors") || !strings.Contains(string(output), "results may be incomplete") || !strings.Contains(string(output), "2/2") {
		t.Fatalf("connection failures silently treated as closed ports: result=%v output=%s", result, output)
	}
	if !strings.Contains(auditLog.String(), `"action":"portscan-connection-errors"`) || !strings.Contains(auditLog.String(), `"count":2`) {
		t.Fatalf("missing diagnostic evidence in audit log: %s", auditLog.String())
	}
}

func TestTCPStageReportsCompletedClosedAndOpenPorts(t *testing.T) {
	open, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = writer
	defer func() { os.Stderr = old; reader.Close(); writer.Close() }()
	cfg := config.Defaults()
	cfg.Ports = strconv.Itoa(open.Addr().(*net.TCPAddr).Port) + "," + strconv.Itoa(closedPort)
	p := &Pipeline{cfg: cfg}
	result := p.tcpScan(context.Background(), []string{"127.0.0.1"})
	writer.Close()
	os.Stderr = old
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if len(result) != 1 || !strings.Contains(string(output), "2/2") || !strings.Contains(string(output), "未成功 1") {
		t.Fatalf("result=%v progress=%s", result, output)
	}
}
