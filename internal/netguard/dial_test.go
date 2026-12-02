package netguard

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"
)

func gateFixture(t *testing.T, ok bool) (<-chan map[string]any, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TANDEMSEC_SCAN_GATE", listener.Addr().String())
	t.Setenv("TANDEMSEC_SCAN_TOKEN", "0123456789abcdef0123456789abcdef")
	headers := make(chan map[string]any, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		line, err := reader.ReadBytes('\n')
		if err != nil {
			return
		}
		var request map[string]any
		if json.Unmarshal(line, &request) != nil {
			return
		}
		headers <- request
		if !ok {
			_, _ = conn.Write([]byte("{\"ok\":false}\n"))
			return
		}
		_, _ = conn.Write([]byte("{\"ok\":true}\n"))
		_, _ = io.Copy(conn, reader)
	}()
	return headers, func() { _ = listener.Close() }
}

func TestTCPUsesBridgeAndPreservesHostAndOperation(t *testing.T) {
	headers, stop := gateFixture(t, true)
	defer stop()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := (Dialer{Operation: "exploit"}).DialContext(ctx, "tcp", "not-resolvable.invalid:22")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err = c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 5)
	if _, err = io.ReadFull(c, b); err != nil {
		t.Fatal(err)
	}
	if string(b) != "hello" {
		t.Fatalf("echo %q", b)
	}
	h := <-headers
	if h["operation"] != "exploit" || h["host"] != "not-resolvable.invalid" || h["port"] != float64(22) || h["network"] != "tcp" {
		t.Fatalf("header %#v", h)
	}
}

func TestDeniedBridgeNeverFallsBackToDirectConnection(t *testing.T) {
	_, stop := gateFixture(t, false)
	defer stop()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := (Dialer{Operation: "active_scan"}).DialContext(ctx, "tcp", listener.Addr().String())
	if c != nil {
		c.Close()
		t.Fatal("denied bridge returned a connection")
	}
	if err == nil {
		t.Fatal("expected explicit denial")
	}
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(50 * time.Millisecond))
	if c, err = listener.Accept(); err == nil {
		c.Close()
		t.Fatal("direct connection bypassed bridge")
	}
}

func TestBrokenConfigurationDoesNotBecomeStandaloneMode(t *testing.T) {
	t.Setenv("TANDEMSEC_SCAN_GATE", "invalid-address")
	t.Setenv("TANDEMSEC_SCAN_TOKEN", "")
	c, err := (Dialer{Operation: "active_scan"}).DialContext(context.Background(), "tcp", "127.0.0.1:22")
	if c != nil {
		c.Close()
		t.Fatal("expected no connection")
	}
	if err == nil {
		t.Fatal("missing credential accepted")
	}
}

func TestUDPOverBridgeKeepsDatagramBoundaries(t *testing.T) {
	_, stop := gateFixture(t, true)
	defer stop()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := (Dialer{Operation: "exploit"}).DialContext(ctx, "udp", "not-resolvable.invalid:137")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, payload := range []string{"one", "longer second datagram"} {
		if n, err := c.Write([]byte(payload)); err != nil || n != len(payload) {
			t.Fatalf("write %d %v", n, err)
		}
	}
	b := make([]byte, 128)
	for _, payload := range []string{"one", "longer second datagram"} {
		n, err := c.Read(b)
		if err != nil || string(b[:n]) != payload {
			t.Fatalf("datagram %q %v", b[:n], err)
		}
	}
}

func TestCancelledHandshakeDoesNotHangOrConnectTarget(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Setenv("TANDEMSEC_SCAN_GATE", listener.Addr().String())
	t.Setenv("TANDEMSEC_SCAN_TOKEN", "0123456789abcdef0123456789abcdef")
	go func() {
		c, e := listener.Accept()
		if e == nil {
			defer c.Close()
			_, _ = io.Copy(io.Discard, c)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	c, err := (Dialer{Operation: "active_scan"}).DialContext(ctx, "tcp", "127.0.0.1:22")
	if c != nil {
		c.Close()
		t.Fatal("expected cancellation")
	}
	if err == nil || time.Since(started) > time.Second {
		t.Fatalf("cancellation %v after %v", err, time.Since(started))
	}
}

func TestStandaloneModeRetainsDirectDial(t *testing.T) {
	t.Setenv("TANDEMSEC_SCAN_GATE", "")
	t.Setenv("TANDEMSEC_SCAN_TOKEN", "")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := (Dialer{Operation: "active_scan"}).DialContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}
