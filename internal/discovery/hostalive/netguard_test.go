package hostalive

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestTCPLivenessCannotBypassRelayDenial(t *testing.T) {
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
		_ = c.SetDeadline(time.Now().Add(time.Second))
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
	if alive := CheckLiveTCP(ctx, []string{host}, []int{port}, 1); len(alive) != 0 {
		t.Errorf("denied host reported alive: %v", alive)
	}
	select {
	case header := <-received:
		if header["operation"] != "active_scan" || header["host"] != host || header["port"] != float64(port) {
			t.Errorf("wrong liveness relay header: %#v", header)
		}
	case <-time.After(100 * time.Millisecond):
		t.Error("TCP liveness bypassed relay")
	}
	_ = target.(*net.TCPListener).SetDeadline(time.Now().Add(30 * time.Millisecond))
	if c, err := target.Accept(); err == nil {
		c.Close()
		t.Error("denied liveness probe connected directly")
	}
}
