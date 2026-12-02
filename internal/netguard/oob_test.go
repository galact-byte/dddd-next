package netguard

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestOobClientUsesOnlyGateAndDoesNotRetry(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Setenv("TANDEMSEC_OOB_GATE", listener.Addr().String())
	t.Setenv("TANDEMSEC_OOB_TOKEN", "gate-token")
	t.Setenv("TANDEMSEC_OOB_SERVER", "https://oob.invalid")
	done := make(chan map[string]interface{}, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var value map[string]interface{}
		_ = json.NewDecoder(bufio.NewReader(conn)).Decode(&value)
		done <- value
		_, _ = io.WriteString(conn, "{\"status\":503,\"body\":\"busy\"}\n")
	}()
	client, err := OobClient()
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "https://oob.invalid/poll?id=cid&secret=session", nil)
	resp, err := client.HTTPClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 503 || string(body) != "busy" {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}
	value := <-done
	if value["token"] != "gate-token" || value["operation"] != "poll" || value["correlation_id"] != "cid" || value["secret"] != "session" {
		t.Fatalf("request = %#v", value)
	}
	_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(60 * time.Millisecond))
	if conn, err := listener.Accept(); err == nil {
		conn.Close()
		t.Fatal("unexpected retry")
	}
}

func TestOobClientRejectsFallbacksAndHonorsCancellation(t *testing.T) {
	t.Setenv("TANDEMSEC_OOB_GATE", "127.0.0.1:1")
	t.Setenv("TANDEMSEC_OOB_TOKEN", "token")
	t.Setenv("TANDEMSEC_OOB_SERVER", "https://oob.invalid")
	client, err := OobClient()
	if err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{"https://other.invalid/poll?id=x&secret=y", "http://oob.invalid/poll?id=x&secret=y", "https://oob.invalid/unknown", "https://oob.invalid/poll?id=x&secret=y&extra=z"} {
		req, _ := http.NewRequest("GET", url, nil)
		if _, err := client.HTTPClient.Do(req); err == nil {
			t.Fatalf("accepted %s", url)
		}
	}
	req, _ := http.NewRequest("POST", "https://oob.invalid/register", strings.NewReader(`{"public-key":"key","secret-key":"s","correlation-id":"id","extra":"x"}`))
	if _, err := client.HTTPClient.Do(req); err == nil {
		t.Fatal("accepted unknown protocol field")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, _ = http.NewRequestWithContext(ctx, "GET", "https://oob.invalid/poll?id=x&secret=y", nil)
	if _, err := client.HTTPClient.Do(req); err == nil {
		t.Fatal("ignored cancellation")
	}
	t.Setenv("TANDEMSEC_OOB_GATE", "192.0.2.1:1")
	if _, err := OobClient(); err == nil {
		t.Fatal("accepted non-loopback gate")
	}
}
