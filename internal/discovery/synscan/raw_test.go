package synscan

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/projectdiscovery/naabu/v2/pkg/privileges"
)

func TestRawSYNWithoutPrivilegesNeverConnects(t *testing.T) {
	t.Setenv("TANDEMSEC_SCAN_GATE", "")
	t.Setenv("TANDEMSEC_SCAN_TOKEN", "")
	previous := privileges.IsPrivileged
	privileges.IsPrivileged = false
	t.Cleanup(func() { privileges.IsPrivileged = previous })
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	results, scanErr := ScanRaw(ctx, "127.0.0.1", strconv.Itoa(port), Options{Rate: 1000})
	if scanErr == nil || len(results) != 0 {
		t.Errorf("unavailable raw scan reported success: results=%v, error=%v", results, scanErr)
	}
	_ = listener.SetDeadline(time.Now().Add(100 * time.Millisecond))
	if connection, err := listener.Accept(); err == nil {
		connection.Close()
		t.Error("raw SYN helper silently performed TCP connect")
	}
}
