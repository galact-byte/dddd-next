package netguard

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"time"
)

// ProbeICMP delegates a single echo to the task-owned executor. A refusal or
// unavailable executor never falls back to a local socket or ping subprocess.
func ProbeICMP(ctx context.Context, host string) (bool, error) {
	endpoint, token := os.Getenv("TANDEMSEC_SCAN_GATE"), os.Getenv("TANDEMSEC_SCAN_TOKEN")
	gatewayHost, _, err := net.SplitHostPort(endpoint)
	ip := net.ParseIP(gatewayHost)
	if err != nil || ip == nil || !ip.IsLoopback() || len(token) < 32 || host == "" {
		return false, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	connection, err := (&net.Dialer{}).DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return false, err
	}
	defer connection.Close()
	deadline, _ := ctx.Deadline()
	if err := connection.SetDeadline(deadline); err != nil {
		return false, err
	}
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stop()
	request := struct {
		Token     string `json:"token"`
		Operation string `json:"operation"`
		Network   string `json:"network"`
		Host      string `json:"host"`
		Port      int    `json:"port"`
	}{token, "active_scan", "icmp", host, 0}
	if err := json.NewEncoder(connection).Encode(request); err != nil {
		return false, err
	}
	line, err := bufio.NewReader(io.LimitReader(connection, 4097)).ReadBytes('\n')
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, err
	}
	var response struct {
		OK    bool `json:"ok"`
		Alive bool `json:"alive"`
	}
	if len(line) > 4096 || json.Unmarshal(line, &response) != nil || !response.OK {
		return false, ErrDenied
	}
	return response.Alive, nil
}
