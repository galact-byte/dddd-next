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

// ProbeSYN asks the task executor to perform one host's bounded port batch.
// The scanner process never acquires raw sockets in controlled mode.
func ProbeSYN(ctx context.Context, host, ports string, rate int) ([]int, error) {
	endpoint, token := os.Getenv("TANDEMSEC_SCAN_GATE"), os.Getenv("TANDEMSEC_SCAN_TOKEN")
	gateway, _, err := net.SplitHostPort(endpoint)
	ip := net.ParseIP(gateway)
	if err != nil || ip == nil || !ip.IsLoopback() || len(token) < 32 || host == "" || len(ports) > 3000 || ports == "" || rate < 1 {
		return nil, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	connection, err := (&net.Dialer{}).DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	deadline, _ := ctx.Deadline()
	if err := connection.SetDeadline(deadline); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stop()
	request := struct {
		Token     string `json:"token"`
		Operation string `json:"operation"`
		Network   string `json:"network"`
		Host      string `json:"host"`
		Port      int    `json:"port"`
		Ports     string `json:"ports"`
		Rate      int    `json:"rate"`
	}{token, "active_scan", "syn", host, 0, ports, rate}
	if err := json.NewEncoder(connection).Encode(request); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(io.LimitReader(connection, 524289)).ReadBytes('\n')
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	var response struct {
		OK    bool  `json:"ok"`
		Ports []int `json:"ports"`
	}
	if len(line) > 524288 || json.Unmarshal(line, &response) != nil || !response.OK {
		return nil, ErrDenied
	}
	for _, port := range response.Ports {
		if port < 1 || port > 65535 {
			return nil, ErrDenied
		}
	}
	return response.Ports, nil
}
