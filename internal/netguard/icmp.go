package netguard

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"time"
)

// ProbeICMP delegates a single echo to the task-owned executor. A refusal or
// unavailable executor never falls back to a local socket or ping subprocess.
func ProbeICMP(ctx context.Context, host string) (bool, error) {
	endpoint, token, err := relayConfiguration()
	if err != nil || host == "" {
		return false, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	connection, stop, err := connectRelay(ctx, endpoint)
	if err != nil {
		return false, err
	}
	defer connection.Close()
	defer stop()
	request := relayRequest{
		Token: token, Operation: "active_scan", Network: "icmp", Host: host,
	}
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
