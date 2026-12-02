package netguard

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"time"
)

// ProbeSYN asks the task executor to perform one host's bounded port batch.
// The scanner process never acquires raw sockets in controlled mode.
func ProbeSYN(ctx context.Context, host, ports string, rate int) ([]int, error) {
	endpoint, token, err := relayConfiguration()
	if err != nil || host == "" || len(ports) > 3000 || ports == "" || rate < 1 {
		return nil, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	connection, stop, err := connectRelay(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	defer stop()
	request := relayRequest{
		Token: token, Operation: "active_scan", Network: "syn", Host: host, Ports: ports, Rate: rate,
	}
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
