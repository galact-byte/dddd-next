package netguard

import (
	"context"
	"net"
	"os"
)

type relayRequest struct {
	Token     string `json:"token"`
	Operation string `json:"operation"`
	Network   string `json:"network"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Ports     string `json:"ports,omitempty"`
	Rate      int    `json:"rate,omitempty"`
}

func relayConfiguration() (endpoint, token string, err error) {
	endpoint, token = os.Getenv("TANDEMSEC_SCAN_GATE"), os.Getenv("TANDEMSEC_SCAN_TOKEN")
	host, _, err := net.SplitHostPort(endpoint)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() || len(token) < 32 {
		return "", "", ErrDenied
	}
	return endpoint, token, nil
}

// Callers retain their protocol timeout and decide when to close or detach.
func connectRelay(ctx context.Context, endpoint string) (net.Conn, func() bool, error) {
	connection, err := (&net.Dialer{}).DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return nil, nil, err
	}
	deadline, _ := ctx.Deadline()
	if err := connection.SetDeadline(deadline); err != nil {
		_ = connection.Close()
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	return connection, stop, nil
}
