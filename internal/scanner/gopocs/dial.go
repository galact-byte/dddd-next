package gopocs

import (
	"context"
	"net"
	"time"

	"dddd-next/internal/netguard"
)

// Keep vulnerability probes distinct from ordinary service discovery.
func dialNative(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := (netguard.Dialer{Operation: "exploit"}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}
