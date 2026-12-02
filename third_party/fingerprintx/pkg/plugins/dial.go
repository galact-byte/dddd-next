package plugins

import (
	"context"
	"net"
	"strconv"
	"time"
)

// Dial uses the original hostname when a caller owns authorization and DNS.
func (t Target) Dial(network string, timeout time.Duration) (net.Conn, error) {
	ctx := t.Context
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if t.DialContext == nil {
		return (&net.Dialer{}).DialContext(ctx, network, t.Address.String())
	}
	host := t.Host
	if host == "" {
		host = t.Address.Addr().String()
	}
	connection, err := t.DialContext(ctx, network, net.JoinHostPort(host, strconv.Itoa(int(t.Address.Port()))))
	if err != nil {
		return nil, err
	}
	if t.Context == nil {
		return connection, nil
	}
	stop := context.AfterFunc(t.Context, func() { _ = connection.Close() })
	return &contextConn{Conn: connection, stop: stop}, nil
}

type contextConn struct {
	net.Conn
	stop func() bool
}

func (c *contextConn) Close() error { c.stop(); return c.Conn.Close() }
