package retryabledns

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"

	"github.com/miekg/dns"
)

func (c *Client) executionContext() context.Context {
	if c.options.Context != nil {
		return c.options.Context
	}
	return context.Background()
}

func (c *Client) dialControlled(client *dns.Client, addr string) (*dns.Conn, error) {
	parent := c.executionContext()
	if err := parent.Err(); err != nil {
		return nil, err
	}
	ctx := parent
	if c.options.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(parent, c.options.Timeout)
		defer cancel()
	}
	network := "tcp"
	if client == c.udpClient {
		network = "udp"
	}
	conn, err := c.options.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(parent, func() { _ = conn.Close() })
	var connection net.Conn = &controlledConn{Conn: conn, stop: stop}
	if client.Net == "tcp-tls" {
		cfg := client.TLSConfig.Clone()
		if cfg == nil {
			cfg = &tls.Config{}
		}
		if cfg.ServerName == "" {
			cfg.ServerName, _, _ = net.SplitHostPort(addr)
		}
		secure := tls.Client(connection, cfg)
		if err := secure.HandshakeContext(ctx); err != nil {
			_ = connection.Close()
			return nil, err
		}
		connection = secure
	}
	if network == "udp" {
		connection = &controlledPacketConn{Conn: connection}
	}
	return &dns.Conn{Conn: connection, UDPSize: client.UDPSize}, nil
}

type controlledConn struct {
	net.Conn
	stop func() bool
}

func (c *controlledConn) Close() error { c.stop(); return c.Conn.Close() }

// dns.Conn uses PacketConn to distinguish datagrams from TCP length framing.
type controlledPacketConn struct{ net.Conn }

func (c *controlledPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	return n, c.RemoteAddr(), err
}
func (c *controlledPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }

func (c *Client) configureControlledHTTP(client *http.Client) {
	transport := client.Transport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if err := c.executionContext().Err(); err != nil {
			return nil, err
		}
		requestCtx, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(c.executionContext(), cancel)
		conn, err := c.options.DialContext(requestCtx, network, address)
		stop()
		cancel()
		return conn, err
	}
	client.Transport = &controlledRoundTripper{base: transport, parent: c.executionContext()}
}

type controlledRoundTripper struct {
	base   *http.Transport
	parent context.Context
}

func (t *controlledRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.parent.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(t.parent, cancel)
	response, err := t.base.RoundTrip(req.WithContext(ctx))
	if err != nil {
		stop()
		cancel()
		return nil, err
	}
	response.Body = &controlledBody{ReadCloser: response.Body, stop: stop, cancel: cancel}
	return response, nil
}
func (t *controlledRoundTripper) CloseIdleConnections() { t.base.CloseIdleConnections() }

type controlledBody struct {
	io.ReadCloser
	stop   func() bool
	cancel context.CancelFunc
}

func (b *controlledBody) Close() error { b.stop(); b.cancel(); return b.ReadCloser.Close() }
