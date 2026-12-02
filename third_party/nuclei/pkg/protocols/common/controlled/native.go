package controlled

import (
	"context"
	"net"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"golang.org/x/net/proxy"
)

// NativeForAddress adapts libraries that require a concrete upstream dialer.
// The library resolves a numeric placeholder; the proxy adapter always sends
// the original hostname to the authorization callback, never to local DNS.
func (d *Dialer) NativeForAddress(ctx context.Context, address string) (*fastdialer.Dialer, string, func(), error) {
	if !d.Controlled() {
		return d.base, address, func() {}, nil
	}
	adapter := fixedTargetDialer{ctx: ctx, dial: d.dial, address: address}
	var transport proxy.Dialer = adapter
	opts := fastdialer.DefaultOptions
	opts.ProxyDialer = &transport
	opts.ResolversFile = false
	opts.EnableFallback = false
	opts.WithDialerHistory = false
	opts.WithTLSData = false
	dialer, err := fastdialer.NewDialer(opts)
	if err != nil {
		return nil, "", nil, err
	}
	return dialer, "127.0.0.1:1", dialer.Close, nil
}

type fixedTargetDialer struct {
	ctx     context.Context
	dial    DialContextFunc
	address string
}

func (d fixedTargetDialer) Dial(network, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(d.ctx, 10*time.Second)
	defer cancel()
	return d.DialContext(ctx, network, address)
}
func (d fixedTargetDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := d.ctx.Err(); err != nil {
		return nil, err
	}
	return d.dial(ctx, network, d.address)
}
