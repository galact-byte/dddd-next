// Package controlled adapts SDK transports without changing upstream modules.
package controlled

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/fastdialer/fastdialer/ja3/impersonate"
	"github.com/projectdiscovery/retryabledns"
)

// DialContextFunc receives the original hostname before any DNS lookup.
type DialContextFunc func(context.Context, string, string) (net.Conn, error)

// Dialer keeps the upstream dialer private so callers cannot bypass the hook.
type Dialer struct {
	base    *fastdialer.Dialer
	dial    DialContextFunc
	history sync.Map
}

func Wrap(base *fastdialer.Dialer, dial DialContextFunc) *Dialer {
	return &Dialer{base: base, dial: dial}
}
func (d *Dialer) Controlled() bool { return d.dial != nil }
func (d *Dialer) Close()           { d.base.Close() }
func (d *Dialer) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if d.dial == nil {
		return d.base.Dial(ctx, network, address)
	}
	conn, err := d.dial(ctx, network, address)
	if err == nil {
		host, _, _ := net.SplitHostPort(address)
		peer, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
		// Relay peer addresses are not necessarily target IPs; only cache literals.
		if net.ParseIP(host) != nil {
			d.history.Store(host, host)
		} else if net.ParseIP(peer) != nil && !net.ParseIP(peer).IsLoopback() {
			d.history.Store(host, peer)
		}
	}
	return conn, err
}
func (d *Dialer) DialTLS(ctx context.Context, network, address string) (net.Conn, error) {
	if d.dial == nil {
		return d.base.DialTLS(ctx, network, address)
	}
	return d.DialTLSWithConfig(ctx, network, address, &tls.Config{InsecureSkipVerify: true})
}
func (d *Dialer) DialTLSWithConfig(ctx context.Context, network, address string, config *tls.Config) (net.Conn, error) {
	if d.dial == nil {
		return d.base.DialTLSWithConfig(ctx, network, address, config)
	}
	if config == nil {
		config = &tls.Config{}
	}
	cfg := config.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName, _, _ = net.SplitHostPort(address)
	}
	conn, err := d.Dial(ctx, network, address)
	if err != nil {
		return nil, err
	}
	secure := tls.Client(conn, cfg)
	if err := secure.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return secure, nil
}
func (d *Dialer) DialTLSWithConfigImpersonate(ctx context.Context, network, address string, config *tls.Config, strategy impersonate.Strategy, identity *impersonate.Identity) (net.Conn, error) {
	if d.dial == nil {
		return d.base.DialTLSWithConfigImpersonate(ctx, network, address, config, strategy, identity)
	}
	return d.DialTLSWithConfig(ctx, network, address, config)
}
func (d *Dialer) GetDialedIP(host string) string {
	if d.dial == nil {
		return d.base.GetDialedIP(host)
	}
	if value, ok := d.history.Load(host); ok {
		return value.(string)
	}
	return ""
}
func (d *Dialer) GetDNSData(host string) (*retryabledns.DNSData, error) {
	if d.dial == nil {
		return d.base.GetDNSData(host)
	}
	data := &retryabledns.DNSData{}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, errors.New("controlled transport resolves hostnames only at the authorization gateway")
	}
	if ip.To4() != nil {
		data.A = []string{ip.String()}
	} else {
		data.AAAA = []string{ip.String()}
	}
	return data, nil
}

// Native is only available for standalone SDK consumers.
func (d *Dialer) Native() *fastdialer.Dialer {
	if d.dial != nil {
		return nil
	}
	return d.base
}
