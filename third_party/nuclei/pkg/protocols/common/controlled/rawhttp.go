package controlled

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"

	"github.com/projectdiscovery/rawhttp"
)

// RawHTTPClient pins the trusted local proxy even when a template supplies
// per-request raw HTTP options with an empty or different proxy.
type RawHTTPClient struct {
	Options    *rawhttp.Options
	client     *rawhttp.Client
	controlled bool
	proxy      string
}

func NewRawHTTPClient(options *rawhttp.Options, controlled bool) *RawHTTPClient {
	publicOptions := *options
	return &RawHTTPClient{Options: &publicOptions, client: rawhttp.NewClient(options), controlled: controlled, proxy: options.Proxy}
}
func (c *RawHTTPClient) Close() { c.client.Close() }
func (c *RawHTTPClient) DoRawWithOptions(method, address, path string, headers map[string][]string, body io.Reader, options *rawhttp.Options) (*http.Response, error) {
	if !c.controlled {
		return c.client.DoRawWithOptions(method, address, path, headers, body, options)
	}
	proxy, err := url.Parse(c.proxy)
	if err != nil || proxy.Scheme != "http" || proxy.User != nil {
		return nil, errors.New("controlled raw HTTP requires the trusted loopback HTTP proxy")
	}
	ip := net.ParseIP(proxy.Hostname())
	if ip == nil || !ip.IsLoopback() || proxy.Port() == "" {
		return nil, errors.New("controlled raw HTTP requires a numeric loopback proxy")
	}
	opts := *c.client.Options
	if options != nil {
		opts = *options
	}
	opts.Proxy = c.proxy
	opts.FastDialer = c.client.Options.FastDialer
	return c.client.DoRawWithOptions(method, address, path, headers, body, &opts)
}
