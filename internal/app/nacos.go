package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"dddd-next/internal/netguard"
	"dddd-next/internal/types"
)

type nacosVersions struct {
	client *http.Client
	cache  map[string]string
}

func newNacosVersions(proxy string, timeout time.Duration) *nacosVersions {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Match the scanner's support for services using self-signed certificates.
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	if netguard.Enabled() {
		transport.Proxy = nil
		transport.DialContext = (netguard.Dialer{Operation: "exploit"}).DialContext
	} else if proxy != "" {
		if parsed, err := url.Parse(proxy); err == nil {
			transport.Proxy = http.ProxyURL(parsed)
		} else {
			transport.Proxy = func(*http.Request) (*url.URL, error) { return nil, err }
		}
	}
	return &nacosVersions{
		client: &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		cache:  map[string]string{},
	}
}

var nacosVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._+-]*$`)

// enrich runs on the batch consumer, not the concurrent SDK callbacks. Both
// successes and failures are cached so multiple vulnerabilities share a probe.
func (v *nacosVersions) enrich(ctx context.Context, f types.Finding) types.Finding {
	isNacos := strings.Contains(strings.ToLower(f.ID), "nacos")
	for _, tag := range f.Tags {
		if strings.EqualFold(tag, "nacos") {
			isNacos = true
		}
	}
	if !isNacos {
		return f
	}
	target, err := url.Parse(f.Target)
	if err != nil || target.Host == "" || target.User != nil || (target.Scheme != "http" && target.Scheme != "https") {
		return f
	}
	origin := target.Scheme + "://" + target.Host
	prefix := ""
	if i := strings.Index(target.Path, "/v1/"); i >= 0 {
		prefix = target.Path[:i]
	}
	key := origin + prefix
	version, ok := v.cache[key]
	if !ok {
		probeCtx, cancel := context.WithTimeout(ctx, v.client.Timeout)
		defer cancel()
		seen := map[string]bool{}
		for _, base := range []string{prefix, "/nacos", ""} {
			if probeCtx.Err() != nil {
				break
			}
			if seen[base] {
				continue
			}
			seen[base] = true
			req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, origin+base+"/v1/console/server/state?accessToken=&username=", nil)
			if err != nil {
				continue
			}
			resp, err := v.client.Do(req)
			if err != nil {
				continue
			}
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
			var state struct {
				Version string `json:"version"`
			}
			if resp.StatusCode == http.StatusOK && readErr == nil && json.Unmarshal(body, &state) == nil && len(state.Version) <= 128 && nacosVersionPattern.MatchString(state.Version) {
				version = state.Version
				break
			}
		}
		v.cache[key] = version
	}
	detail := "nacos_version=unknown"
	if version != "" {
		detail = fmt.Sprintf("nacos_version=%q", version)
	}
	f.Detail = strings.TrimSpace(f.Detail + " " + detail)
	return f
}
