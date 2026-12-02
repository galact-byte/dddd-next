package protocolstate

import (
	"sync"

	"github.com/projectdiscovery/networkpolicy"
	fastdialer "github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/controlled"
	"github.com/projectdiscovery/retryablehttp-go"
)

type Dialers struct {
	Fastdialer                 *fastdialer.Dialer
	RawHTTPClient              *fastdialer.RawHTTPClient
	DefaultHTTPClient          *retryablehttp.Client
	HTTPClientPool             *HTTPPool
	PerHostRateLimitPool       any // *httpclientpool.PerHostRateLimitPool
	HTTPToHTTPSPortTracker     any // *httpclientpool.HTTPToHTTPSPortTracker
	NetworkPolicy              *networkpolicy.NetworkPolicy
	LocalFileAccessAllowed     bool
	RestrictLocalNetworkAccess bool
	ExcludeTargets             []string

	sync.Mutex
}
