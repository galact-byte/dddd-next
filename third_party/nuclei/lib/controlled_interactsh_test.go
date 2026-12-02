package nuclei

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/retryablehttp-go"
)

type oobTestTransport struct{ calls int }

func (t *oobTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.calls++
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"message":"registration successful"}`)), Request: req}, nil
}
func TestControlledInteractshClientSurvivesTargetProxy(t *testing.T) {
	transport := &oobTestTransport{}
	client := retryablehttp.NewWithHTTPClient(&http.Client{Transport: transport}, retryablehttp.Options{RetryMax: 0})
	options := interactsh.DefaultOptions(nil, nil, nil)
	options.ServerURL = "https://oob.invalid"
	options.HTTPClient = client
	options.NoInteractsh = false
	options.DisableHttpFallback = true
	options.PollDuration = time.Hour
	options.CooldownPeriod = 0
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "target proxy must not receive OOB traffic", http.StatusForbidden)
	}))
	defer proxy.Close()
	engine, err := NewNucleiEngineCtx(context.Background(), DisableUpdateCheck(), WithProxy([]string{proxy.URL}, true), WithInteractshOptions(InteractshOpts(*options)))
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	if _, err := engine.interactshClient.URL(); err != nil {
		t.Fatalf("OOB registration did not use injected gate: %v", err)
	}
	if transport.calls != 1 {
		t.Fatalf("gate calls = %d, want one registration", transport.calls)
	}
}
