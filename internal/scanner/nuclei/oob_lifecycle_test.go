package nuclei

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	nucleilib "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/retryablehttp-go"
)

type lifecycleOobTransport struct {
	mu        sync.Mutex
	payload   string
	delivered bool
}

func (transport *lifecycleOobTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	body := `{"message":"registration successful"}`
	if request.URL.Path == "/poll" {
		response := map[string]any{"data": []string{}, "extra": []string{}, "tlddata": []string{}, "aes_key": ""}
		if transport.payload != "" && !transport.delivered {
			interaction, _ := json.Marshal(map[string]string{
				"protocol": "dns", "unique-id": strings.Split(transport.payload, ".")[0],
				"full-id": transport.payload, "raw-request": "DNS callback", "remote-address": "127.0.0.1",
				"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
			})
			response["extra"] = []string{string(interaction)}
			transport.delivered = true
		}
		data, _ := json.Marshal(response)
		body = string(data)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
}

func TestScanKeepsResultsOpenUntilOobCallbacksFinish(t *testing.T) {
	root := t.TempDir()
	template := `id: delayed-oob
info:
  name: Delayed OOB lifecycle
  author: test
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    headers:
      X-Oob: "{{interactsh-url}}"
    matchers:
      - type: word
        part: interactsh_protocol
        words:
          - "dns"
`
	if err := os.WriteFile(filepath.Join(root, "oob.yaml"), []byte(template), 0600); err != nil {
		t.Fatal(err)
	}
	transport := &lifecycleOobTransport{}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		transport.mu.Lock()
		transport.payload = request.Header.Get("X-Oob")
		transport.mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()
	opts := DefaultOptions()
	opts.TemplatesDir = root
	opts.NoInteractsh = false
	oob := interactsh.DefaultOptions(nil, nil, nil)
	oob.ServerURL = "https://oob.invalid"
	oob.HTTPClient = retryablehttp.NewWithHTTPClient(&http.Client{Transport: transport}, retryablehttp.Options{RetryMax: 0})
	oob.DisableHttpFallback = true
	oob.PollDuration = 100 * time.Millisecond
	oob.CooldownPeriod = 300 * time.Millisecond
	sdkOptions := append(buildSDKOptions(opts), nucleilib.WithInteractshOptions(nucleilib.InteractshOpts(*oob)))
	engine, err := nucleilib.NewNucleiEngineCtx(context.Background(), sdkOptions...)
	if err != nil {
		t.Fatal(err)
	}
	scanner := &Scanner{engine: engine, opts: opts}
	defer scanner.Close()
	findings, failures, err := scanner.Scan(context.Background(), []string{target.URL})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for finding := range findings {
		ids = append(ids, finding.ID)
	}
	for err := range failures {
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(ids) != 1 || ids[0] != "delayed-oob" {
		t.Fatalf("findings before stream closed = %v, want [delayed-oob]", ids)
	}
}

func TestScannerReusesOnlyItsCurrentResultStream(t *testing.T) {
	root := t.TempDir()
	template := `id: reusable-http
info:
  name: Reusable HTTP lifecycle
  author: test
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: status
        status:
          - 200
`
	if err := os.WriteFile(filepath.Join(root, "http.yaml"), []byte(template), 0600); err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()
	opts := DefaultOptions()
	opts.TemplatesDir = root
	opts.NoInteractsh = true
	scanner, err := New(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()
	for scan := 0; scan < 2; scan++ {
		findings, failures, err := scanner.Scan(context.Background(), []string{target.URL})
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for range findings {
			count++
		}
		for failure := range failures {
			if failure != nil {
				t.Fatal(failure)
			}
		}
		if count != 1 {
			t.Fatalf("scan %d findings = %d, want 1", scan, count)
		}
	}
}
