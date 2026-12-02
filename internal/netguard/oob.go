package netguard

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
)

const oobReplyLimit = 2 * 1024 * 1024

type oobTransport struct {
	endpoint, token string
	server          *url.URL
}
type oobRequest struct {
	Token         string `json:"token"`
	Action        string `json:"operation"`
	PublicKey     string `json:"public_key,omitempty"`
	CorrelationID string `json:"correlation_id"`
	SessionSecret string `json:"secret"`
}

// OobClient never dials a service: it submits each protocol request to the local
// approval gate. Redirects and retries would require another explicit decision.
func OobClient() (*retryablehttp.Client, error) {
	endpoint, token, server := os.Getenv("TANDEMSEC_OOB_GATE"), os.Getenv("TANDEMSEC_OOB_TOKEN"), os.Getenv("TANDEMSEC_OOB_SERVER")
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() || token == "" {
		return nil, fmt.Errorf("%w: invalid OOB gate", ErrDenied)
	}
	origin, err := url.Parse(server)
	if err != nil || origin.Host == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || (origin.Scheme != "http" && origin.Scheme != "https") || (origin.Path != "" && origin.Path != "/") {
		return nil, fmt.Errorf("%w: invalid OOB server", ErrDenied)
	}
	transport := &oobTransport{endpoint: endpoint, token: token, server: origin}
	httpClient := &http.Client{Transport: transport, Timeout: 330 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return retryablehttp.NewWithHTTPClient(httpClient, retryablehttp.Options{RetryMax: 0, Timeout: 330 * time.Second, NoAdjustTimeout: true}), nil
}

func (t *oobTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != t.server.Scheme || req.URL.Host != t.server.Host || req.URL.User != nil || req.URL.Fragment != "" {
		return nil, fmt.Errorf("%w: OOB origin mismatch", ErrDenied)
	}
	message := oobRequest{Token: t.token}
	switch req.URL.Path {
	case "/poll":
		values, err := url.ParseQuery(req.URL.RawQuery)
		if err != nil || req.Method != "GET" || len(values) != 2 || len(values["id"]) != 1 || len(values["secret"]) != 1 {
			return nil, fmt.Errorf("%w: invalid OOB poll", ErrDenied)
		}
		message.Action, message.CorrelationID, message.SessionSecret = "poll", values.Get("id"), values.Get("secret")
	case "/register", "/deregister":
		if req.Method != "POST" || req.URL.RawQuery != "" || req.Body == nil {
			return nil, fmt.Errorf("%w: invalid OOB method", ErrDenied)
		}
		defer req.Body.Close()
		var body struct {
			PublicKey     string `json:"public-key"`
			CorrelationID string `json:"correlation-id"`
			SessionSecret string `json:"secret-key"`
		}
		decoder := json.NewDecoder(io.LimitReader(req.Body, 64*1024))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil {
			return nil, fmt.Errorf("%w: invalid OOB body", ErrDenied)
		}
		var extra interface{}
		if decoder.Decode(&extra) != io.EOF {
			return nil, fmt.Errorf("%w: trailing OOB body", ErrDenied)
		}
		message.Action, message.PublicKey, message.CorrelationID, message.SessionSecret = strings.TrimPrefix(req.URL.Path, "/"), body.PublicKey, body.CorrelationID, body.SessionSecret
	default:
		return nil, fmt.Errorf("%w: unsupported OOB request", ErrDenied)
	}
	if message.CorrelationID == "" || message.SessionSecret == "" {
		return nil, fmt.Errorf("%w: missing OOB session", ErrDenied)
	}
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(req.Context(), "tcp", t.endpoint)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-req.Context().Done():
			conn.Close()
		case <-done:
		}
	}()
	deadline := time.Now().Add(330 * time.Second)
	if d, ok := req.Context().Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	if err := json.NewEncoder(conn).Encode(message); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(io.LimitReader(conn, oobReplyLimit)).ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var reply struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
	}
	if json.Unmarshal(line, &reply) != nil || reply.Status < 100 || reply.Status > 599 {
		return nil, fmt.Errorf("%w: OOB request rejected", ErrDenied)
	}
	return &http.Response{StatusCode: reply.Status, Status: fmt.Sprintf("%d %s", reply.Status, http.StatusText(reply.Status)), Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(reply.Body)), ContentLength: int64(len(reply.Body)), Request: req}, nil
}
