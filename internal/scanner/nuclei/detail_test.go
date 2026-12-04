package nuclei

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
)

func TestLoginFindingDetails(t *testing.T) {
	for _, tc := range []struct {
		name     string
		metadata map[string]interface{}
		request  string
		want     string
	}{
		{"payload", map[string]interface{}{"username": "admin", "password": "123456", "unrelated": "do not print"}, "", `username="admin" password="123456"`},
		{"partial-payload", map[string]interface{}{"password": "admin"}, "GET /?username=root HTTP/1.1\r\nHost: localhost\r\n\r\n", `username="root" password="admin"`},
		{"aliases", map[string]interface{}{"user": "root", "pass": ""}, "", `username="root" password=""`},
		{"prefixed", map[string]interface{}{"aem_user": "admin", "aem_pass": "admin"}, "", `username="admin" password="admin"`},
		{"form", nil, "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 39\r\n\r\nuserName=admin&password=a%26b%3Dc%2B123", `username="admin" password="a&b=c+123"`},
		{"basic", nil, "GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic YWRtaW46YWRtaW4=\r\n\r\n", `username="admin" password="admin"`},
		{"json", nil, "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 38\r\n\r\n{\"username\":\"admin\",\"password\":\"test\"}", `username="admin" password="test"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := &output.ResultEvent{TemplateID: "example-default-login", Metadata: tc.metadata, Request: tc.request, ExtractedResults: []string{"version=1.0"}}
			got := toFinding(ev).Detail
			if !strings.Contains(got, tc.want) || !strings.Contains(got, "version=1.0") || strings.Contains(got, "do not print") {
				t.Fatalf("detail = %q; want %q and extractor", got, tc.want)
			}
		})
	}
}

func TestNonLoginFindingDoesNotLabelPayloadAsCredential(t *testing.T) {
	ev := &output.ResultEvent{TemplateID: "example-sqli", Metadata: map[string]interface{}{"username": "injection", "password": "payload"}}
	if got := toFinding(ev).Detail; got != "" {
		t.Fatalf("attack payload mislabeled as credential: %q", got)
	}
	ev.Info = model.Info{Tags: stringslice.StringSlice{Value: []string{"default-login"}}}
	if got := toFinding(ev).Detail; !strings.Contains(got, `username="injection" password="payload"`) {
		t.Fatalf("login tag ignored: %q", got)
	}
}
