package engine

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"io"
	"net"
	"strings"
	"testing"
)

func TestPipeCDPFraming(t *testing.T) {
	var out bytes.Buffer
	pipe := &pipeCDP{reader: bufio.NewReader(strings.NewReader("{\"id\":1}\x00{\"id\":2}\x00")), writer: &out}
	for _, want := range []string{`{"id":1}`, `{"id":2}`} {
		got, err := pipe.Read()
		if err != nil || string(got) != want {
			t.Fatalf("frame = %q, %v", got, err)
		}
	}
	if err := pipe.Send([]byte(`{"id":3}`)); err != nil {
		t.Fatal(err)
	}
	if out.String() != "{\"id\":3}\x00" {
		t.Fatal(out.String())
	}
	if err := pipe.Send([]byte("invalid\x00frame")); err == nil {
		t.Fatal("accepted embedded delimiter")
	}
}

func TestControlledBrowserRejectsExternalCDP(t *testing.T) {
	_, err := New(&types.Options{CDPEndpoint: "not-a-url", ControlledDialContext: func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("unexpected network call")
		return nil, io.EOF
	}})
	if err == nil || !strings.Contains(err.Error(), "external CDP is not permitted") {
		t.Fatalf("external CDP rejection = %v", err)
	}
}

func TestPipeCDPRejectsTruncatedMessage(t *testing.T) {
	pipe := &pipeCDP{reader: bufio.NewReader(strings.NewReader(`{"id":1}`)), writer: io.Discard}
	if _, err := pipe.Read(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncation = %v", err)
	}
}
