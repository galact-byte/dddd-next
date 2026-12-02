package nuclei

import (
	"context"
	"strings"
	"testing"
)

func TestControlledTemplatesRejectForgedIsolationClaim(t *testing.T) {
	t.Setenv("TANDEMSEC_SCAN_GATE", "127.0.0.1:1")
	t.Setenv("TANDEMSEC_SCAN_TOKEN", strings.Repeat("x", 64))
	t.Setenv("TANDEMSEC_ISOLATION_BOX", "Tandem_1234567890abcdef")
	for _, code := range []bool{false, true} {
		o := DefaultOptions()
		o.TemplatesDir = t.TempDir()
		o.Headless, o.Code = !code, code
		scanner, err := New(context.Background(), o)
		if scanner != nil {
			scanner.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "kernel isolation") {
			t.Fatalf("forged claim: scanner=%v error=%v", scanner != nil, err)
		}
	}
}
