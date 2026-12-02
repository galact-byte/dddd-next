package nuclei

import (
	"context"
	"strings"
	"testing"
)

func TestControlledOobCannotUseDefaultDirectClient(t *testing.T) {
	t.Setenv("TANDEMSEC_SCAN_GATE", "127.0.0.1:1")
	t.Setenv("TANDEMSEC_SCAN_TOKEN", "token")
	t.Setenv("TANDEMSEC_OOB_GATE", "")
	t.Setenv("TANDEMSEC_OOB_TOKEN", "")
	t.Setenv("TANDEMSEC_OOB_SERVER", "")
	options := DefaultOptions()
	options.TemplatesDir = t.TempDir()
	options.NoInteractsh = false
	scanner, err := New(context.Background(), options)
	if scanner != nil {
		scanner.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "OOB gate") {
		t.Fatalf("missing OOB gate must fail closed: scanner=%v error=%v", scanner, err)
	}
	options.NoInteractsh = true
	scanner, err = New(context.Background(), options)
	if err != nil {
		t.Fatalf("disabled OOB should not require a gate: %v", err)
	}
	defer scanner.Close()
	if scanner.engine.Options().Headless || scanner.engine.Options().EnableCodeTemplates {
		t.Fatal("controlled scanner enabled headless or code templates without verified platform isolation")
	}
}
