package nuclei

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	updateutils "github.com/projectdiscovery/utils/update"
)

type startupUpdateTransport struct{ calls atomic.Int32 }

func (transport *startupUpdateTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	transport.calls.Add(1)
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"tools":[],"ignore-hash":""}`)), Request: request}, nil
}

func TestControlledStartupSkipsUpdateRequests(t *testing.T) {
	mode := os.Getenv("NUCLEI_STARTUP_UPDATE_TEST")
	if mode == "" {
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"disabled", "controlled"} {
			t.Run(mode, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				configDir := t.TempDir()
				if err := os.WriteFile(filepath.Join(configDir, ".nuclei-ignore"), []byte("tags: []\nfiles: []\n"), 0600); err != nil {
					t.Fatal(err)
				}
				child := exec.CommandContext(ctx, binary, "-test.run=^TestControlledStartupSkipsUpdateRequests$", "-test.count=1", "-test.v")
				child.Env = append(os.Environ(), "NUCLEI_STARTUP_UPDATE_TEST="+mode, "NUCLEI_CONFIG_DIR="+configDir)
				if output, err := child.CombinedOutput(); err != nil {
					t.Fatalf("isolated %s initialization: %v\n%s", mode, err, output)
				} else {
					t.Logf("%s", output)
				}
			})
		}
		return
	}
	transport := &startupUpdateTransport{}
	previous := updateutils.DefaultHttpClient.Transport
	updateutils.DefaultHttpClient.Transport = transport
	defer func() { updateutils.DefaultHttpClient.Transport = previous }()
	DefaultConfig.SetTemplatesDir(t.TempDir())
	options := []NucleiSDKOptions{func(engine *NucleiEngine) error {
		engine.Options().NoInteractsh = true
		return nil
	}}
	if mode == "disabled" {
		options = append(options, DisableUpdateCheck())
	} else {
		if !DefaultConfig.CanCheckForUpdates() {
			t.Fatal("controlled-mode fixture must leave the global update check enabled")
		}
		options = append(options, WithControlledDialer(func(context.Context, string, string) (net.Conn, error) {
			return nil, fmt.Errorf("test execution denies network")
		}))
	}
	engine, err := NewNucleiEngineCtx(context.Background(), options...)
	if err != nil {
		t.Fatal(err)
	}
	engine.Close()
	if calls := transport.calls.Load(); calls != 0 {
		t.Fatalf("%s initialization issued %d startup update requests, want zero", mode, calls)
	}
}
