package nuclei

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	kclient "github.com/jcmturner/gokrb5/v8/client"
	kconfig "github.com/jcmturner/gokrb5/v8/config"
)

func TestKerberosSRVLookupUsesControlledDialer(t *testing.T) {
	var uncontrolled, controlled atomic.Int32
	original := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		uncontrolled.Add(1)
		return nil, errors.New("unexpected uncontrolled resolver")
	}}
	defer func() { net.DefaultResolver = original }()
	cfg := kconfig.New()
	cfg.LibDefaults.DefaultRealm = "TEST.INVALID"
	cfg.LibDefaults.DNSLookupKDC = true
	cfg.LibDefaults.UDPPreferenceLimit = 1
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client := kclient.NewWithPassword("probe", "TEST.INVALID", "test-password", cfg, kclient.WithDialContext(ctx, func(context.Context, string, string) (net.Conn, error) {
		controlled.Add(1)
		return nil, errors.New("controlled gateway refusal")
	}))
	defer client.Destroy()
	_, _, err := client.GetServiceTicket("svc/host")
	if err == nil {
		t.Error("denied Kerberos discovery returned success")
	}
	if uncontrolled.Load() != 0 {
		t.Errorf("Kerberos used uncontrolled DNS %d times", uncontrolled.Load())
	}
	if controlled.Load() == 0 {
		t.Error("Kerberos discovery did not reach controlled DNS dialer")
	}
}
