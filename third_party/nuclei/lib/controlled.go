package nuclei

import (
	"context"
	"net"

	"github.com/projectdiscovery/utils/errkit"
)

// WithControlledDialer installs a trusted embedding transport before SDK initialization.
// Templates cannot change this callback. A failed callback never falls back to a direct dial.
func WithControlledDialer(dial func(context.Context, string, string) (net.Conn, error)) NucleiSDKOptions {
	return func(e *NucleiEngine) error {
		if dial == nil {
			return errkit.New("controlled dialer must not be nil")
		}
		e.opts.ControlledDialContext = dial
		return nil
	}
}
