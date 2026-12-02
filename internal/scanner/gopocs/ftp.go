package gopocs

import (
	"context"
	"net"
	"strconv"
	"time"

	"dddd-next/internal/netguard"

	"github.com/jlaffaye/ftp"
)

type ftpCracker struct{}

func (ftpCracker) Service() string { return "ftp" }

func (ftpCracker) Try(ctx context.Context, host string, port int, cred Credential, timeout time.Duration) (bool, error) {
	opts := []ftp.DialOption{ftp.DialWithTimeout(timeout)}
	if netguard.Enabled() {
		opts = append(opts, ftp.DialWithDialFunc(func(network, address string) (net.Conn, error) {
			return dialNative(ctx, network, address, timeout)
		}))
	}
	conn, err := ftp.Dial(net.JoinHostPort(host, strconv.Itoa(port)), opts...)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Quit() }()

	if err := conn.Login(cred.User, cred.Pass); err != nil {
		return false, nil // login rejected = wrong credentials
	}
	return true, nil
}
