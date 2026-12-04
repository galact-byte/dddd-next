package gopocs

import (
	"context"
	"net"
	"strconv"
	"time"

	"dddd-next/internal/types"

	"github.com/jlaffaye/ftp"
)

type ftpCracker struct{}

func (ftpCracker) Service() string { return "ftp" }

func (ftpCracker) Try(ctx context.Context, host string, port int, cred Credential, timeout time.Duration) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	raw, err := dialNative(ctx, "tcp", addr, timeout)
	if err != nil {
		return false, err
	}
	defer raw.Close()
	deadline, _ := ctx.Deadline()
	_ = raw.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	// The library's DialWithTimeout only bounds dialing, not banner/login reads.
	conn, err := ftp.Dial(addr, ftp.DialWithNetConn(raw))
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Quit() }()

	if err := conn.Login(cred.User, cred.Pass); err != nil {
		return false, nil // login rejected = wrong credentials
	}
	return true, nil
}

func probeFTP(ctx context.Context, host string, port int, timeout time.Duration) (*types.Finding, error) {
	ok, err := (ftpCracker{}).Try(ctx, host, port, Credential{User: "anonymous", Pass: "anonymous@"}, timeout)
	if err != nil || !ok {
		return nil, err
	}
	f := ftpAnonymousFinding(host, port)
	return &f, nil
}

func ftpAnonymousFinding(host string, port int) types.Finding {
	return types.Finding{
		ID: "ftp-anonymous", Name: "FTP Anonymous Login",
		Severity:    types.SeverityLow,
		Target:      net.JoinHostPort(host, strconv.Itoa(port)),
		Description: "FTP accepts anonymous login; file permissions were not tested",
		Detail:      `匿名登录 username="anonymous"`,
		Tags:        []string{"ftp", "anonymous", "unauthorized"}, DiscoveredAt: time.Now(),
	}
}
