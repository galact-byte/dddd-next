package gopocs

import (
	"context"
	"errors"
	"net"
	"strconv"
	"time"

	smb2 "github.com/projectdiscovery/go-smb2"
)

type smbCracker struct{}

func (smbCracker) Service() string { return "smb" }

func (smbCracker) Try(ctx context.Context, host string, port int, cred Credential, timeout time.Duration) (bool, error) {
	conn, err := dialNative(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	d := &smb2.Dialer{Initiator: &smb2.NTLMInitiator{User: cred.User, Password: cred.Pass}}
	ctx2, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	s, err := d.DialContext(ctx2, conn)
	if err != nil {
		if isSMBAuthFailure(err) {
			return false, nil
		}
		return false, err
	}
	_ = s.Logoff()
	return true, nil
}

// Match NTSTATUS rather than Error(), which contains prose, not status names.
// Account lockout and protocol/transport failures must stop further attempts.
func isSMBAuthFailure(err error) bool {
	var response *smb2.ResponseError
	if !errors.As(err, &response) {
		return false
	}
	switch response.Code {
	case 0xC000006D, // STATUS_LOGON_FAILURE
		0xC000006A, // STATUS_WRONG_PASSWORD
		0xC0000064, // STATUS_NO_SUCH_USER
		0xC0000022, // STATUS_ACCESS_DENIED
		0xC0000072, // STATUS_ACCOUNT_DISABLED
		0xC0000071: // STATUS_PASSWORD_EXPIRED
		return true
	default:
		return false
	}
}
