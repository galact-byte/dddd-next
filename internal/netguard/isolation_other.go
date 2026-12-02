//go:build !windows

package netguard

import "errors"

func VerifyIsolation() error {
	return errors.New("kernel isolation currently requires Windows Sandboxie")
}
