//go:build !windows

package updater

import "os"

func removeExecutable(path string) error {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
