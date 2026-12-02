package netguard

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// VerifyIsolation checks the kernel process identity and live WFP state. The
// environment is only an expected identity, never proof of confinement.
func VerifyIsolation() error {
	name := os.Getenv("TANDEMSEC_ISOLATION_BOX")
	if len(name) != 23 || !strings.HasPrefix(name, "Tandem_") {
		return fmt.Errorf("dedicated sandbox identity missing")
	}
	for _, c := range name[7:] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return fmt.Errorf("invalid dedicated sandbox identity")
		}
	}
	path, err := windows.UTF16PtrFromString(`\\?\GLOBALROOT\Device\SandboxieDriverApi`)
	if err != nil {
		return err
	}
	handle, err := windows.CreateFile(path, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return fmt.Errorf("open isolation driver: %w", err)
	}
	defer windows.CloseHandle(handle)
	if runtime.GOARCH != "amd64" {
		return fmt.Errorf("kernel isolation currently requires Windows amd64")
	}
	// Pin all indirect driver buffers explicitly: integer arguments alone are
	// invisible to the GC and must not refer to movable Go stack storage.
	storage := new(struct {
		name       [34]uint16
		descriptor struct {
			length, maximum uint16
			padding         uint32
			buffer          *uint16
		}
		flags uint32
	})
	storage.descriptor.maximum = 68
	storage.descriptor.buffer = &storage.name[0]
	var pinned runtime.Pinner
	pinned.Pin(storage)
	defer pinned.Unpin()
	request := func(args [8]uint64) error {
		var returned uint32
		err := windows.DeviceIoControl(handle, 0x222007, (*byte)(unsafe.Pointer(&args[0])), 64, nil, 0, &returned, nil)
		runtime.KeepAlive(args)
		return err
	}
	if err := request([8]uint64{0x12340007, uint64(os.Getpid()), uint64(uintptr(unsafe.Pointer(&storage.descriptor)))}); err != nil {
		return fmt.Errorf("query kernel process identity: %w", err)
	}
	length := storage.descriptor.length
	if length == 0 || length > 68 || length%2 != 0 || windows.UTF16ToString(storage.name[:length/2]) != name {
		return fmt.Errorf("kernel sandbox identity mismatch")
	}
	if err := request([8]uint64{0x12340044, 0, uint64(uintptr(unsafe.Pointer(&storage.flags))), 4}); err != nil {
		return fmt.Errorf("query kernel WFP state: %w", err)
	}
	if storage.flags&1 == 0 {
		return fmt.Errorf("kernel WFP filtering is not enabled")
	}
	return nil
}
