package main

import (
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unsafe"
)

type usbDevice struct {
	path string
	endpoints
}

func devices() []usbDevice {
	var found []usbDevice
	dirs, _ := filepath.Glob("/sys/bus/usb/devices/*")
	for _, dir := range dirs {
		if strings.Contains(filepath.Base(dir), ":") {
			continue
		}
		attr := func(name string) string {
			b, _ := os.ReadFile(filepath.Join(dir, name))
			return strings.TrimSpace(string(b))
		}
		if attr("idVendor") != "2e8a" || attr("idProduct") != "10ff" {
			continue
		}
		bus, _ := strconv.Atoi(attr("busnum"))
		dev, _ := strconv.Atoi(attr("devnum"))
		data, e := os.ReadFile(filepath.Join(dir, "descriptors"))
		if e != nil || bus < 1 || dev < 1 {
			continue
		}
		if ep, ok := usbLayout(data); ok {
			found = append(found, usbDevice{fmt.Sprintf("/dev/bus/usb/%03d/%03d", bus, dev), ep})
		}
	}
	return found
}
func deviceConnected() bool { return len(devices()) == 1 }

type linuxUSB struct {
	fd int
	endpoints
}

const (
	// Linux UAPI usbdevice_fs.h, _IOR('U',15/16,unsigned int)
	claimUSB   = 0x8004550f
	releaseUSB = 0x80045510
	bulkUSB    = 0xc0185502 // _IOWR('U',2,struct usbdevfs_bulktransfer), 64 bit
)

type bulkRequest struct {
	ep, length, timeout uint32
	data                *byte
}

var _ [24]byte = [unsafe.Sizeof(bulkRequest{})]byte{}

func openBoard() (transport, error) {
	list := devices()
	if len(list) != 1 {
		return nil, errors.New("Подключите одну плату Oh My Vault через USB.")
	}
	d := list[0]
	fd, err := unix.Open(d.path, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
		return nil, errDeviceAccess
	}
	if err != nil {
		return nil, err
	}
	// Re-check the VID/PID on the open fd before claiming the interface.
	var desc [18]byte
	n, err := unix.Read(fd, desc[:])
	if err != nil || n != 18 || desc[8] != 0x8a || desc[9] != 0x2e || desc[10] != 0xff || desc[11] != 0x10 {
		unix.Close(fd)
		return nil, errors.New("Плата недоступна. Подключите её заново.")
	}
	if err = unix.IoctlSetPointerInt(fd, claimUSB, int(d.num)); err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return nil, errDeviceAccess
		}
		return nil, fmt.Errorf("Интерфейс WebCCID недоступен (%w)", err)
	}
	return &linuxUSB{fd, d.endpoints}, nil
}
func (c *linuxUSB) close() {
	unix.IoctlSetPointerInt(c.fd, releaseUSB, int(c.num))
	unix.Close(c.fd)
}
func (c *linuxUSB) bulk(read bool, buf []byte, ms int) (int, error) {
	ep := c.out
	if read {
		ep = c.in
	}
	req := bulkRequest{uint32(ep), uint32(len(buf)), uint32(ms), &buf[0]}
	n, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(c.fd), bulkUSB, uintptr(unsafe.Pointer(&req)))
	runtime.KeepAlive(buf)
	if e != 0 {
		return 0, fmt.Errorf("USB %w", e)
	}
	return int(n), nil
}
