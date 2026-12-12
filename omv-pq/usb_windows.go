package main

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
	"unsafe"
)

// DeviceInterfaceGUIDs comes from the WebCCID function subset in the
// Microsoft OS 2.0 descriptor of the ESP32-S3, not the disk or CCID interface.
var webGUID = windows.GUID{Data1: 0x975f44d9, Data2: 0x0d08, Data3: 0x43fd, Data4: [8]byte{0x8b, 0x3e, 0x12, 0x7c, 0xa8, 0xaf, 0xff, 0x9d}}
var (
	cfg            = windows.NewLazySystemDLL("cfgmgr32.dll")
	listSize       = cfg.NewProc("CM_Get_Device_Interface_List_SizeW")
	listItems      = cfg.NewProc("CM_Get_Device_Interface_ListW")
	winusb         = windows.NewLazySystemDLL("winusb.dll")
	initialize     = winusb.NewProc("WinUsb_Initialize")
	freeInterface  = winusb.NewProc("WinUsb_Free")
	queryInterface = winusb.NewProc("WinUsb_QueryInterfaceSettings")
	queryPipe      = winusb.NewProc("WinUsb_QueryPipe")
	setPolicy      = winusb.NewProc("WinUsb_SetPipePolicy")
	readPipe       = winusb.NewProc("WinUsb_ReadPipe")
	writePipe      = winusb.NewProc("WinUsb_WritePipe")
)

func devices() []string {
	var n uint32
	rc, _, _ := listSize.Call(uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&webGUID)), 0, 0)
	if rc != 0 || n < 2 || n > 1<<20 {
		return nil
	}
	data := make([]uint16, n)
	rc, _, _ = listItems.Call(uintptr(unsafe.Pointer(&webGUID)), 0, uintptr(unsafe.Pointer(&data[0])), uintptr(n), 0)
	if rc != 0 {
		return nil
	}
	var paths []string
	start := 0
	for i, v := range data {
		if v != 0 {
			continue
		}
		if i == start {
			break
		}
		s := windows.UTF16ToString(data[start:i])
		if omvPath(s) {
			paths = append(paths, s)
		}
		start = i + 1
	}
	return paths
}
func deviceConnected() bool { return len(devices()) == 1 }

type windowsUSB struct {
	file   windows.Handle
	handle uintptr
	endpoints
}
type pipeInfo struct {
	kind      uint32
	id        byte
	maxPacket uint16
	interval  byte
}

var _ [12]byte = [unsafe.Sizeof(pipeInfo{})]byte{}

func openBoard() (transport, error) {
	paths := devices()
	if len(paths) != 1 {
		return nil, errors.New("Подключите одну плату Oh My Vault по USB. Проверьте интерфейс WebCCID (WinUSB) в диспетчере устройств.")
	}
	if err := winusb.Load(); err != nil {
		return nil, errors.New("Не удалось загрузить WinUSB.")
	}
	p, err := windows.UTF16PtrFromString(paths[0])
	if err != nil {
		return nil, err
	}
	f, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, errDeviceAccess
		}
		return nil, fmt.Errorf("Не удалось открыть WebCCID (%w)", err)
	}
	c := &windowsUSB{file: f}
	ok, _, e := initialize.Call(uintptr(f), uintptr(unsafe.Pointer(&c.handle)))
	if byte(ok) == 0 {
		windows.CloseHandle(f)
		return nil, fmt.Errorf("WinUSB %w", e)
	}
	var desc [9]byte
	ok, _, _ = queryInterface.Call(c.handle, 0, uintptr(unsafe.Pointer(&desc[0])))
	if byte(ok) == 0 || desc[5] != 0xff || desc[4] != 2 {
		c.close()
		return nil, errors.New("Не найден интерфейс WebCCID.")
	}
	for i := uintptr(0); i < 2; i++ {
		var pipe pipeInfo
		ok, _, e = queryPipe.Call(c.handle, 0, i, uintptr(unsafe.Pointer(&pipe)))
		if byte(ok) == 0 {
			c.close()
			return nil, fmt.Errorf("WinUSB %w", e)
		}
		c.add(pipe.id, byte(pipe.kind), pipe.maxPacket)
	}
	if !c.valid() {
		c.close()
		return nil, errors.New("Неподдерживаемые каналы WebCCID.")
	}
	return c, nil
}
func (c *windowsUSB) close() {
	freeInterface.Call(c.handle)
	windows.CloseHandle(c.file)
}
func (c *windowsUSB) bulk(read bool, buf []byte, ms int) (int, error) {
	ep, proc := c.out, writePipe
	if read {
		ep, proc = c.in, readPipe
	}
	timeout := uint32(ms)
	const pipeTransferTimeout = 3
	ok, _, e := setPolicy.Call(c.handle, uintptr(ep), pipeTransferTimeout, 4, uintptr(unsafe.Pointer(&timeout)))
	if byte(ok) == 0 {
		return 0, fmt.Errorf("WinUSB %w", e)
	}
	var transferred uint32
	ok, _, e = proc.Call(c.handle, uintptr(ep), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&transferred)), 0)
	if byte(ok) == 0 {
		return 0, fmt.Errorf("WinUSB %w", e)
	}
	return int(transferred), nil
}
