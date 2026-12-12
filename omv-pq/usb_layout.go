package main

import (
	"encoding/binary"
	"strings"
)

type endpoints struct{ num, in, out byte }

func (e *endpoints) add(pipe byte, kind byte, packet uint16) {
	if kind&3 != 2 || packet != 64 || pipe&0x0f == 0 || pipe&0x70 != 0 {
		return
	}
	if pipe&0x80 != 0 {
		e.in = pipe
	} else {
		e.out = pipe
	}
}
func (e endpoints) valid() bool { return e.in != 0 && e.out != 0 }

// Parse device + configuration descriptors, never select MSC or standard CCID.
func usbLayout(data []byte) (endpoints, bool) {
	var found, cur endpoints
	if len(data) < 18 || data[0] != 18 || data[1] != 1 || binary.LittleEndian.Uint16(data[8:]) != 0x2e8a || binary.LittleEndian.Uint16(data[10:]) != 0x10ff {
		return found, false
	}
	active := false
	for len(data) > 0 {
		n := int(data[0])
		if n < 2 || n > len(data) {
			return endpoints{}, false
		}
		d := data[:n]
		data = data[n:]
		switch d[1] {
		case 2:
			active = false
		case 4:
			active = n >= 9 && d[3] == 0 && d[4] == 2 && d[5] == 255
			if active {
				cur = endpoints{num: d[2]}
			}
		case 5:
			if active && n >= 7 {
				cur.add(d[2], d[3], binary.LittleEndian.Uint16(d[4:]))
				if cur.valid() {
					if found.valid() {
						return endpoints{}, false
					}
					found = cur
					active = false
				}
			}
		}
	}
	return found, found.valid()
}
func omvPath(s string) bool {
	path := strings.ToLower(s)
	return strings.HasPrefix(path, `\\?\usb#vid_2e8a&pid_10ff&mi_01#`)
}
