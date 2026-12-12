package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

type dummyUSB struct {
	t       *testing.T
	pending []byte
	seq     int
	status  []byte
}

func (c *dummyUSB) close() {}
func (c *dummyUSB) bulk(in bool, b []byte, ms int) (int, error) {
	if ms <= 0 {
		c.t.Fatal("no timeout")
	}
	if in {
		if len(c.pending) == 0 {
			c.t.Fatal("extra read")
		}
		n := copy(b, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	if len(b) < 10 || int(b[6]) != c.seq || len(b) != 10+int(binary.LittleEndian.Uint32(b[1:])) {
		c.t.Fatal("CCID framing")
	}
	data := b[10:]
	var reply []byte
	switch c.seq {
	case 0:
		if b[0] != 0x62 || len(data) != 0 {
			c.t.Fatal("power on")
		}
		reply = []byte{0x3b, 0}
	case 1:
		if b[0] != 0x6f || !bytes.Equal(data, []byte{0, 0xa4, 4, 0, 6, 0xd2, 0x76, 0, 1, 0x24, 1, 0}) {
			c.t.Fatal("select")
		}
		reply = []byte{0x90, 0}
	case 2:
		if b[0] != 0x6f || !bytes.Equal(data[:7], []byte{0x80, 0xf3, 3, 0x82, 0, 4, 0xb1}) || len(data) != 1210 || !bytes.Equal(data[7:1208], bytes.Repeat([]byte{7}, 1201)) || !bytes.Equal(data[1208:], []byte{0, 32}) {
			c.t.Fatal("unwrap")
		}
		if c.status != nil {
			reply = c.status
		} else {
			reply = append(bytes.Repeat([]byte{3}, 32), 0x90, 0)
		}
	default:
		c.t.Fatal("unexpected APDU")
	}
	c.pending = append([]byte{0x80, byte(len(reply)), 0, 0, 0, 0, byte(c.seq), 0, 0, 0}, reply...)
	c.seq++
	return len(b), nil
}
func TestUSBProtocol(t *testing.T) {
	c := &dummyUSB{t: t}
	wrap := bytes.Repeat([]byte{7}, 1201)
	k, e := cardCommand(c, 3, wrap)
	if e != nil || !bytes.Equal(k, bytes.Repeat([]byte{3}, 32)) || c.seq != 3 {
		t.Fatal(e)
	}
	c = &dummyUSB{t: t, status: []byte{0x63, 0xc2}}
	if _, e = cardCommand(c, 3, wrap); e == nil || c.seq != 3 {
		t.Fatal("failed PIN")
	}
	if _, e = cardCommand(c, 3, wrap[:10]); e == nil || c.seq != 3 {
		t.Fatal("invalid length")
	}
}
func TestUSBDescriptors(t *testing.T) {
	device := []byte{18, 1, 0x10, 2, 0, 0, 0, 64, 0x8a, 0x2e, 0xff, 0x10, 0, 1, 1, 2, 3, 1}
	config := []byte{9, 2, 0, 0, 3, 1, 0, 0x80, 250, 9, 4, 0, 0, 2, 11, 0, 0, 0, 7, 5, 1, 2, 64, 0, 0, 7, 5, 0x81, 2, 64, 0, 0,
		9, 4, 1, 0, 2, 255, 0, 0, 0, 4, 0x21, 0, 0, 7, 5, 3, 2, 64, 0, 0, 7, 5, 0x83, 2, 64, 0, 0,
		9, 4, 2, 0, 2, 8, 6, 80, 0, 7, 5, 4, 2, 64, 0, 0, 7, 5, 0x84, 2, 64, 0, 0}
	d := append(device, config...)
	if ep, ok := usbLayout(d); !ok || ep.num != 1 || ep.in != 0x83 || ep.out != 3 {
		t.Fatal(ep)
	}
	for _, i := range []int{8, 10, 18, 18 + 32 + 5, 18 + 32 + 13 + 4} {
		orig := d[i]
		d[i] = 0
		if _, ok := usbLayout(d); ok {
			t.Fatal(i)
		}
		d[i] = orig
	}
	if !omvPath(`\\?\USB#VID_2E8A&PID_10FF&MI_01#7&test`) || omvPath(`\\?\usb#vid_2e8a&pid_10ff&mi_00#other`) {
		t.Fatal("wrong WinUSB interface")
	}
}
