package main

/*
#cgo pkg-config: libusb-1.0
#include <libusb.h>
#include <stdio.h>
#include <stdlib.h>
typedef struct {
 libusb_context *ctx;
 libusb_device_handle *h;
 int num;
 unsigned char in, out;
} card;

static void shutdown_card(card *c) {
 if (c->h) {
   if (c->num>=0) libusb_release_interface(c->h,c->num);
   libusb_close(c->h);
 }
 if(c->ctx) libusb_exit(c->ctx);
}
static int connect_card(card *c) {
 c->num=-1;
 int rc=libusb_init(&c->ctx);
 if(rc<0) return rc;
 libusb_device **list;
 ssize_t n=libusb_get_device_list(c->ctx,&list);
 if(n<0) return (int)n;
 int count=0, num=-1;
 libusb_device *target=NULL;
 for(ssize_t i=0;i<n;i++){
   struct libusb_device_descriptor d;
   if(libusb_get_device_descriptor(list[i],&d) || d.idVendor!=0x2e8a || d.idProduct!=0x10ff) continue;
   struct libusb_config_descriptor *cfg;
   if(libusb_get_active_config_descriptor(list[i],&cfg)) continue;
   for(int j=0;j<cfg->bNumInterfaces;j++){
     const struct libusb_interface *it=&cfg->interface[j];
     if(!it->num_altsetting) continue;
     const struct libusb_interface_descriptor *a=it->altsetting;
     if(a->bInterfaceClass!=255 || a->bNumEndpoints!=2) continue;
     unsigned char in=0,out=0;
     for(int k=0;k<2;k++){
       const struct libusb_endpoint_descriptor *e=&a->endpoint[k];
       if((e->bmAttributes&3)!=2 || e->wMaxPacketSize!=64) continue;
       if(e->bEndpointAddress&128) in=e->bEndpointAddress; else out=e->bEndpointAddress;
     }
     if(in && out){count++; target=list[i];num=a->bInterfaceNumber;c->in=in;c->out=out;}
   }
   libusb_free_config_descriptor(cfg);
 }
 rc=count==1 ? libusb_open(target,&c->h) : LIBUSB_ERROR_NOT_FOUND;
 libusb_free_device_list(list,1);
 if(rc) return rc;
 rc=libusb_claim_interface(c->h,num);
 if(!rc) c->num=num;
 return rc;
}
*/
import "C"
import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
	"unsafe"
)

func publish(from, to string) error {
	a, b := C.CString(from), C.CString(to)
	defer C.free(unsafe.Pointer(a))
	defer C.free(unsafe.Pointer(b))
	if rc, err := C.renamex_np(a, b, C.RENAME_EXCL); rc != 0 {
		return err
	}
	return nil
}
func ioUSB(c *C.card, ep C.uchar, buf []byte, timeout int) (int, error) {
	var n C.int
	rc := C.libusb_bulk_transfer(c.h, ep, (*C.uchar)(&buf[0]), C.int(len(buf)), &n, C.uint(timeout))
	if rc != 0 {
		return 0, fmt.Errorf("USB %s", C.GoString(C.libusb_error_name(rc)))
	}
	return int(n), nil
}
func transfer(c *C.card, seq, kind byte, data []byte) ([]byte, error) {
	packet := make([]byte, 10, len(data)+10)
	packet[0], packet[6] = kind, seq
	binary.LittleEndian.PutUint32(packet[1:], uint32(len(data)))
	packet = append(packet, data...)
	n, err := ioUSB(c, c.out, packet, 2500)
	if err != nil {
		return nil, err
	}
	if n != len(packet) {
		return nil, errors.New("неполная запись USB")
	}
	deadline := time.Now().Add(85 * time.Second)
	buf := make([]byte, 2112)
	defer clear(buf)
	for time.Now().Before(deadline) {
		n, err = ioUSB(c, c.in, buf[:64], max(1, int(time.Until(deadline).Milliseconds())))
		if err != nil {
			return nil, err
		}
		if n < 10 || buf[0] != 0x80 || buf[5] != 0 || buf[6] != seq {
			return nil, errors.New("неверный заголовок CCID")
		}
		need := 10 + int(binary.LittleEndian.Uint32(buf[1:5]))
		if need > 2058 {
			return nil, errors.New("ответ CCID слишком длинный")
		}
		for n < need {
			m, e := ioUSB(c, c.in, buf[n:n+64], 2000)
			if e != nil {
				return nil, e
			}
			if m == 0 {
				return nil, errors.New("неполный ответ CCID")
			}
			n += m
		}
		if n != need || buf[7]&0x40 != 0 {
			return nil, errors.New("ошибка CCID")
		}
		if buf[7]&0x80 != 0 {
			continue
		}
		return append([]byte(nil), buf[10:n]...), nil
	}
	return nil, errors.New("истекло время ожидания платы")
}
func board(op byte, wrap []byte) ([]byte, error) {
	var c C.card
	defer C.shutdown_card(&c)
	if rc := C.connect_card(&c); rc != 0 {
		return nil, fmt.Errorf("нужна одна доступная плата OMV WebCCID (%s)", C.GoString(C.libusb_error_name(rc)))
	}
	if _, err := transfer(&c, 0, 0x62, nil); err != nil {
		return nil, err
	}
	seq := byte(0)
	exchange := func(cmd []byte) ([]byte, error) {
		seq++
		r, err := transfer(&c, seq, 0x6f, cmd)
		if err != nil {
			return nil, err
		}
		if len(r) < 2 {
			return nil, errors.New("нет статуса APDU")
		}
		sw := binary.BigEndian.Uint16(r[len(r)-2:])
		if sw != 0x9000 {
			clear(r)
			switch sw {
			case 0x6986:
				return nil, errors.New("ключ уже создан, используй public")
			case 0x6d00:
				return nil, errors.New("прошивка не поддерживает OMV PQ")
			case 0x6a88:
				return nil, errors.New("нет ключа OMV PQ или P-256")
			case 0x6985:
				return nil, errors.New("операция отменена или недоступна")
			}
			return nil, fmt.Errorf("плата вернула %04X", sw)
		}
		return r[:len(r)-2], nil
	}
	if _, err := exchange([]byte{0, 0xa4, 4, 0, 6, 0xd2, 0x76, 0, 1, 0x24, 1, 0}); err != nil {
		return nil, err
	}
	cmd := []byte{0x80, 0xf3, op, 0x82, 0}
	if op == 1 {
		cmd[3] = 0x83
	}
	need := pkSize
	if op == 3 {
		need = 32
		cmd = append(binary.BigEndian.AppendUint16(cmd, wrapSize), wrap...)
	}
	r, err := exchange(binary.BigEndian.AppendUint16(cmd, uint16(need)))
	if err != nil {
		return nil, err
	}
	if len(r) != need {
		clear(r)
		return nil, errors.New("неверная длина ответа платы")
	}
	return r, nil
}
