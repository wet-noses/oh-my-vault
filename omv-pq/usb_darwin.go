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
	"fmt"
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

type macUSB struct{ c C.card }

func openBoard() (transport, error) {
	m := new(macUSB)
	if rc := C.connect_card(&m.c); rc != 0 {
		m.close()
		return nil, fmt.Errorf("нужна одна доступная плата OMV WebCCID (%s)", C.GoString(C.libusb_error_name(rc)))
	}
	return m, nil
}
func (m *macUSB) close() { C.shutdown_card(&m.c) }
func (m *macUSB) bulk(read bool, buf []byte, ms int) (int, error) {
	ep := m.c.out
	if read {
		ep = m.c.in
	}
	return ioUSB(&m.c, ep, buf, ms)
}
