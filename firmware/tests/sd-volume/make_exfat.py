"""Small self-contained exFAT with a contiguous file and nonzero free space."""
from pathlib import Path
import struct
import sys
import zlib
from make_gpt import image

def checksum(data, bits=32, skip=()):
    mask = (1 << bits) - 1
    s = 0
    for i, v in enumerate(data):
        if i not in skip:
            s = ((s >> 1) + ((s & 1) << (bits - 1)) + v) & mask
    return s

def create(gpt):
    n, base, spc, clusters = 1024, 64, 8, 96
    size = 32 + clusters*spc
    raw = image(n,base+size-1) if gpt else bytearray(n*512)
    def put(pos, fmt, *values):
        struct.pack_into('<'+fmt,raw,pos,*values)
    if gpt:
        for i in [2,n-33]:
            put(i*512,'16s',bytes.fromhex('28732ac11ff8d211ba4b00a0c93ec93b'))
            put(i*512+128,'16s',bytes.fromhex('a2a0d0ebe5b9334487c068b6b72699c7'))
        for i in [1,n-1]:
            put(i*512+88,'I',zlib.crc32(raw[1024:34*512]))
            put(i*512+16,'I',0)
            put(i*512+16,'I',zlib.crc32(raw[i*512:i*512+92]))
    else:
        put(446,'B3xB3xII',0,7,base,size)
        put(510,'H',0xaa55)
    off = base*512
    raw[off:off+size*512]=bytes(size*512)
    put(off,'3s8s',b'\xeb\x76\x90',b'EXFAT   ')
    put(off+64,'QQIIIIIIHHBBBBB',base,size,24,1,32,clusters,4,0x1234,256,0,9,3,1,128,5)
    for i in range(9):
        put(off+i*512+510,'H',0xaa55)
    v=checksum(raw[off:off+11*512],skip=(106,107,112))
    put(off+11*512,'128I',*([v]*128))
    raw[off+12*512:off+24*512]=raw[off:off+12*512]
    put(off+24*512,'5I',0xfffffff8,*([0xffffffff]*4))
    heap=off+32*512
    put(heap,'H',0x607)  # bitmap, upcase, root, and file clusters 11 and 12
    table=struct.pack('<30H',65535,97,*range(65,91),65535,65536-123)
    raw[heap+4096:heap+4096+len(table)]=table
    root=heap+8192
    put(root,'B19xIQ',0x81,2,12)
    put(root+32,'B3xI12xIQ',0x82,checksum(table),3,len(table))
    name='VAULT.TXT'.encode('utf-16le')
    payload=b'OMV file test '*400
    put(root+64,'BB2xH',0x85,2,32)
    put(root+96,'BBxBH2xQ4xIQ',0xc0,3,len(name)//2,checksum(name,16),len(payload),11,len(payload))
    put(root+128,'BB30s',0xc1,0,name)
    put(root+66,'H',checksum(raw[root+64:root+160],16,(2,3)))
    raw[heap+9*4096:heap+9*4096+len(payload)]=payload
    raw[heap+7*4096:heap+8*4096]=b'Z'*4096
    return raw

if __name__=='__main__':
    dest=Path(sys.argv[1])
    for gpt in [False,True]:
        (dest/('ex-gpt.img' if gpt else 'ex-mbr.img')).write_bytes(create(gpt))
