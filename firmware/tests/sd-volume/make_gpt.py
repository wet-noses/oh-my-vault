"""Small synthetic GPT images. No access to physical media."""
from pathlib import Path
import struct
import sys
import zlib

def image(n, end):
    data = bytearray(n*512)
    data[510:512] = b'\x55\xaa'
    struct.pack_into('<B3xB3xII', data, 446, 0, 0xee, 1, n-1)
    entries = bytearray(128*128)
    for i, (start, last) in enumerate(((40,55),(64,end))):
        struct.pack_into('<16s16sQQ', entries, i*128, b'type', bytes([i+1])*16, start, last)
        data[start*512:(last+1)*512] = bytes([i+42])*(last-start+1)*512
    for pos, alt, table in [(1,n-1,2),(n-1,1,n-33)]:
        header = bytearray(92)
        struct.pack_into('<8s4I4Q16sQIII', header, 0, b'EFI PART', 0x10000, 92, 0, 0,
                         pos, alt, 34, n-34, b'GPT disk', table, 128, 128, zlib.crc32(entries))
        struct.pack_into('<I', header, 16, zlib.crc32(header))
        data[pos*512:pos*512+92] = header
        data[table*512:table*512+len(entries)] = entries
    return data

if __name__ == '__main__':
    root = Path(sys.argv[1])
    (root/'ok.img').write_bytes(image(256,170))
    (root/'no-gap.img').write_bytes(image(256,220))
