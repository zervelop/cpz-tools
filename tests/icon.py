"""Draw a little plug and its two contact pins; no external artwork."""
import struct
from pathlib import Path
import zlib

N = 128

def pixel(x, y):
    accent = (119, 222, 237)
    wire = (51, 153, 188)
    if 58 <= x < 70 and 77 <= y < 112:
        return wire
    if 35 <= x < 93 and 49 <= y < 79:
        return accent
    if 44 <= x < 84 and 20 <= y < 49:
        if 49 <= y+18 < 54 and (53 <= x < 60 or 68 <= x < 75):
            return (25, 36, 46)
        return (149, 181, 203)
    return (20, 28, 39)

def block(t, b):
    return struct.pack(">I",len(b))+t+b+struct.pack(">I",zlib.crc32(t+b))

rgb = b"".join(b"\0"+b"".join(bytes(pixel(x,y)) for x in range(N)) for y in range(N))
Path("icon.png").write_bytes(b"\x89PNG\r\n\x1a\n" +
    block(b"IHDR", struct.pack(">IIBBBBB",N,N,8,2,0,0,0)) +
    block(b"IDAT",zlib.compress(rgb))+block(b"IEND",b""))
