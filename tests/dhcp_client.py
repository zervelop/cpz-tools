"""Exercise discovery and lease acquisition on an isolated test link."""
import fcntl
import socket
import struct
import sys

iface = sys.argv[1]
network = sys.argv[3] if len(sys.argv) >= 4 else "172.31.254"
wanted = socket.inet_aton(network + ".1")
server = socket.inet_aton(network + ".2")
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
    mac = fcntl.ioctl(control, 0x8927, struct.pack("256s", iface.encode()))[18:24]
header = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 1, 1, 6, 0, 0x1A72F35C,
                     0, 0x8000, bytes(4), bytes(4), bytes(4), bytes(4),
                     mac, bytes(64), bytes(128))
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode() + b"\0")
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.settimeout(3)
    s.bind(("0.0.0.0", 68))

    def exchange(message, expected, extra=b""):
        request = header + b"\x63\x82\x53\x63" + bytes([53, 1, message, 55, 4, 1, 3, 6, 121])
        s.sendto((request + extra + b"\xff").ljust(300, bytes(1)), ("255.255.255.255", 67))
        packet, sender = s.recvfrom(4096)
        assert sender == (network + ".2", 67), sender
        assert packet[4:8] == header[4:8] and packet[16:20] == wanted
        options, i = {}, 240
        while i < len(packet):
            key = packet[i]
            i += 1
            if key == 255:
                break
            if key == 0:
                continue
            length = packet[i]
            i += 1
            options[key] = packet[i:i + length]
            i += length
        assert options[53] == bytes([expected]), options
        assert options[54] == server and options[1] == b"\xff\xff\xff\xfc", options
        assert not ({3, 6, 121} & options.keys()), options

    if len(sys.argv) >= 3 and sys.argv[2] == "expect-silence":
        try:
            exchange(1, 2)
        except TimeoutError:
            print("PASS: no DHCP response for the unmatched client")
        else:
            raise AssertionError("Unexpected DHCP response")
    else:
        exchange(1, 2)
        exchange(3, 5, bytes([50, 4]) + wanted + bytes([54, 4]) + server)
        print("PASS: DHCP assigned .1/30 without gateway, DNS or classless routes")
