"""Independent synthetic fixtures; no network capture or host configuration."""
import json
import socket
import struct
from pathlib import Path


def checksum(data):
    data += b'\0' * (len(data) % 2)
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


src = socket.inet_pton(socket.AF_INET6, '2001:db8::1')
dst = socket.inet_pton(socket.AF_INET6, '2001:db8::2')


def frame(a, b, protocol, payload, offset):
    pseudo = a + b + struct.pack('!I3xB', len(payload), protocol)
    value = checksum(pseudo + payload)
    payload = payload[:offset] + struct.pack('!H', value) + payload[offset+2:]
    return struct.pack('!IHBB', 6 << 28, len(payload), protocol, 64) + a + b + payload


syn = frame(src, dst, 6, struct.pack('!HHIIBBHHH', 49152, 443, 123, 0, 80, 2, 65535, 0, 0), 16)
rst = frame(dst, src, 6, struct.pack('!HHIIBBHHH', 443, 49152, 0, 124, 80, 20, 0, 0, 0), 16)
udp = frame(src, dst, 17, struct.pack('!HHHH', 49152, 443, 13, 0) + b'hello', 6)
icmp = frame(dst, src, 58, struct.pack('!BBHI', 1, 1, 0, 0) + udp, 2)
Path(__file__).with_name('rejections.json').write_text(json.dumps([
    {'name': 'syn-rst', 'input': syn.hex(), 'output': rst.hex()},
    {'name': 'udp-unreachable', 'input': udp.hex(), 'output': icmp.hex()},
], indent=2) + '\n')
