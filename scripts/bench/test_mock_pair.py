#!/usr/bin/env python3
"""Exercise the real client CLI, SCM_RIGHTS handoff, pump and server over loopback."""
import array
import errno
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]


def check(transport):
    base = Path('/tmp') / 'dodo-bench-test'
    base.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix='mock-', dir=base))
    processes, logs = [], []
    def start(name, args):
        log = (out / (name + '.log')).open('wb')
        logs.append(log)
        p = subprocess.Popen([str(ROOT / 'target/debug' / name), *args],
                             env=dict(os.environ, DODO_STATE_DIR=str(out / 'state')),
                             stdout=log, stderr=log)
        processes.append(p)
        return p
    def rpc(op):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(15)
            s.connect(str(out / 'c.sock'))
            s.sendall((json.dumps({'op': op}) + '\n').encode())
            return json.loads(s.makefile('rb').readline())
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as port:
        port.bind(('127.0.0.1', 0))
        quic = port.getsockname()[1]
    with socket.socket() as port:
        port.bind(('127.0.0.1', 0))
        tcp = port.getsockname()[1]
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(out / 'fd.sock'))
        listener.listen(1)
        listener.settimeout(15)
        tun, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        for sock in (tun, peer):
            for opt in (socket.SO_SNDBUF, socket.SO_RCVBUF):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, opt, 65536)
                except OSError:
                    pass
        peer.setblocking(False)
        # Echo datapath returns the DNS query unchanged; no external resolver is used.
        try:
            (out / 'rules.yaml').write_text('mode: global\ndefault_outbound: TUNNEL\noutbounds:\n  - name: TUNNEL\n    type: tunnel\n')
            start('dodo-server', ['--listen', f'127.0.0.1:{quic}', '--tls-tcp-listen', f'127.0.0.1:{tcp}', '--admin-sock', str(out / 'a.sock'), '--datapath', 'echo'])
            time.sleep(.3)
            client = start('dodo-client', ['--server', f'127.0.0.1:{quic}', '--tls-tcp-remote', f'127.0.0.1:{tcp}', '--transport', transport, '--tun-mock-pair', str(out / 'fd.sock'), '--control-sock', str(out / 'c.sock'), '--config', str(out / 'rules.yaml'), '--helper-sock', str(out / 'absent.sock')])
            for _ in range(100):
                assert client.poll() is None, (out / 'dodo-client.log').read_text()
                try:
                    if rpc('ping')['op'] == 'pong':
                        break
                except OSError:
                    time.sleep(.05)
            result = []
            connect = threading.Thread(target=lambda: result.append(rpc('connect')))
            connect.start()
            with listener.accept()[0] as handoff:
                handoff.sendmsg([b'\0'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [tun.fileno()]))])
            connect.join(20)
            assert result and result[0].get('connected'), result
            # Keep the original endpoint alive until the client has received
            # the descriptor. Closing it during SCM_RIGHTS handoff races on macOS.
            tun.close()
            # Echo a numeric destination outside the synthetic Fake-IP pool.
            destination = socket.inet_aton('203.0.113.1')
            # A DNS query in an IPv4/UDP packet; UDP checksum zero is legal on IPv4.
            query = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04test\x07invalid\x00\x00\x01\x00\x01'
            udp = struct.pack('!HHHH', 31000, 53, 8 + len(query), 0) + query
            ip = bytearray(struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20+len(udp), 1, 0, 64, 17, 0, socket.inet_aton('10.8.0.2'), destination))
            total = sum(struct.unpack('!10H', ip))
            while total >> 16:
                total = (total & 65535) + (total >> 16)
            ip[10:12] = struct.pack('!H', ~total & 65535)
            frame = struct.pack('!I', socket.AF_INET) + ip + udp
            deadline = time.monotonic() + 15.0
            while True:
                try:
                    peer.send(frame)
                    break
                except OSError as e:
                    if not (isinstance(e, BlockingIOError) or e.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS)):
                        raise
                    if time.monotonic() >= deadline:
                        raise TimeoutError('mock pair send timed out') from e
                    time.sleep(0.01)
            readable, _, _ = select.select([peer], [], [], 15.0)
            if not readable:
                raise TimeoutError('mock pair recv timed out')
            packet = peer.recv(65536)
            assert packet[32:] == query, packet.hex()
            status = rpc('get_status')
            assert status['bytes_up'] >= len(ip) + len(udp), status
            assert status['bytes_down'] >= len(ip) + len(udp), status
            assert packet[20:24] == destination
            assert rpc('disconnect').get('connected') is False
            print(f'PASS {transport}: DNS-port echo through SCM_RIGHTS + tunnel pump; {out}')
        finally:
            tun.close()
            peer.close()
            for p in reversed(processes):
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            for log in logs:
                log.close()


if __name__ == '__main__':
    for transport in ('quic', 'tls_tcp'):
        check(transport)
