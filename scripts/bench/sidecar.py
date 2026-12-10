#!/usr/bin/env python3
"""Raw TCP download and UDP timestamp echo targets (no iperf control protocol)."""
import socket
import threading


def download(conn):
    try:
        with conn:
            block = bytes(64 * 1024)
            while True:
                conn.sendall(block)
    except OSError:
        pass


def short_connection(conn):
    try:
        with conn:
            conn.settimeout(30)
            while conn.recv(4096):
                pass
            # Prove the end-to-end half-close and response path. CONNECT does
            # not carry local TCP handshake/ACK bytes in traffic counters.
            conn.sendall(b"\x01")
    except OSError:
        pass


def tcp(port, handler):
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(('0.0.0.0', port))
        server.listen(2048)
        while True:
            threading.Thread(target=handler, args=(server.accept()[0],), daemon=True).start()


if __name__ == '__main__':
    threading.Thread(target=tcp, args=(5201, download), daemon=True).start()
    threading.Thread(target=tcp, args=(5203, short_connection), daemon=True).start()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(('0.0.0.0', 5202))
        while True:
            packet, addr = server.recvfrom(65535)
            server.sendto(packet, addr)
