#!/usr/bin/env python3
"""Read-only macOS acceptance: a connected Dodo TUN must deliver UDP to itself.

Run with DodoPlus connected, before and after installing a helper build.
No route, DNS, VPN state, or configuration is changed by this probe.
"""
import json
import os
import re
import socket
import subprocess
import sys


def main():
    control = os.environ.get("DODO_CONTROL_SOCK", "/tmp/dodo-plus-client.sock")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.connect(control)
        connection.sendall(b'{"op":"get_status"}\n')
        with connection.makefile("rb") as reader:
            status = json.loads(reader.readline(1024 * 1024))
    tun = status.get("tun_name", "")
    if not status.get("connected") or not re.fullmatch(r"utun\d+", tun):
        raise RuntimeError("DodoPlus must already be connected to a macOS utun")
    config = subprocess.check_output(["/sbin/ifconfig", tun], text=True, timeout=5)
    match = re.search(r"\binet ([0-9.]+) -->", config)
    if not match:
        raise RuntimeError("TUN has no point-to-point IPv4 address")
    address = match.group(1)
    route = subprocess.check_output(
        ["/sbin/route", "-n", "get", address], text=True, timeout=5
    )
    interface = re.search(r"\binterface:\s*(\S+)", route)
    print(f"TUN self-route interface: {interface.group(1) if interface else 'unknown'}")
    # Two sockets, both bound to the TUN address, reproduce the local ICE path.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver, socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM
    ) as sender:
        receiver.bind((address, 0))
        sender.bind((address, 0))
        receiver.settimeout(1)
        payload = os.urandom(32)
        sender.sendto(payload, receiver.getsockname())
        received, peer = receiver.recvfrom(128)
        if received != payload or peer != sender.getsockname():
            raise RuntimeError("TUN self-delivery returned an unexpected UDP packet")
    if not interface or interface.group(1) != "lo0":
        raise RuntimeError("TUN self-delivery must use the local loopback route")
    print("PASS: connected TUN delivers UDP locally")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
