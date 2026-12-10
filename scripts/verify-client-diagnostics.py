#!/usr/bin/env python3
"""Loopback-only acceptance: QUIC works, UDP blackholes, TCP works, export survives restart.

Run after cargo build -p dodo-client -p dodo-server. No helper, routes, DNS or production traffic.
"""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
BASE = Path("/tmp") / "dodo-quic-diagnostics"
BASE.mkdir(parents=True, exist_ok=True)
OUT = Path(tempfile.mkdtemp(prefix="acceptance-", dir=BASE))
CONTROL = OUT / "client.sock"
processes = []
files = []
blocked = threading.Event()
stop = threading.Event()


def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start(name, args):
    f = (OUT / (name + ".log")).open("ab")
    files.append(f)
    env = dict(os.environ, DODO_STATE_DIR=str(OUT / "state"), RUST_LOG="dodo_client=info,dodo_server=info")
    p = subprocess.Popen([str(ROOT / "target/debug" / name), *args], env=env, stdout=f, stderr=f)
    processes.append(p)
    return p


def rpc(op, **kwargs):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(20)
        s.connect(str(CONTROL))
        s.sendall((json.dumps(dict(op=op, **kwargs)) + "\n").encode())
        with s.makefile("rb") as r:
            line = r.readline(32 * 1024 * 1024)
    return json.loads(line)


def wait_client():
    for _ in range(100):
        try:
            if rpc("ping")["op"] == "pong":
                return
        except (OSError, ValueError):
            pass
        time.sleep(.05)
    raise AssertionError("client did not start")


relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
relay.bind(("127.0.0.1", 0))
relay.settimeout(.1)
server_port = free_port(socket.SOCK_DGRAM)
tcp_port = free_port(socket.SOCK_STREAM)
server_peer = ("127.0.0.1", server_port)


def forward():
    client_peer = None
    while not stop.is_set():
        try:
            packet, source = relay.recvfrom(65536)
        except socket.timeout:
            continue
        if blocked.is_set():
            continue
        if source == server_peer:
            if client_peer:
                relay.sendto(packet, client_peer)
        else:
            client_peer = source
            relay.sendto(packet, server_peer)


thread = threading.Thread(target=forward)
thread.start()
client_args = ["--server", f"127.0.0.1:{relay.getsockname()[1]}", "--tls-tcp-remote", f"127.0.0.1:{tcp_port}",
               "--no-helper", "--control-sock", str(CONTROL)]
try:
    start("dodo-server", ["--listen", f"127.0.0.1:{server_port}", "--tls-tcp-listen", f"127.0.0.1:{tcp_port}",
                          "--admin-sock", str(OUT / "admin.sock"), "--datapath", "echo"])
    time.sleep(.3)
    client = start("dodo-client", client_args)
    wait_client()
    assert rpc("connect").get("connected"), "initial QUIC must connect through relay"
    print("PASS: initial QUIC connected; now silently dropping all relay UDP", flush=True)
    blocked.set()
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        report = rpc("get_diagnostics", live=False)["data"]
        failed = [e for e in report["events"] if e["kind"] == "connect_attempt_end" and not e["data"]["ok"]]
        if failed:
            break
        time.sleep(1)
    else:
        raise AssertionError("no failed new connection after QUIC stall")
    report = rpc("get_diagnostics", live=True)["data"]
    sockets = [e["data"] for e in report["events"] if e["kind"] == "udp_socket"]
    assert any(s["udp_tx"] > 0 and s["udp_rx"] > 0 for s in sockets), "healthy baseline missing"
    assert any(s["udp_tx"] > 0 and s["udp_rx"] == 0 and s["age_ms"] > 1000 for s in sockets), "failed handshake socket evidence missing"
    assert len({s["socket_id"] for s in sockets}) > 1, "old and retry sockets must be distinguishable"
    comparisons = [e["data"] for e in report["events"] if e["kind"] == "network_collection_end"]
    assert any(e["direct_tcp"].get("ok") and e["tls_h2_ping"].get("ok") for e in comparisons), "TCP/TLS control comparison failed"
    assert report["incident_before"], "pre-failure evidence not pinned"
    assert report["disk_error"] is None, report["disk_error"]
    (OUT / "quic-failure.json").write_text(json.dumps(report, indent=2))
    print("PASS: failed QUIC retry has TX/no RX, TCP + TLS/H2 PING succeeds, incident pinned", flush=True)
    rpc("disconnect")
    rpc("set_prefs", flush_dns_on_start=False, transport_mode="tls_tcp")
    assert rpc("connect").get("connected"), "TCP recovery failed"
    report = rpc("get_diagnostics", live=True)["data"]
    assert report["current"]["transport"] == "tls_tcp"
    assert any(e["kind"] == "connect_attempt_end" and not e["data"]["ok"] for e in report["events"])
    print("PASS: TCP recovery preserves failed QUIC history", flush=True)
    rpc("shutdown")
    client.wait(timeout=5)
    client = start("dodo-client", client_args)
    wait_client()
    report = rpc("get_diagnostics", live=False)["data"]
    persisted = "\n".join(f.get("text", "") for f in report["persisted"])
    assert "path_stalled" in persisted and "connect_attempt_end" in persisted, "incident lost on restart"
    assert (OUT / "state/diagnostics/events.jsonl").stat().st_mode & 0o777 == 0o600
    (OUT / "after-restart.json").write_text(json.dumps(report, indent=2))
    print(f"PASS: history survives restart; artifacts: {OUT}", flush=True)
finally:
    stop.set()
    thread.join(timeout=2)
    relay.close()
    for p in reversed(processes):
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
    for f in files:
        f.close()
