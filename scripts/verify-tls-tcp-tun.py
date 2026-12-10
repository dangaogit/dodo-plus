#!/usr/bin/env python3
"""macOS real-TUN acceptance against an isolated remote echo/DNS fixture.

Requires the installed real helper, an idle client, and a client profile for a
remote dual-transport server. The server must reach TEST_IP:18080 (HTTP body
m1-tun-http-ok), TEST_IP:19090 (UDP echo), and TEST_IP:53 (A m1.test = TEST_IP).
Do not run a same-host server: its egress would be captured recursively.
Temporarily installs Capture/DNS via the normal client; always disconnects.
"""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import time
import urllib.request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', type=Path, required=True, help='JSON client profile with trusted CA and credentials')
    parser.add_argument('--test-ip', default='198.51.100.10')
    parser.add_argument('--helper-sock', default='/var/run/dodo-plus/helper.sock')
    parser.add_argument('--artifacts', type=Path, default=Path('/tmp') / f'dodo-m1-tun-{time.time_ns()}')
    args = parser.parse_args()
    root = args.artifacts.resolve()
    root.mkdir(parents=True, exist_ok=True)
    bins = Path(__file__).resolve().parents[1] / 'target/debug'
    control = root / 'c.sock'

    def rpc(path, op, **fields):
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(40)
            sock.connect(str(path))
            sock.sendall(json.dumps({'op': op, **fields}).encode() + b'\n')
            with sock.makefile('rb') as reader:
                return json.loads(reader.readline())

    baseline = rpc(args.helper_sock, 'get_netcfg')
    assert baseline == {'op': 'netcfg', 'mock': False, 'dns': {}, 'routes': []}, 'real helper must be idle'
    (root / 'netcfg-before.json').write_text(json.dumps(baseline))
    profile = json.loads(args.profile.read_text())
    assert not profile['remote'].startswith('127.'), 'use a remote server'
    profile.update(no_helper=False, apply_netcfg=True, no_tun_pump=False, helper_sock=args.helper_sock)
    profile['transport']['mode'] = 'tls_tcp'
    profile['dns_stub'] = f'{args.test_ip}:53'
    profile['rules'] = {
        'mode': 'global', 'default_outbound': 'TUNNEL',
        'outbounds': [{'name': 'DIRECT', 'type': 'direct'}, {'name': 'TUNNEL', 'type': 'tunnel', 'dns_server': args.test_ip}],
        'rules': [], 'dns': {'default': {'server': args.test_ip, 'via': 'TUNNEL'}},
    }
    cp = root / 'client.json'
    cp.write_text(json.dumps(profile))
    cp.chmod(0o600)
    state = root / 'state'
    state.mkdir(exist_ok=True)
    (state / 'prefs.json').write_text(json.dumps({'flush_dns_on_start': False}))
    env = {k: v for k, v in os.environ.items() if not k.startswith('DODO_')}
    env.update(DODO_STATE_DIR=str(state), RUST_LOG='info')
    log = (root / 'client.log').open('w')
    client = subprocess.Popen([str(bins / 'dodo-client'), '--profile', str(cp), '--control-sock', str(control)], env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 10
        while not control.exists():
            assert client.poll() is None, f'client exited; see {root}'
            assert time.monotonic() < deadline
            time.sleep(.05)
        connected = rpc(control, 'connect')
        assert connected.get('connected') and connected.get('tun_name', '').startswith('utun'), connected
        assert rpc(control, 'get_status')['transport']['active'] == 'tls_tcp'
        netcfg = rpc(args.helper_sock, 'get_netcfg')
        assert netcfg['routes'] and netcfg['dns'], netcfg
        (root / 'netcfg-connected.json').write_text(json.dumps(netcfg))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(5)
            udp.sendto(b'm1-real-tun-udp', (args.test_ip, 19090))
            assert udp.recv(4096) == b'm1-real-tun-udp'
            query = bytes.fromhex('123401000001000000000000') + b'\x02m1\x04test\x00\x00\x01\x00\x01'
            udp.sendto(query, (args.test_ip, 53))
            answer = udp.recv(4096)
            assert answer[:2] == b'\x12\x34' and answer[-4:] == socket.inet_aton(args.test_ip)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f'http://{args.test_ip}:18080/', timeout=10) as response:
            assert response.read() == b'm1-tun-http-ok'
        resolved = rpc(control, 'resolve_dns', name='m1.test', system=False)
        assert resolved.get('ip') == args.test_ip, resolved
        status = rpc(control, 'get_status')
        (root / 'status.json').write_text(json.dumps(status, indent=2))
        print('PASS: real utun + Capture, TCP website, application UDP, DNS packets and tunnel resolver')
    finally:
        try:
            if control.exists(): rpc(control, 'disconnect')
        finally:
            client.terminate()
            try: client.wait(timeout=10)
            except subprocess.TimeoutExpired:
                client.kill()
                client.wait(timeout=3)
            log.close()
        restored = rpc(args.helper_sock, 'get_netcfg')
        (root / 'netcfg-after.json').write_text(json.dumps(restored))
        assert restored == baseline, f'network configuration not restored: {restored}'
        print('PASS: helper DNS/routes restored to baseline')
        print(f'Artifacts: {root}')


if __name__ == '__main__':
    main()
