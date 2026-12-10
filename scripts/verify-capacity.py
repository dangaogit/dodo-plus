#!/usr/bin/env python3
"""Real client/server capacity + persistence acceptance; no helper or TUN changes.

Build first: cargo build -p dodo-client -p dodo-server
Artifacts stay under /tmp/dodo-capacity-<timestamp>/ (or --artifacts).
"""
import argparse
import json
import os
from pathlib import Path
import resource
import socket
import subprocess
import threading
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifacts', type=Path, default=Path('/tmp') / f'dodo-capacity-{time.time_ns()}')
    parser.add_argument('--bin-dir', type=Path, default=Path(__file__).resolve().parents[1] / 'target/debug')
    parser.add_argument('--transport', choices=['quic', 'tls_tcp'], default='quic')
    parser.add_argument('--expected-full-flows', type=int, default=1008)
    parser.add_argument('--expected-auto-budget-mib', type=int)
    parser.add_argument('--max-clients', type=int, default=8)
    args = parser.parse_args()
    if args.max_clients < 1:
        parser.error('--max-clients must be positive')
    args.artifacts.mkdir(parents=True, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith('DODO_')}
    env['RUST_LOG'] = 'warn'
    processes = []
    logs = []

    def spawn(name, cmd, extra_env=None, fd_limit=None):
        log = (args.artifacts / f'{name}.log').open('w')
        logs.append(log)
        proc = subprocess.Popen(cmd, env={**env, **(extra_env or {})}, stdout=log, stderr=subprocess.STDOUT,
                                preexec_fn=(lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (fd_limit, fd_limit))) if fd_limit else None)
        processes.append(proc)
        return proc

    def stop(proc):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    def case(name, bidi, expected=None, fd_limit=None):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        profile = args.artifacts / f'{name}.yaml'
        profile.write_text(f'kind: server\nlisten: 127.0.0.1:{port}\ndatapath: udp\ntls:\n  mode: dev\ncapacity:\n  max_bidi_streams: {bidi}\n')
        tcp = f'tls_tcp:\n  listen: 127.0.0.1:{port}\n' if args.transport == 'tls_tcp' else ''
        profile.write_text(profile.read_text() + tcp)
        server = spawn(f'{name}-server', [str(args.bin_dir / 'dodo-server'), '--profile', str(profile),
                                        '--allow-local-egress', '--max-clients', str(args.max_clients)],
                       {'RUST_LOG': 'warn,dodo_server=info'}, fd_limit=fd_limit)
        # The client control socket can start before the server finishes TLS
        # setup. Wait for the post-bind readiness log, without consuming a
        # transport slot or treating a first ECONNREFUSED as a capacity failure.
        deadline = time.monotonic() + 10
        server_log = args.artifacts / f'{name}-server.log'
        while 'listening' not in server_log.read_text():
            assert server.poll() is None, f'{name}: server failed; see artifacts'
            assert time.monotonic() < deadline, f'{name}: server did not become ready'
            time.sleep(.05)
        state = args.artifacts / f'{name}-state'
        state.mkdir(exist_ok=True)
        (state / 'prefs.json').write_text(json.dumps({'flush_dns_on_start': False, 'capacity': {}}))
        sock_path = args.artifacts / f'{name}.sock'
        client_cmd = [str(args.bin_dir / 'dodo-client'), '--server', f'127.0.0.1:{port}', '--no-helper', '--no-tun-pump', '--control-sock', str(sock_path)]

        if args.transport == 'tls_tcp':
            client_cmd.extend(['--transport', 'tls_tcp', '--tls-tcp-remote', f'127.0.0.1:{port}'])

        def start_client():
            client = spawn(f'{name}-client-{time.time_ns()}', client_cmd, {'DODO_STATE_DIR': str(state)})
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                assert client.poll() is None, f'{name}: client failed; see artifacts'
                try:
                    rpc('get_prefs')
                    return client
                except (OSError, ValueError):
                    time.sleep(.05)
            raise AssertionError('client control socket did not start')

        def rpc(op, **fields):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(25)
                sock.connect(str(sock_path))
                sock.sendall(json.dumps({'op': op, **fields}).encode() + b'\n')
                with sock.makefile('rb') as stream:
                    return json.loads(stream.readline())

        def actual():
            status = rpc('get_status')
            assert status['connected'], status
            return status['datapath']['capacity']

        client = start_client()
        assert rpc('connect')['op'] != 'error'
        automatic = actual()
        if expected is not None:
            assert automatic['proxy_flows'] == expected, automatic
        else:
            assert 0 < automatic['peer_proxy_flows'] < 240, automatic
        assert automatic['server_advertised']
        if args.expected_auto_budget_mib is not None:
            assert automatic['proxy_budget_bytes'] == args.expected_auto_budget_mib * 1048576, automatic
        manual_flows = min(32, automatic['local_flow_cap'], automatic['peer_proxy_flows'])
        manual = {'tcp_channels': None, 'proxy_flows': 32, 'proxy_queue_packets': 8, 'proxy_budget_mib': 2,
                  'main_queue_packets': 16, 'main_budget_mib': 1,
                  'stream_window_kib': 128, 'connection_window_mib': 2}
        saved = rpc('set_prefs', flush_dns_on_start=False, capacity=manual)
        assert saved['capacity'] == manual, saved
        assert actual() == automatic, 'save must not resize a live connection'
        for invalid in (0, 1009):
            rejected = rpc('set_prefs', flush_dns_on_start=False, capacity={'proxy_flows': invalid})
            assert rejected['op'] == 'error', rejected
            assert rpc('get_prefs')['capacity'] == manual
        assert rpc('set_prefs', flush_dns_on_start=False)['capacity'] == manual, 'older UI must preserve capacity'
        assert rpc('reconnect')['op'] != 'error'
        limited = actual()
        for key, value in {'proxy_flows': manual_flows, 'proxy_queue_packets': 8, 'proxy_budget_bytes': 2*1048576,
                           'main_queue_packets': 16, 'main_budget_bytes': 1048576,
                           'stream_window_bytes': 128*1024, 'connection_window_bytes': 2*1048576}.items():
            assert limited[key] == value, (key, limited)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as echo:
            echo.bind(('127.0.0.1', 0))
            echo.settimeout(10)
            def echo_once():
                data, peer = echo.recvfrom(4096)
                echo.sendto(data, peer)
            worker = threading.Thread(target=echo_once)
            worker.start()
            reply = rpc('debug_probe', dst=f'127.0.0.1:{echo.getsockname()[1]}', payload='capacity-verified')
            worker.join(timeout=11)
            assert reply['op'] == 'injected', reply
            assert b'capacity-verified' in bytes.fromhex(reply['reply_hex'])
        assert rpc('disconnect')['op'] != 'error'
        stop(client)
        client = start_client()
        assert rpc('get_prefs')['capacity'] == manual, 'restart lost preferences'
        assert rpc('connect')['op'] != 'error'
        assert actual()['proxy_flows'] == manual_flows
        assert rpc('set_prefs', flush_dns_on_start=False, capacity={})['op'] == 'prefs'
        assert rpc('reconnect')['op'] != 'error'
        assert actual()['proxy_flows'] == automatic['proxy_flows']
        stop(client)
        stop(server)
        print(f'PASS {name}: auto={automatic["proxy_flows"]}, budget={automatic["proxy_budget_bytes"] // 1048576}MiB, manual={manual_flows}, reconnect, persistence, validation, UDP echo', flush=True)

    try:
        case('full', 1024, args.expected_full_flows)
        case('small', 80, 64)
        case('fd256', 1024, fd_limit=256)
    finally:
        for proc in reversed(processes):
            stop(proc)
        for log in logs:
            log.close()
        print(f'Artifacts: {args.artifacts}', flush=True)


if __name__ == '__main__':
    main()
