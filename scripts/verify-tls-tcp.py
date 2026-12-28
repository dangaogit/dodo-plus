#!/usr/bin/env python3
"""M1 real-process acceptance with CA verification, AUTH, TCP/UDP relay and persistence.

All state and logs are isolated. The configured QUIC endpoint is a UDP blackhole;
TCP must succeed without sending a single UDP packet to that endpoint.
"""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import threading
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifacts', type=Path, default=Path('/tmp') / f'dodo-tls-tcp-{time.time_ns()}')
    parser.add_argument('--bin-dir', type=Path, default=Path(__file__).resolve().parents[1] / 'target/debug')
    parser.add_argument('--cycles', type=int, default=10)
    parser.add_argument('--legacy', action='store_true', help='disable server pool capability and verify single-connection fallback')
    parser.add_argument('--fair', action='store_true', help='exercise the default 4/8 policy with nine isolated clients')
    args = parser.parse_args()
    if args.fair and args.legacy:
        parser.error('--fair requires a pool')
    root = args.artifacts.resolve()
    root.mkdir(parents=True, exist_ok=True)
    procs, files, sockets = [], [], []
    env = {k: v for k, v in os.environ.items() if not k.startswith('DODO_')}
    env['RUST_LOG'] = 'info'

    def port(kind):
        s = socket.socket(socket.AF_INET, kind)
        s.bind(('127.0.0.1', 0))
        number = s.getsockname()[1]
        s.close()
        return number

    def spawn(name, cmd, state=None):
        log = (root / f'{name}.log').open('w')
        files.append(log)
        p = subprocess.Popen([str(x) for x in cmd], env={**env, 'DODO_STATE_DIR': str(state or root / name)}, stdout=log, stderr=subprocess.STDOUT)
        procs.append(p)
        return p

    def stop(p):
        if p.poll() is None:
            p.terminate()
            try: p.wait(timeout=8)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=3)

    def request(path, value):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(30)
            s.connect(str(path))
            s.sendall(json.dumps(value).encode() + b'\n')
            with s.makefile('rb') as reader:
                return json.loads(reader.readline())

    def wait_socket(path, process):
        deadline = time.monotonic() + 10
        while not path.exists():
            assert process.poll() is None, f'process exited; see {root}'
            assert time.monotonic() < deadline, f'socket missing: {path}'
            time.sleep(.05)

    def admin(line):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(5)
            s.connect(str(root / 'admin.sock'))
            s.sendall(line.encode() + b'\n')
            return s.recv(65536).decode()

    try:
        cfg = root / 'openssl.cnf'
        cfg.write_text('[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=localhost\n[v3]\nsubjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\n')
        for prefix in ['server', 'untrusted']:
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-config', str(cfg), '-keyout', str(root / f'{prefix}.key'), '-out', str(root / f'{prefix}.crt')], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # Argon2id hash of isolated test credential 'testpass' for user 'alice'.
        password_hash = '$argon2id$v=19$m=19456,t=2,p=1$k2FNFasyE6sYasO4f+MZvA$wYTjctc2RgyyzXmLXKUReW/gUD1lhB4ZaepsN9PyUJU'
        tcp_port, udp_port = port(socket.SOCK_STREAM), port(socket.SOCK_DGRAM)
        blackhole = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sockets.append(blackhole)
        blackhole.bind(('127.0.0.1', 0))
        blackhole.settimeout(.1)
        server_profile = {
            'kind': 'server', 'listen': f'127.0.0.1:{udp_port}', 'tls_tcp': {'listen': f'127.0.0.1:{tcp_port}'},
            'tls': {'mode': 'files', 'cert': str(root / 'server.crt'), 'key': str(root / 'server.key')},
            'auth': {'require_session': True, 'users': [{'name': 'alice', 'password_hash': password_hash}], 'tokens': ['m1-test-token']},
            'datapath': 'udp', 'sni': 'localhost', 'capacity': {'max_tcp_channels': 0 if args.legacy else 8},
        }
        if args.fair:
            server_profile['auth']['users'].extend(
                {'name': f'peer{i}', 'password_hash': password_hash} for i in range(2, 10))
        sp = root / 'server.json'
        sp.write_text(json.dumps(server_profile))
        server_cmd = [args.bin_dir / 'dodo-server', '--profile', sp, '--allow-local-egress', '--admin-sock', root / 'admin.sock']
        if not args.fair:
            # Exercise the original static pool contract separately.
            server_cmd.extend(['--max-clients', '32'])
        server = spawn('server', server_cmd)
        wait_socket(root / 'admin.sock', server)
        profile = {
            'kind': 'client', 'remote': f'127.0.0.1:{blackhole.getsockname()[1]}',
            'transport': {'mode': 'tls_tcp', 'tls_tcp_remote': f'127.0.0.1:{tcp_port}'},
            'tls': {'mode': 'files', 'ca': str(root / 'server.crt')}, 'sni': 'localhost',
            'auth': {'username': 'alice', 'password': 'testpass'}, 'no_helper': True,
            'rules': {'mode': 'global', 'outbounds': [{'name': 'DIRECT', 'type': 'direct'}, {'name': 'PROXY', 'type': 'tunnel'}], 'rules': []},
        }
        cp = root / 'client.json'
        cp.write_text(json.dumps(profile))
        state = root / 'state'
        state.mkdir()
        (state / 'prefs.json').write_text(json.dumps({'flush_dns_on_start': False}))
        control = root / 'c.sock'
        client_cmd = [args.bin_dir / 'dodo-client', '--profile', cp, '--control-sock', control]
        client = spawn('client', client_cmd, state)
        wait_socket(control, client)
        rpc = lambda op, **kw: request(control, {'op': op, **kw})
        reply = rpc('connect')
        assert reply.get('connected') is True, reply
        status = rpc('get_status')
        assert status['transport']['active'] == 'tls_tcp', status
        assert 'alice' in admin('list')
        print('PASS: verified CA + AUTH and active TCP status')

        if args.fair:
            controls = [control]
            generations = [status['session_gen']]

            def wait_channels(expected):
                deadline = time.monotonic() + 16
                while True:
                    snapshots = [request(path, {'op': 'get_status'}) for path in controls]
                    assert [x['session_gen'] for x in snapshots] == generations, 'unexpected reconnect'
                    assert all(x['connected'] and x['transport']['reserved_channels'] == 1 for x in snapshots)
                    channels = [x['transport']['data_channels'] for x in snapshots]
                    if channels == [expected] * len(controls):
                        break
                    assert time.monotonic() < deadline, (expected, channels)
                    time.sleep(.1)
                assert int(admin('count')) == len(controls)
                print(f'PASS: {len(controls)} owners, data channels {channels}', flush=True)

            wait_channels(8)
            for i in range(2, 10):
                base = root / f'peer{i}'
                base.mkdir(exist_ok=True)
                (base / 'prefs.json').write_text(json.dumps({'flush_dns_on_start': False}))
                src = base / 'client.json'
                src.write_text(json.dumps({**profile, 'auth': {'username': f'peer{i}', 'password': 'testpass'}}))
                path = base / 'c.sock'
                proc = spawn(f'peer{i}', [args.bin_dir / 'dodo-client', '--profile', src,
                                         '--no-helper', '--no-tun-pump', '--control-sock', path], base)
                wait_socket(path, proc)
                response = request(path, {'op': 'connect'})
                if i == 9:
                    assert response['op'] == 'error' and int(admin('count')) == 8, response
                    stop(proc)
                    print('PASS: ninth owner rejected')
                    break
                assert response.get('connected'), response
                controls.append(path)
                generations.append(request(path, {'op': 'get_status'})['session_gen'])
                if i >= 4:
                    wait_channels(32 // i)
            while len(controls) > 4:
                assert not request(controls.pop(), {'op': 'disconnect'})['connected']
                generations.pop()
            wait_channels(8)
            print('PASS: four remaining owners expanded without reconnecting')
            return

        if args.legacy:
            assert status['transport']['data_channels'] == 0 and status['transport']['reserved_channels'] == 0
            assert status['datapath']['capacity']['peer_tcp_channels'] == 0
            print('PASS: server without pool capability uses a single TCP connection')
        else:
            assert status['transport']['data_channels'] == 4, status['transport']
            assert status['transport']['reserved_channels'] == 1, status['transport']
            assert status['datapath']['capacity']['peer_tcp_channels'] == 8
            for n in [1, 3, 8]:
                prefs = rpc('get_prefs')
                prefs['capacity']['tcp_channels'] = n
                assert rpc('set_prefs', flush_dns_on_start=False, capacity=prefs['capacity'])['op'] == 'prefs'
                assert rpc('reconnect')['connected'] is True
                assert rpc('get_status')['transport']['data_channels'] == n
                assert admin('count').strip() == '1', 'members must not consume logical sessions'
            prefs = rpc('get_prefs')
            prefs['capacity']['tcp_channels'] = 9
            assert rpc('set_prefs', flush_dns_on_start=False, capacity=prefs['capacity'])['op'] == 'error'
            assert rpc('get_prefs')['capacity']['tcp_channels'] == 8, 'rejected update mutated prefs'
            for invalid in [0, -1, 1.5, 65]:
                prefs['capacity']['tcp_channels'] = invalid
                assert rpc('set_prefs', flush_dns_on_start=False, capacity=prefs['capacity'])['op'] == 'error'
            print('PASS: 1/3/8 data channels + 1 reserved; custom count and server upper bound')

        for kind, op in [(socket.SOCK_DGRAM, 'debug_probe'), (socket.SOCK_STREAM, 'debug_tcp_probe')]:
            echo = socket.socket(socket.AF_INET, kind)
            sockets.append(echo)
            echo.bind(('127.0.0.1', 0))
            echo.settimeout(10)
            if kind == socket.SOCK_STREAM: echo.listen()
            def worker(sock=echo, kind=kind):
                if kind == socket.SOCK_DGRAM:
                    data, peer = sock.recvfrom(65535)
                    sock.sendto(data, peer)
                else:
                    c, _ = sock.accept()
                    with c:
                        c.settimeout(10)
                        c.sendall(c.recv(65535))
            thread = threading.Thread(target=worker, daemon=True)
            thread.start()
            reply = rpc(op, dst=f'127.0.0.1:{echo.getsockname()[1]}', payload='m1-forwarding')
            assert reply['op'] == 'injected' and b'm1-forwarding' in bytes.fromhex(reply['reply_hex']), reply
            thread.join(timeout=11)
            assert not thread.is_alive()
        print('PASS: real TCP and UDP egress through H2')
        try:
            blackhole.recvfrom(65535)
            raise AssertionError('TCP mode sent UDP to the QUIC endpoint')
        except socket.timeout: pass
        print('PASS: configured UDP endpoint receives no traffic')

        for _ in range(args.cycles):
            assert rpc('disconnect')['connected'] is False
            assert rpc('connect')['connected'] is True
        rpc('disconnect')
        deadline = time.monotonic() + 5
        while admin('count').strip() != '0':
            assert time.monotonic() < deadline, 'session cleanup leaked'
            time.sleep(.05)
        print(f'PASS: {args.cycles} disconnect/reconnect cycles; registry empty')
        saved = rpc('set_prefs', flush_dns_on_start=False, transport_mode='tls_tcp')
        assert saved['transport_mode'] == 'tls_tcp' and saved['tcp_available']
        # Profile now defaults to QUIC; saved choice must win after restart.
        profile['transport']['mode'] = 'quic'
        cp.write_text(json.dumps(profile))
        stop(client)
        if control.exists(): control.unlink()
        client = spawn('client-restarted', client_cmd, state)
        wait_socket(control, client)
        assert rpc('get_prefs')['transport_mode'] == 'tls_tcp'
        assert rpc('connect')['connected'] is True
        assert rpc('get_status')['transport']['active'] == 'tls_tcp'
        assert rpc('get_status')['transport']['data_channels'] == (0 if args.legacy else 8)
        rpc('disconnect')
        # A different profile identity must not inherit this override.
        other = json.loads(json.dumps(profile))
        other['transport']['tls_tcp_remote'] = f'127.0.0.1:{port(socket.SOCK_STREAM)}'
        assert rpc('import_profile', yaml=json.dumps(other))['op'] == 'ok'
        assert rpc('get_prefs')['transport_mode'] == 'quic'
        print('PASS: transport preference survives restart and is scoped to profile')
        # Disconnect must cancel an in-flight TLS handshake without late session commit.
        stalled = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sockets.append(stalled)
        stalled.bind(('127.0.0.1', 0)); stalled.listen(); stalled.settimeout(5)
        pending_profile = json.loads(json.dumps(profile))
        pending_profile['transport'] = {'mode': 'tls_tcp', 'tls_tcp_remote': f'127.0.0.1:{stalled.getsockname()[1]}'}
        assert rpc('import_profile', yaml=json.dumps(pending_profile))['op'] == 'ok'
        result = []
        attempt = threading.Thread(target=lambda: result.append(rpc('connect')))
        attempt.start()
        peer, _ = stalled.accept()
        try:
            started = time.monotonic()
            assert rpc('disconnect')['connected'] is False
            attempt.join(timeout=3)
            assert not attempt.is_alive(), 'cancelled connect did not finish'
            assert time.monotonic() - started < 3, 'disconnect waited for handshake timeout'
            assert rpc('get_state')['want_connected'] is False
        finally: peer.close()
        print('PASS: Disconnect cancels stalled TLS without late connection')
        # Kick is terminal until another explicit Connect request.
        profile['transport']['mode'] = 'tls_tcp'
        assert rpc('import_profile', yaml=json.dumps(profile))['op'] == 'ok'
        assert rpc('connect')['connected'] is True
        admin('kick alice')
        deadline = time.monotonic() + 3
        while rpc('get_state')['connected']:
            assert time.monotonic() < deadline, 'kick did not close client'
            time.sleep(.05)
        assert rpc('get_state')['want_connected'] is False
        assert admin('count').strip() == '0'
        print('PASS: kick closes TCP session and suppresses automatic reconnect')

        stop(client)

        for case in ['wrong-ca', 'wrong-host', 'wrong-password']:
            bad = json.loads(json.dumps(profile))
            bad['transport']['mode'] = 'tls_tcp'
            if case == 'wrong-ca': bad['tls']['ca'] = str(root / 'untrusted.crt')
            if case == 'wrong-host': bad['sni'] = 'wrong.example'
            if case == 'wrong-password': bad['auth']['password'] = 'wrong'
            file = root / f'{case}.json'; file.write_text(json.dumps(bad))
            sock = root / f'{case}.sock'
            proc = spawn(case, [args.bin_dir / 'dodo-client', '--profile', file, '--control-sock', sock])
            wait_socket(sock, proc)
            response = request(sock, {'op': 'connect'})
            assert response['op'] == 'error', case
            stop(proc)
            print(f'PASS: {case} rejected')
        # Real QUIC still works on its actual listener after all changes.
        quic_profile = json.loads(json.dumps(profile)); quic_profile['remote'] = f'127.0.0.1:{udp_port}'
        quic_profile['transport']['mode'] = 'quic'
        qp = root / 'quic.json'; qp.write_text(json.dumps(quic_profile))
        ping = subprocess.run([str(args.bin_dir / 'dodo-client'), '--ping', '--profile', str(qp)], env={**env, 'DODO_STATE_DIR': str(root/'quic-state')}, capture_output=True, timeout=15)
        assert ping.returncode == 0, 'QUIC compatibility ping failed'
        print('PASS: QUIC listener remains compatible')
        print(f'Artifacts: {root}')
    finally:
        for p in reversed(procs): stop(p)
        for s in sockets: s.close()
        for f in files: f.close()


if __name__ == '__main__':
    main()
