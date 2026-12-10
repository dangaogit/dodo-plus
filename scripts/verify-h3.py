#!/usr/bin/env python3
"""H3 real-process acceptance: CA, AUTH, TCP/UDP, reconnect and terminal kick.
No helper, TUN or host network configuration is used.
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
    parser.add_argument('--artifacts', type=Path, default=Path('/tmp') / 'dodo-verify' / f'h3-{time.time_ns()}')
    parser.add_argument('--bin-dir', type=Path, default=Path(__file__).resolve().parents[1] / 'target/debug')
    parser.add_argument('--cycles', type=int, default=100)
    args = parser.parse_args()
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
            'datapath': 'udp', 'sni': 'localhost', 'quic': {'legacy_dodo0': True},
        }
        sp = root / 'server.json'
        sp.write_text(json.dumps(server_profile))
        server = spawn('server', [args.bin_dir / 'dodo-server', '--profile', sp, '--allow-local-egress', '--admin-sock', root / 'admin.sock'])
        wait_socket(root / 'admin.sock', server)
        profile = {
            'kind': 'client', 'remote': f'127.0.0.1:{udp_port}',
            'transport': {'mode': 'quic', 'quic_protocol': 'auto'},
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
        assert status['transport']['protocol'] == 'h3', status
        assert 'alice' in admin('list')
        print('PASS: verified CA + AUTH and active H3 status')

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
        print('PASS: real TCP and UDP egress through H3')
        for _ in range(args.cycles):
            assert rpc('disconnect')['connected'] is False
            assert rpc('connect')['connected'] is True
        rpc('disconnect')
        deadline = time.monotonic() + 5
        while admin('count').strip() != '0':
            assert time.monotonic() < deadline, 'session cleanup leaked'
            time.sleep(.05)
        print(f'PASS: {args.cycles} disconnect/reconnect cycles; registry empty')
        # Restart the process: profile selection must remain auto -> H3.
        stop(client)
        if control.exists(): control.unlink()
        client = spawn('client-restarted', client_cmd, state)
        wait_socket(control, client)
        assert rpc('connect')['connected'] is True
        assert rpc('get_status')['transport']['protocol'] == 'h3'
        rpc('disconnect')
        print('PASS: profile protocol selection survives process restart')
        # Kick is terminal until another explicit Connect request.
        profile['transport']['mode'] = 'quic'
        assert rpc('import_profile', yaml=json.dumps(profile))['op'] == 'ok'
        assert rpc('connect')['connected'] is True
        admin('kick alice')
        deadline = time.monotonic() + 3
        while rpc('get_state')['connected']:
            assert time.monotonic() < deadline, 'kick did not close client'
            time.sleep(.05)
        assert rpc('get_state')['want_connected'] is False
        assert admin('count').strip() == '0'
        print('PASS: kick closes H3 session and suppresses automatic reconnect')

        stop(client)

        for case in ['wrong-ca', 'wrong-host', 'wrong-password']:
            bad = json.loads(json.dumps(profile))
            bad['transport']['mode'] = 'quic'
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
        quic_profile['transport']['quic_protocol'] = 'dodo0'
        qp = root / 'quic.json'; qp.write_text(json.dumps(quic_profile))
        ping = subprocess.run([str(args.bin_dir / 'dodo-client'), '--ping', '--profile', str(qp)], env={**env, 'DODO_STATE_DIR': str(root/'quic-state')}, capture_output=True, timeout=15)
        assert ping.returncode == 0, 'legacy QUIC compatibility ping failed'
        print('PASS: legacy dodo/0 listener remains compatible')
        print(f'Artifacts: {root}')
    finally:
        for p in reversed(procs): stop(p)
        for s in sockets: s.close()
        for f in files: f.close()


if __name__ == '__main__':
    main()
