#!/usr/bin/env python3
"""32 H3 clients in a 1 GiB cgroup, no helper/TUN or host network changes."""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import threading
import time


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bin-dir', type=Path, default=Path('target/debug'))
    p.add_argument('--artifacts', type=Path, default=Path('/tmp') / 'dodo-verify' / f'h3-capacity-{time.time_ns()}')
    args = p.parse_args()
    root = args.artifacts.resolve()
    root.mkdir(parents=True, exist_ok=True)
    processes, logs = [], []
    env = {k: v for k, v in os.environ.items() if not k.startswith('DODO_')}
    limit = Path('/sys/fs/cgroup/memory.max').read_text().strip()
    assert limit != 'max' and int(limit) <= 1024**3, f'run with docker --memory 1g, got {limit}'

    def spawn(name, argv):
        log = (root / f'{name}.log').open('w')
        logs.append(log)
        process = subprocess.Popen([str(args.bin_dir.resolve() / argv[0]), *map(str, argv[1:])],
            stdout=log, stderr=log, env={**env, 'DODO_STATE_DIR': str(root / name)})
        processes.append(process)
        return process

    def rpc(path, op):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(25)
            s.connect(str(path))
            s.sendall((json.dumps({'op': op}) + '\n').encode())
            return json.loads(s.makefile().readline())

    def ready(path, process):
        end = time.monotonic() + 10
        while not path.exists():
            assert process.poll() is None
            assert time.monotonic() < end
            time.sleep(.02)

    def admin(line):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5)
            s.connect(str(root / 'admin.sock'))
            s.sendall((line + '\n').encode())
            return s.makefile().readline().strip()

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(('127.0.0.1', 0))
        address = f'127.0.0.1:{s.getsockname()[1]}'
    try:
        server = spawn('server', ['dodo-server', '--listen', address, '--require-session',
            '--dev-allow-any-token', '--max-clients', '32', '--admin-sock', root / 'admin.sock'])
        ready(root / 'admin.sock', server)
        controls = []
        for n in range(32):
            control = root / f'c{n}.sock'
            client = spawn(f'c{n}', ['dodo-client', '--server', address, '--no-helper', '--no-tun-pump',
                '--session-token', f'h3-capacity-{n}', '--control-sock', control])
            ready(control, client)
            assert rpc(control, 'connect').get('connected'), n
            status = rpc(control, 'get_status')
            assert status['transport']['protocol'] == 'h3', status
            assert status['datapath']['capacity']['proxy_flows'] > 0
            controls.append(control)
        assert admin('count') == '32'
        control = root / 'extra.sock'
        extra = spawn('extra', ['dodo-client', '--server', address, '--no-helper', '--no-tun-pump',
            '--session-token', 'h3-over-capacity', '--control-sock', control])
        ready(control, extra)
        assert rpc(control, 'connect')['op'] == 'error'
        assert admin('count') == '32'
        for control in controls:
            assert rpc(control, 'get_status')['connected']
        peak = int(Path('/sys/fs/cgroup/memory.peak').read_text())
        events = Path('/sys/fs/cgroup/memory.events').read_text()
        assert all(int(line.split()[1]) == 0 for line in events.splitlines() if line.split()[0] in ('oom', 'oom_kill'))
        for control in controls:
            rpc(control, 'disconnect')
        end = time.monotonic() + 5
        while admin('count') != '0':
            assert time.monotonic() < end
            time.sleep(.05)
        result = {'connected_h3': 32, 'extra_rejected': True, 'registry_clean': True,
            'memory_limit': int(limit), 'memory_peak': peak, 'memory_events': events}
        (root / 'result.json').write_text(json.dumps(result, indent=2))
        print(json.dumps(result), flush=True)
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
                try: process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait(timeout=3)
        for log in logs:
            log.close()


if __name__ == '__main__':
    main()
