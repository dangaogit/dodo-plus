#!/usr/bin/env python3
"""Run a Docker netem benchmark matrix against an isolated target container."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / 'deploy/docker/docker-compose.bench.yml'


def command(args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def acquire_run_lock(path):
    lock = path.open('a')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        raise RuntimeError('another benchmark run owns the Compose project') from None
    return lock


def cpu_seconds(pid):
    if sys.platform.startswith('linux'):
        try:
            fields = Path(f'/proc/{pid}/stat').read_text().split(') ', 1)[1].split()
            return (int(fields[11]) + int(fields[12])) / os.sysconf('SC_CLK_TCK')
        except FileNotFoundError:
            return None
    # Darwin ps reports cumulative CPU time as minutes:seconds.hundredths.
    value = subprocess.check_output(['ps', '-p', str(pid), '-o', 'time='], text=True).strip()
    minutes, seconds = value.rsplit(':', 1)
    return int(minutes) * 60 + float(seconds)


def has_tunnel_traffic(result):
    status = result['status']
    # A download-only CONNECT carries no upstream TCP ACK/IP packets. Require
    # real downstream bytes and an established CONNECT flow in that case.
    if status['bytes_down'] <= 0:
        return False
    return status['bytes_up'] > 0 or (
        status.get('transport', {}).get('tcp_mode') == 'connect'
        and result.get('tcp_established', 0) > 0
    )


def worker(out, scenario, transport, seconds, bin_dir, tcp_mode="auto"):
    processes, logs = [], []
    scratch = out.parent / 'work'
    scratch.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='run-', dir=scratch))
    def start(name, argv):
        log = (work / f'{name}.log').open('wb')
        logs.append(log)
        child_env = dict(os.environ, DODO_STATE_DIR=str(work / 'state'))
        if scenario.get('direct_local') and name == 'client':
            child_env['DODO_BIND_IFACE'] = 'eth0'
        p = subprocess.Popen(argv, stdout=log, stderr=log,
            env=child_env)
        processes.append(p)
        return p
    try:
        server_ip = socket.gethostbyname('server')
        rules = work / 'rules.yaml'
        rules.write_text('mode: global\ndefault_outbound: TUNNEL\noutbounds:\n  - name: TUNNEL\n    type: tunnel\n')
        profile = work / 'profile.json'
        profile.write_text(json.dumps({
            'kind': 'client', 'remote': f'{server_ip}:4433', 'rules_file': str(rules),
            'transport': {'tcp_mode': tcp_mode, 'mode': 'tls_tcp' if transport == 'h2' else 'quic',
                          'tls_tcp_remote': f'{server_ip}:8443',
                          'quic_protocol': 'h3' if transport == 'h3' else 'dodo0'},
        }))
        client = start('client', [str(bin_dir / 'dodo-client'), '--profile', str(profile), '--server', f'{server_ip}:4433', '--tls-tcp-remote', f'{server_ip}:8443', '--transport', 'tls_tcp' if transport == 'h2' else 'quic', '--session-token', 'benchmark', '--tun-mock-pair', str(work / 'fd.sock'), '--control-sock', str(work / 'c.sock'), '--config', str(rules)])
        for _ in range(100):
            if (work / 'c.sock').exists():
                break
            if client.poll() is not None:
                raise RuntimeError((work / 'client.log').read_text())
            time.sleep(.05)
        argv = [str(bin_dir / 'dodo-bench'), '--tun-sock', str(work / 'fd.sock'), '--control-sock', str(work / 'c.sock'), '--output', str(out), '--seconds', str(seconds)]
        if scenario.get('direct_local'):
            # Server peer is a reserved DIRECT destination even in global mode.
            # Its sidecar is reachable over the Docker LAN without the tunnel.
            argv.extend(['--target', server_ip])
        for key in ('tcp_flows', 'udp_flows', 'pps', 'payload'):
            if key in scenario:
                argv += ['--' + key.replace('_', '-'), str(scenario[key])]
        if scenario.get('short_connections'):
            argv.extend(['--short-connections', '--tcp-port', '5203'])
        if scenario.get('fragment_udp'):
            argv.append('--fragment-udp')
        before = cpu_seconds(client.pid)
        start_time = time.monotonic()
        driver = start('driver', argv)
        driver_cpu = 0
        while driver.poll() is None:
            measured = cpu_seconds(driver.pid)
            if measured is not None:
                driver_cpu = measured
            time.sleep(.1)
        if driver.returncode:
            raise RuntimeError(f'driver failed (exit {driver.returncode}); artifacts: {work}\n' + (work / 'driver.log').read_text())
        elapsed = time.monotonic() - start_time
        result = json.loads(out.read_text())
        if scenario.get('direct_local'):
            if (result['goodput_mbps'] <= 0 or result['status']['bytes_up'] != 0
                    or result['status']['bytes_down'] != 0):
                raise RuntimeError('DIRECT benchmark must transfer bytes without tunnel traffic')
        elif not has_tunnel_traffic(result):
            raise RuntimeError('no tunnel traffic: refusing to record a DIRECT-path benchmark')
        expected_protocol = {'quic': 'dodo/0', 'h3': 'h3', 'h2': 'h2'}[transport]
        if result['status'].get('transport', {}).get('protocol') != expected_protocol:
            raise RuntimeError(f'wrong negotiated benchmark protocol, wanted {expected_protocol}')
        expected_tcp = 'packet' if tcp_mode == 'packet' or transport == 'quic' else 'connect'
        actual_tcp = result['status'].get('transport', {}).get('tcp_mode')
        if actual_tcp != expected_tcp:
            raise RuntimeError(f'wrong TCP path, wanted {expected_tcp}, got {actual_tcp}')
        result.update(scenario=scenario, transport=transport, tcp_mode=actual_tcp, platform=platform.platform(),
            measured_path='direct' if scenario.get('direct_local') else 'tunnel',
            client_cpu_pct=(cpu_seconds(client.pid) - before) / elapsed * 100,
            server_cpu_pct=None,
            driver_cpu_pct=driver_cpu / elapsed * 100, artifacts=str(work),
            drops=result['status'].get('datapath', {}))
        out.write_text(json.dumps(result, indent=2) + '\n')
        if result['tcp_established'] != scenario.get('tcp_flows', 1):
            raise RuntimeError(f'incomplete TCP connections: {out}')
        if scenario.get('short_connections') and result['tcp_closed'] != result['tcp_requested']:
            raise RuntimeError(f'short TCP connections did not close: {out}')
        if scenario.get('udp_flows', 0) and not result['udp_received']:
            raise RuntimeError(f'no UDP replies: {out}')
        return result
    finally:
        for p in reversed(processes):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        for log in logs:
            log.close()
        try:
            shutil.copytree(work, out.parent / (out.stem + '-artifacts'), dirs_exist_ok=True, ignore=shutil.ignore_patterns('*.sock'))
        except OSError as error:
            print(f'Could not archive logs from {work}: {error}', file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--matrix', type=Path, default=ROOT / 'scripts/bench/matrix.yaml')
    parser.add_argument('--transport', default='quic,h2')
    parser.add_argument('--tcp-mode', choices=['auto', 'connect', 'packet'], default='auto')
    parser.add_argument('--only', default='')
    parser.add_argument('--seconds', type=int)
    parser.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--scenario', help=argparse.SUPPRESS)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--bin-dir', type=Path, default=ROOT / 'target/release')
    args = parser.parse_args()
    if not set(args.transport.split(',')) <= {'quic', 'h3', 'h2'}:
        parser.error('--transport must contain quic (legacy), h3 and/or h2')
    if args.seconds is not None and not 1 <= args.seconds <= 3600:
        parser.error('--seconds must be 1..3600')
    if args.worker:
        worker(args.output, json.loads(args.scenario), args.transport, args.seconds, args.bin_dir, args.tcp_mode)
        return
    sha = os.environ.get('DODO_GIT_SHA') or subprocess.check_output(['git', 'rev-parse', '--short=12', 'HEAD'], cwd=ROOT, text=True).strip()
    base = Path.home() / '.tmp' / 'dodo-bench' / sha
    base.mkdir(parents=True, exist_ok=True)
    # Keep the descriptor alive through teardown, including across different git SHAs.
    run_lock = acquire_run_lock(base.parent / 'runner.lock')
    output = args.output or Path(tempfile.mkdtemp(prefix='matrix-', dir=base))
    output.mkdir(parents=True, exist_ok=True)
    sources = [ROOT / 'Cargo.toml', ROOT / 'Cargo.lock', *sorted((ROOT / 'crates').rglob('*.rs')), *sorted((ROOT / 'crates').rglob('Cargo.toml')), *sorted((ROOT / 'scripts/bench').glob('*.py'))]
    sources.extend(sorted((ROOT / 'vendor/h2').rglob('*.rs')))
    sources.append(ROOT / 'vendor/h2/Cargo.toml')
    sources.extend([args.matrix, ROOT / 'deploy/docker/Dockerfile.bench', COMPOSE])
    (output / 'source-manifest.sha256').write_text(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.resolve().relative_to(ROOT) if p.resolve().is_relative_to(ROOT) else p.resolve()}\n' for p in sources))
    matrix = json.loads('\n'.join(line for line in args.matrix.read_text().splitlines() if not line.startswith('#')))
    if args.only and not set(args.only.split(',')) <= {s['id'] for s in matrix['scenarios']}:
        parser.error('--only contains an unknown scenario')
    env = dict(os.environ, BENCH_OUT=str(output.resolve()), DODO_GIT_SHA=sha)
    compose = ['docker', 'compose', '-p', 'dodo-phase1-bench', '-f', str(COMPOSE)]
    def dc(*argv, **kwargs):
        return command([*compose, *argv], env=env, **kwargs)
    if shutil.disk_usage(output).free < 2 * 1024**3:
        raise RuntimeError('benchmark needs at least 2 GiB free before building')
    try:
        dc('build', 'server')
        dc('up', '-d', '--no-build', '--pull', 'never', timeout=60)
        for scenario in matrix['scenarios']:
            if args.only and scenario['id'] not in args.only.split(','):
                continue
            for transport in args.transport.split(','):
                if ('quic' if transport == 'h3' else transport) not in scenario['transports']:
                    continue
                trials = []
                for rate in scenario.get('pps_steps', [scenario.get('pps', 400)]):
                    if shutil.disk_usage(output).free < 2 * 1024**3:
                        raise RuntimeError('benchmark needs at least 2 GiB free disk space')
                    case = dict(scenario, pps=rate)
                    name = f"{scenario['id']}-{transport}"
                    path = output / f'{name}.json'
                    seconds = args.seconds or scenario.get('seconds', matrix['seconds'])
                    case['netem_seeds'] = {'client': 20261110, 'server': 20261111}
                    for service, seed in case['netem_seeds'].items():
                        dc('exec', '-T', service, 'tc', 'qdisc', 'replace', 'dev', 'eth0', 'root', 'netem', 'limit', '100000', 'delay', f"{scenario['delay_ms']}ms", 'loss', f"{scenario['loss_pct']}%", 'seed', str(seed))
                    server_id = subprocess.check_output([*compose, 'ps', '-q', 'server'], env=env, text=True).strip()
                    argv = [*compose, 'exec', '-T', '--user', f'{os.getuid()}:{os.getgid()}', 'client', 'python3', '/src/scripts/bench/run.py', '--worker', '--scenario', json.dumps(case), '--transport', transport, '--tcp-mode', args.tcp_mode, '--seconds', str(seconds), '--output', f'/out/{name}.json', '--bin-dir', '/usr/local/bin']
                    proc = subprocess.Popen(argv, env=env)
                    cpu = []
                    while proc.poll() is None:
                        if shutil.disk_usage(output).free < 512 * 1024**2:
                            proc.terminate()
                            proc.wait(timeout=10)
                            raise RuntimeError('stopped benchmark before disk exhaustion')
                        raw = subprocess.check_output(['docker', 'stats', '--no-stream', '--format', '{{.CPUPerc}}', server_id], text=True).strip()
                        cpu.append(float(raw.rstrip('%')))
                    if proc.returncode:
                        raise RuntimeError(f'benchmark worker failed: {name}')
                    result = json.loads(path.read_text())
                    result['server_cpu_pct'] = sum(cpu) / len(cpu) if cpu else None
                    result['git_sha'] = sha
                    result['git_dirty'] = os.environ.get('DODO_GIT_DIRTY', '1') == '1' if not (ROOT / '.git').exists() else bool(subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT))
                    trials.append({key: result[key] for key in ('pps', 'udp_requested_pps', 'udp_offered_pps', 'udp_loss_fraction', 'goodput_mbps', 'client_cpu_pct', 'server_cpu_pct', 'driver_cpu_pct')})
                    result['pps_trials'] = trials
                    if scenario.get('pps_steps'):
                        passing = [t['pps'] for t in trials if t['udp_loss_fraction'] <= .01]
                        result['max_pps_under_1pct_loss'] = max(passing) if passing else None
                        result['saturation_observed'] = result['udp_loss_fraction'] > .01
                        result['generator_rate_limited'] = result['udp_offered_pps'] < rate * .99
                    path.write_text(json.dumps(result, indent=2) + '\n')
                    print(f'{name}: {result["goodput_mbps"]:.3f} Mbps, {result["pps"]:.1f} pps -> {path}', flush=True)
                    if scenario.get('pps_steps') and result['udp_loss_fraction'] > .01:
                        break
    finally:
        try:
            with (output / 'compose.log').open('w') as log:
                dc('logs', '--no-color', '--tail', '2000', stdout=log, timeout=15)
        finally:
            dc('down', '--volumes', '--remove-orphans', timeout=30)
    print(output)


if __name__ == '__main__':
    main()
