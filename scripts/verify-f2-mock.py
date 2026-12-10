#!/usr/bin/env python3
"""Linux-only isolated process verification; helper is always --mock-tun."""
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time
import uuid

if sys.platform != 'linux':
    raise SystemExit('Run in the task Docker container on the test machine')
root = Path('/tmp') / 'dodo-verify' / ('f2-' + uuid.uuid4().hex[:8])
root.mkdir(parents=True)
bins = Path(sys.argv[1] if len(sys.argv) > 1 else 'target/debug').resolve()
processes = []
files = []


def start(binary, *args, state=None):
    log = (root / (binary + '-' + str(len(processes)) + '.log')).open('w')
    files.append(log)
    env = dict(os.environ, DODO_STATE_DIR=str(state or root / 'state'))
    env.pop('DODO_APPLY_NETCFG', None)
    p = subprocess.Popen([str(bins / binary), *map(str, args)], stdout=log, stderr=log, env=env)
    processes.append(p)
    return p


def stop(p):
    if p.poll() is None:
        p.send_signal(signal.SIGINT)
        try:
            p.wait(timeout=4)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=4)


def request(path, op, **fields):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(25)
        s.connect(str(path))
        s.sendall((json.dumps(dict(op=op, **fields)) + '\n').encode())
        return json.loads(s.makefile().readline())


def wait_for(predicate, label, seconds=30):
    end = time.monotonic() + seconds
    last = None
    while time.monotonic() < end:
        try:
            last = predicate()
            if last:
                return last
        except (OSError, ValueError) as e:
            last = repr(e)
        time.sleep(.1)
    raise AssertionError(f'{label}: timed out ({last})')


def admin(line):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(3)
        s.connect(str(root / 'admin.sock'))
        s.sendall((line + '\n').encode())
        return s.makefile().readline().strip()


with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(('127.0.0.1', 0))
    address = '127.0.0.1:' + str(s.getsockname()[1])
helper = root / 'helper.sock'
control = root / 'client.sock'
try:
    start('dodo-helper', '--sock', helper, '--mock-tun')
    wait_for(helper.exists, 'helper ready')
    server = start('dodo-server', '--listen', address, '--require-session', '--dev-allow-any-token', '--admin-sock', root / 'admin.sock')
    wait_for(lambda: admin('health') == 'ok', 'server ready')
    client = start('dodo-client', '--server', address, '--helper-sock', helper,
                   '--control-sock', control, '--apply-netcfg', '--session-token', 'f2-test-only')
    wait_for(control.exists, 'client ready')
    assert request(control, 'set_mode', mode='global')['op'] == 'ok'
    assert request(control, 'connect')['connected']
    before = request(helper, 'get_netcfg')
    assert '0.0.0.0/1' in before['routes'] and before['dns'], before
    status = request(control, 'get_status')
    assert status['tun_name'] == 'mock0'
    stop(server)
    wait_for(lambda: request(control, 'get_status')['state'] == 'holding', 'holding after transport loss', 55)
    during = request(helper, 'get_netcfg')
    assert during['routes'] == before['routes'] and during['dns'] == before['dns'], during
    assert request(control, 'get_dns_policy')['hold']
    assert request(control, 'dns_query', name='example.com')['code'] == 'hold'
    server = start('dodo-server', '--listen', address, '--require-session', '--dev-allow-any-token', '--admin-sock', root / 'admin.sock')
    wait_for(lambda: admin('health') == 'ok', 'restarted server ready')
    wait_for(lambda: request(control, 'get_status')['connected'], 'automatic redial', 35)
    assert request(control, 'get_status')['tun_name'] == status['tun_name']
    client_log = (root / 'dodo-client-2.log').read_text()
    assert client_log.count('helper_create_tun') == 1, 'redial recreated TUN'
    assert not request(control, 'get_dns_policy')['hold']
    token = admin('list').split()[0]
    assert admin('kick ' + token).startswith('kicked ')
    wait_for(lambda: not request(control, 'get_status')['want_connected'], 'kick exits intent')
    wait_for(lambda: not request(helper, 'get_netcfg')['routes'], 'kick resets capture')
    assert request(control, 'connect')['connected']
    replacement_control = root / 'replacement.sock'
    replacement = start('dodo-client', '--server', address, '--no-helper', '--no-tun-pump',
                        '--control-sock', replacement_control, '--session-token', 'f2-test-only',
                        state=root / 'replacement-state')
    wait_for(replacement_control.exists, 'replacement client ready')
    assert request(replacement_control, 'connect')['connected']
    wait_for(lambda: not request(control, 'get_status')['want_connected'], 'replacement exits intent')
    wait_for(lambda: not request(helper, 'get_netcfg')['routes'], 'replacement resets capture')
    stop(replacement)
    assert request(control, 'connect')['connected']
    stop(server)
    wait_for(lambda: request(control, 'get_status')['state'] == 'holding', 'second holding', 55)
    assert not request(control, 'disconnect')['connected']
    after = request(helper, 'get_netcfg')
    assert not after['routes'] and not after['dns'], after
    # Failure of a fresh client never retains capture or sets reconnect intent.
    stop(client)
    fresh_control = root / 'fresh.sock'
    fresh = start('dodo-client', '--server', address, '--helper-sock', helper,
                  '--control-sock', fresh_control, '--apply-netcfg', state=root / 'fresh-state')
    wait_for(fresh_control.exists, 'fresh client ready')
    assert request(fresh_control, 'connect')['op'] == 'error'
    status = request(fresh_control, 'get_status')
    assert status['state'] == 'idle' and not status['want_connected'], status
    assert not request(helper, 'get_netcfg')['routes']
    stop(fresh)
    # Explicit opt-out must restore the old teardown-on-loss behavior.
    optout_state = root / 'optout-state'
    optout_state.mkdir()
    (optout_state / 'client.profile.yaml').write_text(json.dumps({
        'kind': 'client', 'remote': address, 'kill_switch': False,
        'tls': {'mode': 'dev'},
        'rules': {'mode': 'global', 'default_outbound': 'TUNNEL',
                  'outbounds': [{'name': 'DIRECT', 'type': 'direct'}, {'name': 'TUNNEL', 'type': 'tunnel'}]},
        'helper_sock': str(helper), 'apply_netcfg': True,
        'auth': {'session_token': 'f2-optout-only'},
    }))
    server = start('dodo-server', '--listen', address, '--require-session', '--dev-allow-any-token', '--admin-sock', root / 'admin.sock')
    wait_for(lambda: admin('health') == 'ok', 'opt-out server ready')
    optout_control = root / 'optout.sock'
    optout = start('dodo-client', '--control-sock', optout_control, state=optout_state)
    wait_for(optout_control.exists, 'opt-out client ready')
    assert request(optout_control, 'get_status')['profile_loaded']
    assert request(optout_control, 'set_mode', mode='global')['op'] == 'ok'
    assert request(optout_control, 'connect')['connected']
    stop(server)
    wait_for(lambda: not request(optout_control, 'get_status')['connected'], 'opt-out disconnect', 55)
    wait_for(lambda: not request(helper, 'get_netcfg')['routes'], 'opt-out resets capture')
    assert request(optout_control, 'get_status')['state'] != 'holding'
    result = {'holding_preserved_capture': True, 'redial_reused_tun': True,
              'dns_hold': True, 'kick_reset': True, 'replacement_reset': True, 'disconnect_reset': True,
              'first_failure_idle': True, 'explicit_optout': True, 'artifacts': str(root)}
    (root / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result), flush=True)
finally:
    for p in reversed(processes):
        stop(p)
    for f in files:
        f.close()
    print('Artifacts:', root, flush=True)
