import subprocess
import socket
import threading
import sidecar
import sys
import tempfile
import unittest
from pathlib import Path

import run


class ShortConnectionTests(unittest.TestCase):
    def test_target_returns_eof_after_client_fin(self):
        client, server = socket.socketpair()
        with client:
            client.settimeout(1)
            target = threading.Thread(target=sidecar.short_connection, args=(server,))
            target.start()
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(client.recv(1), b'\x01')
            self.assertEqual(client.recv(1), b'')
            target.join(timeout=1)
            self.assertFalse(target.is_alive())


class TunnelTrafficTests(unittest.TestCase):
    def test_download_only_connect_does_not_require_tunnel_ack_bytes(self):
        result = {'tcp_established': 1, 'status': {'bytes_up': 0, 'bytes_down': 1024,
                  'transport': {'tcp_mode': 'connect'}}}
        self.assertTrue(run.has_tunnel_traffic(result))
        result['tcp_established'] = 0
        self.assertFalse(run.has_tunnel_traffic(result))
        result['tcp_established'] = 1
        result['status']['transport']['tcp_mode'] = 'packet'
        self.assertFalse(run.has_tunnel_traffic(result))
        result['status']['bytes_up'] = 64
        self.assertTrue(run.has_tunnel_traffic(result))
        result['status']['bytes_down'] = 0
        self.assertFalse(run.has_tunnel_traffic(result))


class RunLockTests(unittest.TestCase):
    def test_second_process_is_rejected_until_owner_exits(self):
        base = Path('/tmp') / 'dodo-bench-test'
        base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=base) as tmp:
            path = Path(tmp) / 'runner.lock'
            child = [sys.executable, '-c',
                     'from pathlib import Path; from run import acquire_run_lock; '
                     'lock = acquire_run_lock(Path(__import__("sys").argv[1]))', str(path)]
            with run.acquire_run_lock(path):
                result = subprocess.run(child, cwd=Path(__file__).parent, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'another benchmark run', result.stderr)
            subprocess.run(child, cwd=Path(__file__).parent, check=True)


if __name__ == '__main__':
    unittest.main()
