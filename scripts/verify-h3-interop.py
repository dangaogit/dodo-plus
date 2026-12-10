#!/usr/bin/env python3
"""Independent aioquic HTTP/3 probe with qlog; optional isolated dev server.

Requires aioquic==1.3.0. API references:
https://aioquic.readthedocs.io/en/latest/h3.html
https://github.com/aiortc/aioquic/blob/main/examples/http3_client.py
"""
import argparse
import asyncio
import json
from pathlib import Path
import socket
import ssl
import subprocess
import time
from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated, ConnectionTerminated
from aioquic.quic.logger import QuicLogger


class Probe(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.pending = {}
        self.alpn = None

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self.alpn = event.alpn_protocol
        if isinstance(event, ConnectionTerminated):
            for _, _, future in self.pending.values():
                if not future.done():
                    future.set_exception(RuntimeError(f'QUIC closed: {event}'))
        for item in self.http.handle_event(event):
            if not isinstance(item, (HeadersReceived, DataReceived)) or item.stream_id not in self.pending:
                continue
            headers, body, future = self.pending[item.stream_id]
            if isinstance(item, HeadersReceived):
                headers.update(item.headers)
            else:
                body.extend(item.data)
            if item.stream_ended and not future.done():
                future.set_result((headers, bytes(body)))

    async def request(self, method, path, body=b''):
        stream = self._quic.get_next_available_stream_id()
        future = asyncio.get_running_loop().create_future()
        self.pending[stream] = ({}, bytearray(), future)
        self.http.send_headers(stream, [(b':method', method), (b':scheme', b'https'),
            (b':authority', b'localhost'), (b':path', path),
            (b'content-type', b'application/octet-stream')], end_stream=not body)
        if body:
            self.http.send_data(stream, body, end_stream=True)
        self.transmit()
        try:
            return await asyncio.wait_for(future, 5)
        finally:
            self.pending.pop(stream, None)


async def verify(port, root):
    logger = QuicLogger()
    config = QuicConfiguration(is_client=True, alpn_protocols=['h3'],
        verify_mode=ssl.CERT_NONE, quic_logger=logger, max_datagram_frame_size=65536)
    # Dev self-signed certificate is only used on this container's loopback.
    async with connect('127.0.0.1', port, configuration=config, create_protocol=Probe) as client:
        assert client.alpn == 'h3'
        headers, _ = await client.request(b'GET', b'/')
        assert headers[b':status'] == b'404'
        headers, body = await client.request(b'POST', b'/dodo/v1/ping', b'PING interop\n')
        assert headers[b':status'] == b'200' and body.startswith(b'PONG interop\n')
        headers, _ = await client.request(b'POST', b'/dodo/v1/auth', b'AUTH wrong-stage\n')
        assert headers[b':status'] == b'404'
        data = b'independent-h3-data' * 1024
        frame = (len(data) + 1).to_bytes(4, 'big') + b'\x01' + data
        headers, echoed = await client.request(b'POST', b'/dodo/v1/ip', frame)
        assert headers[b':status'] == b'200' and echoed == frame
    trace = logger.to_dict()
    (root / 'interop.qlog').write_text(json.dumps(trace))
    events = [event for t in trace['traces'] for event in t['events']]
    assert any(e['name'] == 'http:frame_parsed' and e['data'].get('frame', {}).get('frame_type') == 'headers' for e in events)
    assert any(e['name'] == 'http:frame_parsed' and e['data'].get('frame', {}).get('frame_type') == 'data' for e in events)
    print(json.dumps({'alpn': 'h3', 'get_404': True, 'stage_404': True,
        'ping_capacity': True, 'data_echo': True, 'qlog': str(root / 'interop.qlog')}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server-bin', type=Path, default=Path('target/debug/dodo-server'))
    parser.add_argument('--artifacts', type=Path, default=Path('/tmp') / 'dodo-verify' / f'h3-interop-{time.time_ns()}')
    args = parser.parse_args()
    root = args.artifacts.resolve()
    root.mkdir(parents=True, exist_ok=True)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    with (root / 'server.log').open('w') as log:
        server = subprocess.Popen([str(args.server_bin.resolve()), '--listen', f'127.0.0.1:{port}', '--datapath', 'echo'], stdout=log, stderr=log)
        try:
            time.sleep(.3)
            assert server.poll() is None
            asyncio.run(verify(port, root))
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=3)


if __name__ == '__main__':
    main()
