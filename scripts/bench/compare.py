#!/usr/bin/env python3
"""Compare matching scenario JSON files; missing observations stay explicitly missing."""
import argparse
import json
from pathlib import Path

METRICS = ('goodput_mbps', 'pps', 'max_pps_under_1pct_loss', 'udp_rtt_ms.p50', 'udp_rtt_ms.p99',
           'connect_ms.p50', 'connect_ms.p99', 'client_cpu_pct', 'server_cpu_pct',
           'driver_cpu_pct', 'udp_loss_fraction', 'driver_send_errors')


def get(data, key):
    for part in key.split('.'):
        if not isinstance(data, dict):
            return None
        data = data.get(part)
    return data


def compare(base, new):
    for key in ('transport', 'scenario', 'duration_s'):
        a, b = base.get(key), new.get(key)
        if key == 'scenario' and isinstance(a, dict) and isinstance(b, dict):
            # A pressure sweep's stopping rate is an observation, not a different workload.
            if a.get('pps_steps') and b.get('pps_steps'):
                a = {k: v for k, v in a.items() if k != 'pps'}
                b = {k: v for k, v in b.items() if k != 'pps'}
        if a != b:
            raise ValueError(f'incomparable {key}')
    rows = ['| Metric | Baseline | New | Change |', '|---|---:|---:|---:|']
    for key in METRICS:
        a, b = get(base, key), get(new, key)
        delta = f'{(b / a - 1) * 100:+.2f}%' if a and b is not None else '—'
        fmt = lambda x: '—' if x is None else f'{x:.4f}'
        rows.append(f'| {key} | {fmt(a)} | {fmt(b)} | {delta} |')
    return '\n'.join(rows)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('base', type=Path)
    parser.add_argument('new', type=Path)
    args = parser.parse_args()
    print(compare(json.loads(args.base.read_text()), json.loads(args.new.read_text())))
