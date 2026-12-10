import unittest
from compare import compare


class CompareTests(unittest.TestCase):
    def test_missing_latency_is_not_zero(self):
        table = compare({'goodput_mbps': 10}, {'goodput_mbps': 15})
        self.assertIn('| goodput_mbps | 10.0000 | 15.0000 | +50.00% |', table)
        self.assertIn('| udp_rtt_ms.p99 | — | — | — |', table)

    def test_compares_pressure_thresholds_from_the_same_ladder(self):
        base = {'scenario': {'pps_steps': [1000, 5000], 'pps': 1000}, 'pps': 990}
        new = {'scenario': {'pps_steps': [1000, 5000], 'pps': 5000}, 'pps': 4800}
        self.assertIn('| pps | 990.0000 | 4800.0000 |', compare(base, new))

    def test_refuses_different_transports(self):
        with self.assertRaisesRegex(ValueError, 'transport'):
            compare({'transport': 'quic'}, {'transport': 'h2'})

    def test_refuses_different_impairment(self):
        with self.assertRaisesRegex(ValueError, 'scenario'):
            compare({'scenario': {'delay_ms': 0}}, {'scenario': {'delay_ms': 90}})

    def test_refuses_smoke_against_full_duration(self):
        with self.assertRaisesRegex(ValueError, 'duration_s'):
            compare({'duration_s': 3}, {'duration_s': 90})


if __name__ == '__main__':
    unittest.main()
