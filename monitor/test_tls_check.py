import ssl
import unittest
from unittest.mock import patch

from tls_check import monitor


class MonitorTests(unittest.TestCase):
    @patch('tls_check.time.time', return_value=1000)
    def test_expiry(self, _):
        for days, expected in [(15, 0), (14, 1), (1, 1), (-1, 1)]:
            self.assertEqual(monitor(['site'], lambda *_: 1000 + days * 86400), expected)

    def test_failure_does_not_hide_other_targets(self):
        seen = []

        def probe(host, context):
            self.assertTrue(context.check_hostname)
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
            seen.append(host)
            if host == 'bad':
                raise ssl.SSLCertVerificationError()
            if host == 'slow':
                raise TimeoutError()
            return 10**11

        self.assertEqual(monitor(['bad', 'slow', 'good'], probe), 1)
        self.assertEqual(seen, ['bad', 'slow', 'good'])
        self.assertEqual(monitor([]), 1)
