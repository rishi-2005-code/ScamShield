import unittest
from scanner import inspect_url, canonical_host

class DestinationTests(unittest.TestCase):
    def test_ambiguous_hosts(self):
        for host in ("fe80::1%eth0","fe80::1%25eth0","ex\u200bample.test"):
            with self.subTest(host=host),self.assertRaises(ValueError):
                canonical_host(host)
        for url in ("https://[fe80::1%25eth0]/","https://example.test/\u202e"):
            host, findings=inspect_url(url,set())
            self.assertEqual(host,"")
            self.assertIn("malformed",{f[0] for f in findings})
    def test_plain_ipv6_remains_supported(self):
        self.assertEqual(canonical_host("2001:db8::1"),"2001:db8::1")
