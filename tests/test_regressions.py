import io
import json
import unittest
from unittest.mock import patch
from scanner import canonical_host, inspect_url, retrieve, scan, indicators
from local_tools import NoRedirect, parse_model_response, MAX_MODEL_RESPONSE

class RetrievalRegressionTests(unittest.TestCase):
    def test_unknown_terms_reduce_similarity(self):
        corpus = [{"label":"example","text":"bank otp","advice":"verify"}]
        exact = retrieve("bank otp", corpus)[0]["similarity"]
        mixed = retrieve("bank otp unrelated apples bicycles", corpus)[0]["similarity"]
        self.assertEqual(exact, 1)
        self.assertGreater(mixed, 0)
        self.assertLess(mixed, exact)
    def test_zero_and_negative_limit(self):
        corpus = [{"label":"example","text":"bank otp","advice":"verify"}]
        self.assertEqual(retrieve("bank", corpus, limit=0), [])
        self.assertEqual(retrieve("bank", corpus, limit=-1), [])

class HostnameRegressionTests(unittest.TestCase):
    def test_invalid_labels_rejected(self):
        for host in ("bad..test", "-bad.test", "bad_.test", "bad%20.test", "a"*64+".test"):
            with self.subTest(host=host):
                self.assertIn("malformed", {f[0] for f in inspect_url("https://"+host, set())[1]})
    def test_ambiguous_url_separators(self):
        for url in (r"https://example.test\@other.test/", "https://exa\tmple.test", "https://example.test/\x00"):
            host, flags = inspect_url(url,set())
            self.assertEqual(host,"")
            self.assertIn("malformed",{f[0] for f in flags})

    def test_canonical_hosts(self):
        self.assertEqual(canonical_host("EXAMPLE.TEST."), "example.test")
        self.assertEqual(canonical_host("2001:0db8:0:0:0:0:0:1"), "2001:db8::1")
    def test_dns_separator_normalization(self):
        self.assertEqual(canonical_host("example\u3002test\uff0e"),"example.test")
        for host in ("example.test..","example.test.\u3002","example..test",None):
            with self.subTest(host=host), self.assertRaises(ValueError):
                canonical_host(host)

    def test_custom_indicators_are_canonical_and_exact(self):
        blocked = {"BÜCHER.TEST.", "EXAMPLE.TEST", None, "bad..test"}
        result = scan("https://bücher.test/ https://example.test/", blocked)
        self.assertIn("indicator",{f["id"] for f in result["findings"]})
        result = scan("https://sub.example.test/", blocked)
        self.assertNotIn("indicator",{f["id"] for f in result["findings"]})
        result = scan("https://example.test/", {"EXAMPLE.TEST."})
        self.assertIn("indicator",{f["id"] for f in result["findings"]})

    def test_unicode_indicator_normalization(self):
        with patch("pathlib.Path.read_text", return_value="BÜCHER.test.\n# comment\nbad..test\n"), patch("pathlib.Path.exists", return_value=True):
            self.assertEqual(indicators(), {"xn--bcher-kva.test"})
    def test_unicode_url_warning(self):
        result = scan("Visit https://bücher.test", {"xn--bcher-kva.test"})
        self.assertTrue({"indicator","idn"} <= {f["id"] for f in result["findings"]})
    def test_repeated_links_do_not_exhaust_inspection_budget(self):
        result=scan("https://example.test/ "*40+"https://blocked.test/", {"blocked.test"})
        self.assertIn("indicator",{f["id"] for f in result["findings"]})
        self.assertEqual(result["url_coverage"],{"unique_links":2,"inspected":2,"uninspected":0})

    def test_scan_limit_is_disclosed(self):
        result=scan(" ".join(f"https://site{i}.test/" for i in range(35)), set())
        self.assertEqual(result["url_coverage"],{"unique_links":35,"inspected":30,"uninspected":5})
        self.assertIn("not inspected",result["disclaimer"])
        self.assertEqual(len(result["domains"]),30)

    def test_ipv6(self):
        host, flags = inspect_url("https://[2001:db8::1]/", set())
        self.assertEqual(host, "2001:db8::1")
        self.assertIn("ip", {f[0] for f in flags})

class LocalModelRegressionTests(unittest.TestCase):
    def test_no_redirect(self):
        self.assertIsNone(NoRedirect().redirect_request(None,None,302,"",{}, "https://example.test"))
    def test_invalid_model_responses(self):
        for raw in (b"[]", b"null", b"{}", b"{", b'{"response":123}', b'{"response":" "}', b"x"*(MAX_MODEL_RESPONSE+1)):
            with self.subTest(length=len(raw)), self.assertRaises(ValueError):
                parse_model_response(io.BytesIO(raw))
    def test_valid_response_trimmed(self):
        self.assertEqual(parse_model_response(io.BytesIO(json.dumps({"response":"  explanation  "}).encode())), "explanation")
    def test_response_length_capped(self):
        self.assertEqual(len(parse_model_response(io.BytesIO(json.dumps({"response":"a"*4000}).encode()))), 3000)

if __name__ == "__main__":
    unittest.main()
