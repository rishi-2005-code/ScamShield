import unittest
from scanner import scan, retrieve, tokens, inspect_url
from local_tools import extract_text

class ScannerTests(unittest.TestCase):
    def test_normal_message(self):
        self.assertEqual(scan("Meet me at lunch", set())["score"], 0)
    def test_high_risk(self):
        r = scan("Urgent bank officer: account blocked. Send OTP immediately.", set())
        self.assertEqual(r["level"], "high")
        self.assertIn("credentials", {f["id"] for f in r["findings"]})
    def test_repetition_does_not_inflate(self):
        self.assertEqual(scan("urgent urgent urgent", set())["score"], 12)
    def test_score_cap(self):
        self.assertEqual(scan("urgent OTP police pay arrest lottery anydesk keep this secret", set())["score"], 100)
    def test_hindi(self):
        r = scan("तुरंत ओटीपी भेजें", set())
        self.assertGreater(r["score"], 0)
        self.assertIn("तुरंत", tokens("तुरंत"))
    def test_similarity(self):
        r = retrieve("Bank verification request asks for OTP password and threatens account suspension")
        self.assertEqual(r[0]["label"], "Credential theft")
        self.assertAlmostEqual(r[0]["similarity"], 1.0, places=4)
    def test_unrelated_words_reduce_similarity_without_changing_match(self):
        examples = [
            {"text":"bank password", "label":"credentials", "advice":"verify"},
            {"text":"delivery parcel", "label":"delivery", "advice":"check"},
        ]
        baseline = retrieve("bank password", examples)
        noisy = retrieve("bank password zzzqqq arbitraryunknown", examples)
        self.assertEqual(baseline[0]["label"], noisy[0]["label"])
        self.assertLess(noisy[0]["similarity"], baseline[0]["similarity"])
        self.assertEqual(baseline[0]["similarity"], 1.0)
        self.assertEqual(retrieve("bank", []), [])
        self.assertEqual(retrieve("bank", examples, limit=0), [])

    def test_unknown_query(self):
        self.assertEqual(retrieve("zzzzzzqqqq"), [])
    def test_url_host(self):
        host, flags = inspect_url("http://trusted.test@192.0.2.10", set())
        self.assertEqual(host, "192.0.2.10")
        self.assertEqual({"http","userinfo","ip"}, {f[0] for f in flags})
    def test_domain_indicator_exact(self):
        r = scan("https://blocked.test", {"blocked.test"})
        self.assertIn("indicator", {f["id"] for f in r["findings"]})
        r = scan("https://notblocked.test", {"blocked.test"})
        self.assertNotIn("indicator", {f["id"] for f in r["findings"]})
    def test_invalid_url(self):
        self.assertEqual(inspect_url("https://[bad", set())[1][0][0], "malformed")
    def test_validation(self):
        for value in (None, "", "a"*16001):
            with self.subTest(value_type=type(value)), self.assertRaises(ValueError):
                scan(value)
    def test_bad_image(self):
        for value in ("!", "YWJj"):
            with self.assertRaises(ValueError):
                extract_text(value)
    def test_safety_disclaimer(self):
        self.assertIn("not a probability", scan("hello", set())["disclaimer"])

if __name__ == "__main__":
    unittest.main()
