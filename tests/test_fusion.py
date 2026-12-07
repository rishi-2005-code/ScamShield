import unittest
from fusion import scan

class FusionTests(unittest.TestCase):
    def test_common_signal_deduplicated(self):
        r = scan("urgent OTP", set())
        self.assertEqual(r["score"], 42)
        self.assertEqual(r["engine_summary"]["unique_signals"], 2)
        self.assertEqual(set(r["findings"][0]["sources"]), {"ScamShield", "KAVACH"})

    def test_kavach_patterns_and_retrieval(self):
        r = scan("digital arrest police video call; prepaid task recharge merchant task", set())
        ids = {f["id"] for f in r["findings"]}
        self.assertTrue({"digital_arrest", "task_scam"} <= ids)
        self.assertTrue(r["similar_examples"])
        self.assertTrue(any("upfront" in x for x in r["guidance"]))

    def test_upi_intent_and_privacy(self):
        r = scan("upi://pay?pa=privateuser@bank&am=5&cu=INR", set())
        self.assertIn("upi_payload", {f["id"] for f in r["findings"]})
        self.assertNotIn("privateuser@bank", str(r))
        self.assertNotIn("upi_invalid", {f["id"] for f in r["findings"]})

    def test_ambiguous_upi(self):
        r = scan("upi://pay?pa=one@bank&pa=two@bank&am=0", set())
        self.assertIn("upi_invalid", {f["id"] for f in r["findings"]})

    def test_domain_intelligence_retained(self):
        r = scan("https://blocked.test", {"blocked.test"})
        self.assertIn("indicator", {f["id"] for f in r["findings"]})
        self.assertEqual(r["domains"], ["blocked.test"])

    def test_long_input_supported(self):
        r = scan("a"*13000 + " urgent", set())
        self.assertEqual(r["score"], 12)

    def test_saturation_and_disclaimer(self):
        r = scan("urgent OTP police pay arrest lottery anydesk keep this secret digital arrest", set())
        self.assertEqual(r["score"], 100)
        self.assertIn("not a probability", r["disclaimer"])

    def test_no_signal_not_safe(self):
        r = scan("See you at lunch", set())
        self.assertEqual(r["score"], 0)
        self.assertIn("not a probability", r["disclaimer"])

if __name__ == "__main__":
    unittest.main()
