import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch
from app import Handler

class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()
    def request(self, body, extra=None, *, raw=False):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        headers = {"Host":"127.0.0.1:8765","Content-Type":"application/json","X-ScamShield":"1"}
        headers.update(extra or {})
        try:
            connection.request("POST", "/api/scan", body if raw else json.dumps(body), headers)
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()
    def test_scan(self):
        status, body = self.request({"text":"urgent OTP"})
        self.assertEqual(status, 200)
        self.assertGreater(body["score"], 0)
    def test_origin_rejected(self):
        self.assertEqual(self.request({"text":"hello"}, {"Origin":"https://example.test"})[0], 403)
    def test_host_rejected(self):
        self.assertEqual(self.request({"text":"hello"}, {"Host":"example.test"})[0], 403)
    def test_header_required(self):
        self.assertEqual(self.request({"text":"hello"}, {"X-ScamShield":"0"})[0], 403)
    def test_ai_failure_preserves_verdict(self):
        with patch("app.explain", side_effect=OSError):
            status, body = self.request({"text":"urgent OTP", "local_ai":True})
        self.assertEqual(status, 200)
        self.assertEqual(body["score"], 42)
        self.assertIn("ai_notice", body)
    def test_ambiguous_input_rejected(self):
        self.assertEqual(self.request({"text":"hello","image":"abc"})[0], 400)
    def test_missing_input_rejected(self):
        self.assertEqual(self.request({"local_ai":False})[0], 400)
    def test_transfer_encoding_rejected(self):
        self.assertEqual(self.request({"text":"hello"}, {"Transfer-Encoding":"chunked"})[0], 400)
    def test_ambiguous_json_rejected_before_scanning(self):
        with patch("app.scan") as scanner:
            for body in ('{"text":"first","text":"second"}',
                         '{"text":"hello","local_ai":false,"local_ai":true}',
                         '{"text":"hello","local_ai":NaN}'):
                with self.subTest(body=body):
                    self.assertEqual(self.request(body,raw=True)[0],400)
            self.assertEqual(self.request({"text":"hello","local_ai":"true"})[0],400)
            scanner.assert_not_called()

    def test_invalid_body(self):
        self.assertEqual(self.request([])[0], 400)

if __name__ == "__main__":
    unittest.main()
