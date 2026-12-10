"""Loopback web/API service. No input persistence or external network lookups."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from scanner import scan
from local_tools import extract_text, explain

PORT = 8765
ORIGIN = f"http://127.0.0.1:{PORT}"
EXTENSION_ID = os.environ.get("SCAMSHIELD_EXTENSION_ID", "")
EXT_ORIGIN = "chrome-extension://" + EXTENSION_ID if re.fullmatch("[a-p]{32}", EXTENSION_ID) else None
PAGE = Path(__file__).with_name("index.html")

def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON request field.")
        result[key] = value
    return result

def invalid_constant(value):
    raise ValueError("Nonfinite JSON values are not supported.")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def valid_host(self):
        return self.headers.get("Host") == f"127.0.0.1:{PORT}"

    def valid_origin(self):
        origin = self.headers.get("Origin")
        return origin is None or origin == ORIGIN or (EXT_ORIGIN is not None and origin == EXT_ORIGIN)

    def send_data(self, data, status, mime):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
        if EXT_ORIGIN and self.headers.get("Origin") == EXT_ORIGIN:
            self.send_header("Access-Control-Allow-Origin", EXT_ORIGIN)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-ScamShield")
            self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.end_headers()
        self.wfile.write(data)

    def reply(self, body, status=200):
        self.send_data(json.dumps(body, ensure_ascii=False).encode(), status, "application/json; charset=utf-8")

    def do_GET(self):
        if not self.valid_host():
            return self.reply({"error":"Invalid host"}, 403)
        if self.path == "/":
            return self.send_data(PAGE.read_bytes(), 200, "text/html; charset=utf-8")
        self.reply({"error":"Not found"}, 404)

    def do_OPTIONS(self):
        if self.valid_host() and EXT_ORIGIN and self.headers.get("Origin") == EXT_ORIGIN and self.path == "/api/scan":
            return self.send_data(b"", 204, "text/plain")
        self.reply({"error":"Not permitted"}, 403)

    def do_POST(self):
        if self.path != "/api/scan":
            return self.reply({"error":"Not found"}, 404)
        if not self.valid_host() or not self.valid_origin() or self.headers.get("X-ScamShield") != "1":
            return self.reply({"error":"Not permitted"}, 403)
        if self.headers.get_content_type() != "application/json":
            return self.reply({"error":"Expected JSON"}, 415)
        try:
            lengths = self.headers.get_all("Content-Length") or []
            if self.headers.get("Transfer-Encoding") is not None or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,10}", lengths[0]):
                self.close_connection = True
                return self.reply({"error":"Invalid request framing"}, 400)
            length = int(lengths[0])
            if not 0 < length <= 2900000:
                return self.reply({"error":"Invalid request size"}, 413)
            self.connection.settimeout(10)
            raw = self.rfile.read(length)
            if len(raw) != length:
                return self.reply({"error":"Incomplete request"}, 400)
            data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_fields, parse_constant=invalid_constant)
            if not isinstance(data, dict):
                raise ValueError("Expected a JSON object.")
            if "local_ai" in data and type(data["local_ai"]) is not bool:
                raise ValueError("local_ai must be a boolean.")
            if ("image" in data) == ("text" in data):
                raise ValueError("Provide exactly one of text or image.")
            value = extract_text(data["image"]) if "image" in data else data.get("text")
            result = scan(value)
            if data.get("local_ai") is True:
                try:
                    result["ai_explanation"] = explain(result)
                except (ValueError, OSError, TypeError):
                    result["ai_notice"] = "Local AI unavailable; rule-based result is unchanged."
            self.reply(result)
        except (json.JSONDecodeError, UnicodeError, RecursionError):
            self.reply({"error":"Invalid JSON request."}, 400)
        except (ValueError, TypeError, OSError) as exc:
            self.reply({"error": str(exc) if isinstance(exc, ValueError) else "Request could not be processed."}, 400)

if __name__ == "__main__":
    print(f"ScamShield is running at {ORIGIN}")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
