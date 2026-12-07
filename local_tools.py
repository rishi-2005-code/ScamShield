"""Optional local-only OCR and model explanation."""
import base64
import binascii
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler

MAX_MODEL_RESPONSE = 128000

class NoRedirect(HTTPRedirectHandler):
    """Never send a request outside the fixed loopback model endpoint."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def parse_model_response(response):
    raw = response.read(MAX_MODEL_RESPONSE + 1)
    if len(raw) > MAX_MODEL_RESPONSE:
        raise ValueError("Local model response exceeds size limit.")
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise ValueError("Invalid local model response.") from exc
    if not isinstance(body, dict):
        raise ValueError("Unexpected local model response.")
    value = body.get("response")
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Empty model explanation.")
    return value.strip()[:3000]

def extract_text(encoded):
    if not isinstance(encoded, str) or len(encoded) > 2800000:
        raise ValueError("Screenshot must be at most 2 MB.")
    try:
        image = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("Invalid screenshot encoding.") from None
    if len(image) > 2_000_000:
        raise ValueError("Screenshot must be at most 2 MB.")
    if image.startswith(b"\x89PNG\r\n\x1a\n"):
        suffix = ".png"
        # Reject huge PNG dimensions before invoking the decoder.
        if len(image) < 24 or int.from_bytes(image[16:20], "big") * int.from_bytes(image[20:24], "big") > 16_000_000:
            raise ValueError("Screenshot dimensions are invalid or too large.")
    elif image.startswith(b"\xff\xd8\xff"):
        suffix = ".jpg"
    else:
        raise ValueError("Only PNG and JPEG screenshots are supported.")
    executable = shutil.which("tesseract")
    if not executable:
        raise ValueError("Install Tesseract to enable local OCR.")
    with tempfile.TemporaryDirectory(prefix="scamshield-") as directory:
        path = Path(directory) / ("image" + suffix)
        path.write_bytes(image)
        try:
            out = subprocess.run([executable, str(path), "stdout", "-l", "eng"],
                                 capture_output=True, timeout=15, check=True)
        except (subprocess.SubprocessError, OSError):
            raise ValueError("OCR failed or timed out.") from None
    text = out.stdout.decode("utf-8", errors="replace").strip()[:16000]
    if not text:
        raise ValueError("No readable text found in the screenshot.")
    return text

def explain(result):
    # Never include raw user input, hostnames, or credentials in model context.
    evidence = {"warnings": [f["message"] for f in result["findings"]],
                "examples": [e["label"] for e in result["similar_examples"]]}
    prompt = ("Explain these possible fraud signals and safe verification steps briefly. "
              "Do not claim fraud or safety is proven; do not request credentials. "
              "Evidence: " + json.dumps(evidence))
    request = Request("http://127.0.0.1:11434/api/generate",
                      data=json.dumps({"model":"llama3.2:3b","prompt":prompt,"stream":False,
                                       "options":{"num_predict":160,"temperature":0.1}}).encode(),
                      headers={"Content-Type":"application/json"}, method="POST")
    with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=30) as response:
        return parse_model_response(response)
