"""Optional local-only OCR and model explanation."""
import base64
import binascii
import json
import os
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

MAX_IMAGE_PIXELS = 16_000_000
MAX_IMAGE_SIDE = 16000
JPEG_SOF = frozenset((0xC0,0xC1,0xC2,0xC3,0xC5,0xC6,0xC7,0xC9,0xCA,0xCB,0xCD,0xCE,0xCF))

def image_dimensions(image):
    """Read bounded header metadata; the OCR decoder still validates pixels."""
    if image.startswith(b"\x89PNG\r\n\x1a\n"):
        if len(image)<33 or image[8:12]!=b"\x00\x00\x00\x0d" or image[12:16]!=b"IHDR":
            raise ValueError("Invalid PNG header.")
        width=int.from_bytes(image[16:20],"big")
        height=int.from_bytes(image[20:24],"big")
        suffix=".png"
    elif image.startswith(b"\xff\xd8\xff"):
        pos=2
        width=height=0
        while pos<len(image):
            if image[pos]!=0xff:
                raise ValueError("Invalid JPEG marker.")
            while pos<len(image) and image[pos]==0xff:
                pos+=1
            if pos>=len(image):
                break
            marker=image[pos]
            pos+=1
            if marker in (0x00,0xd8,0xd9,0xda) or 0xd0<=marker<=0xd7:
                break
            if marker==0x01:
                continue
            if pos+2>len(image):
                break
            length=int.from_bytes(image[pos:pos+2],"big")
            if length<2 or pos+length>len(image):
                break
            if marker in JPEG_SOF:
                if length<8 or image[pos+7]==0 or length!=8+3*image[pos+7]:
                    raise ValueError("Invalid JPEG frame.")
                height=int.from_bytes(image[pos+3:pos+5],"big")
                width=int.from_bytes(image[pos+5:pos+7],"big")
                break
            pos+=length
        suffix=".jpg"
    else:
        raise ValueError("Only PNG and JPEG screenshots are supported.")
    if not (1<=width<=MAX_IMAGE_SIDE and 1<=height<=MAX_IMAGE_SIDE and width*height<=MAX_IMAGE_PIXELS):
        raise ValueError("Screenshot dimensions are invalid or too large.")
    return suffix,width,height

def ocr_language():
    """Select installed Tesseract language packs without accepting arbitrary options."""
    language=os.environ.get("SCAMSHIELD_OCR_LANG","eng")
    if language not in ("eng","hin","eng+hin","hin+eng"):
        raise ValueError("OCR language must be eng, hin, or eng+hin.")
    return language

def extract_text(encoded):
    if not isinstance(encoded, str) or len(encoded) > 2800000:
        raise ValueError("Screenshot must be at most 2 MB.")
    try:
        image = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("Invalid screenshot encoding.") from None
    if len(image) > 2_000_000:
        raise ValueError("Screenshot must be at most 2 MB.")
    suffix, _, _ = image_dimensions(image)
    language = ocr_language()
    executable = shutil.which("tesseract")
    if not executable:
        raise ValueError("Install Tesseract to enable local OCR.")
    with tempfile.TemporaryDirectory(prefix="scamshield-") as directory:
        path = Path(directory) / ("image" + suffix)
        path.write_bytes(image)
        try:
            out = subprocess.run([executable, str(path), "stdout", "-l", language],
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
