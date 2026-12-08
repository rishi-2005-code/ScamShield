import base64
import unittest
from unittest.mock import patch
from local_tools import image_dimensions, extract_text, ocr_language

def png(w,h):
    return b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR"+w.to_bytes(4,"big")+h.to_bytes(4,"big")+b"\x08\x02\x00\x00\x00"+b"\x00"*4

def jpeg(w,h):
    return b"\xff\xd8\xff\xe0\x00\x04AB\xff\xc0\x00\x0b\x08"+h.to_bytes(2,"big")+w.to_bytes(2,"big")+b"\x01\x01\x11\x00"

class ImageHeaderTests(unittest.TestCase):
    def test_header_dimensions(self):
        self.assertEqual(image_dimensions(png(640,480)),(".png",640,480))
        self.assertEqual(image_dimensions(jpeg(640,480)),(".jpg",640,480))
    def test_reject_large_zero_and_truncated_before_ocr(self):
        samples=[png(0,10),png(5000,5000),jpeg(0,10),jpeg(65535,65535),jpeg(640,480)[:-1],b"\xff\xd8\xff\xd9",png(640,480)[:24]]
        with patch("local_tools.shutil.which") as which:
            for raw in samples:
                with self.subTest(raw=raw),self.assertRaises(ValueError):
                    extract_text(base64.b64encode(raw).decode())
            which.assert_not_called()
    def test_offline_language_configuration(self):
        with patch.dict("os.environ",{"SCAMSHIELD_OCR_LANG":"eng+hin"}), patch("local_tools.shutil.which",return_value="/usr/bin/tesseract"), patch("local_tools.subprocess.run") as run:
            run.return_value.stdout="नमस्ते".encode()
            self.assertEqual(extract_text(base64.b64encode(png(10,10)).decode()),"नमस्ते")
            self.assertEqual(run.call_args.args[0][-2:],["-l","eng+hin"])
        with patch.dict("os.environ",{"SCAMSHIELD_OCR_LANG":"--help"}), self.assertRaises(ValueError):
            ocr_language()
