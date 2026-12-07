# KAVACH × ScamShield Fusion

Fusion branch combining the independently implemented [KAVACH](https://github.com/rishi-2005-code/KAVACH) and [ScamShield](https://github.com/rishi-2005-code/ScamShield) projects, created with AI assistance. Original third-party project source was not imported. Both main branches remain unchanged.

## Quick start (macOS, Linux, Windows)

Requires Python 3.10+. No Python dependencies or API keys needed for the core scanner.

```sh
python3 app.py
```

Open http://127.0.0.1:8765. Paste a message or URL, or optionally upload a PNG/JPEG screenshot. The server binds only to loopback and does not retain input.

## Combined detection

- KAVACH contributes UPI intent validation, digital arrest, KYC, prepaid task, refund/QR and job-fee patterns, and contextual recovery guidance.
- ScamShield contributes TF-IDF retrieval, exact local domain indicators, OCR and its opt-in browser extension.
- The fusion layer maps equivalent finding IDs and scores each canonical signal only once, records engine provenance and preserves the original ScamShield weights for common rules. Specialized signals remain heuristic. Agreement is not independent evidence of accuracy.
- Paste decoded UPI QR text; scanning actual QR images is not implemented. Screenshot OCR extracts visible text only.

## Capabilities

- Explainable warning signs in English and Hindi, local URL syntax and domain-list checks.
- TF-IDF and cosine similarity retrieval over a small original synthetic corpus; retrieved examples are evidence, not ground truth for the current message.
- Optional local Llama 3.2 explanations through Ollama, without sending raw user content.
- Optional OCR via Tesseract.
- Opt-in Chrome/Edge extension: scan a selected passage or current tab URL, only after pressing a button. No continuous monitoring.
- Regression tests and GitHub Actions.

## Optional components

Install Ollama (https://ollama.com/download), run `ollama pull llama3.2:3b`, and select the local AI option. Only generated warning descriptions and synthetic example labels are sent to the local model; it cannot change the score.

For screenshot OCR, install Tesseract. On macOS: `brew install tesseract`. English OCR is the default; Hindi text can be pasted directly. OCR is disabled if Tesseract is unavailable.

For the extension: open chrome://extensions, enable Developer mode, choose Load unpacked, and select the extension directory. Copy the displayed extension ID. Start the server with the environment variable below (macOS/Linux), replacing the placeholder with that ID:

```sh
SCAMSHIELD_EXTENSION_ID=your_extension_id python3 app.py
```

The browser extension needs the activeTab and scripting permissions to read the current selection only on request, and loopback host access to send the scan to your own server. It never scans automatically.

## Local threat intelligence

Add one exact domain per line to `data/blocked_domains.txt` from a trusted source. No live reputation feeds or external website visits occur. A missing match does not establish safety.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

## Limitations

The risk score is a heuristic, not a calibrated probability. It is not proof of fraud or safety. The tiny synthetic corpus is not a validated dataset. No automatic payment blocking, mobile call interception, live domain reputation, WHOIS, deepfake detection or production-grade security is claimed. Optional components need separate installation and runtime testing. Independently verify financial requests, and never paste OTPs or passwords.
