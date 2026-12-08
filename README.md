# ScamShield

Independent, AI-assisted prototype for privacy-first scam triage, developed in this repository for its owner, rishi-2005-code. This is not a copy or a fork of that unlicensed repository; its source code and historical authorship are not included.

## Quick start (macOS, Linux, Windows)

Requires Python 3.10+. No Python dependencies or API keys needed for the core scanner.

```sh
python3 app.py
```

Open http://127.0.0.1:8765. Paste a message or URL, or optionally upload a PNG/JPEG screenshot. The server binds only to loopback and does not retain input.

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

## Scanner reliability and privacy safeguards

- Retrieval includes unknown query terms in the cosine norm, so unrelated words reduce a match instead of being silently discarded. Similarity measures textual overlap, not scam likelihood.
- Hostnames are validated, Unicode/IDNA indicators normalized consistently, IPv6 addresses canonicalized, and actual parsed hosts shown as non-clickable text. Malformed indicators are ignored. These are local syntax checks, not reputation verification.
- The Ollama client rejects redirects, disables environment proxies and bounds response size; invalid responses fall back to the deterministic verdict.
- The local API rejects ambiguous request framing, incomplete payloads, and requests containing both text and image or neither.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

## Limitations

The risk score is a heuristic, not a calibrated probability. It is not proof of fraud or safety. The tiny synthetic corpus is not a validated dataset. No automatic payment blocking, mobile call interception, live domain reputation, WHOIS, deepfake detection or production-grade security is claimed. Optional components need separate installation and runtime testing. Independently verify financial requests, and never paste OTPs or passwords.

### Hindi screenshot OCR

For local OCR, install the Tesseract Hindi (`hin`) language data in addition to English. Set `SCAMSHIELD_OCR_LANG=eng+hin` before starting the server to recognize mixed-language screenshots. The default remains `eng`; unsupported settings are rejected. No external OCR service is used. Language selection tests mock the OCR executable; actual recognition requires installed language packs.

URL inspection reports `url_coverage` (unique links found, inspected, and uninspected). Identical extracted links are deduplicated before the 30-link budget is applied; reports explicitly disclose when some links were skipped. This does not establish link safety.
