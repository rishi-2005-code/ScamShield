"""KAVACH local engine, integrated from rishi-2005-code/KAVACH (blob 5daaf73569d0ccd061c78125ebd3ac8b81417f4f). No external requests."""
import ipaddress
import re
import unicodedata
from urllib.parse import parse_qs, urlsplit

RULES = (
    ("urgency", r"\b(?:urgent|immediately|act now|within \d+ (?:minutes|hours)|last chance)\b|तुरंत|अभी", 15, "Pressure to act quickly."),
    ("credentials", r"\b(?:otp|one.time password|password|upi pin|cvv|verification code)\b|ओटीपी|पिन", 30, "Sensitive credentials or verification codes are mentioned."),
    ("payment", r"\b(?:pay|transfer|deposit|send money|processing fee|advance fee|registration fee)\b|भुगतान|पैसे भेज", 20, "A payment or money transfer is requested."),
    ("impersonation", r"\b(?:police|customs|bank officer|income tax|courier|customer support|cbi)\b|पुलिस", 15, "An authority or service identity is invoked."),
    ("threat", r"\b(?:blocked|suspended|arrest|legal action|disconnected|seized)\b|गिरफ्तार|बंद", 20, "Threats or account restrictions are mentioned."),
    ("reward", r"\b(?:lottery|guaranteed returns|prize|free gift|won a reward|double your money)\b", 20, "An unsolicited reward or unusually attractive return is mentioned."),
    ("remote_access", r"\b(?:anydesk|teamviewer|screen sharing|remote access)\b", 25, "Remote access or screen sharing is mentioned."),
    ("secrecy", r"\b(?:do not tell|keep this secret|don't tell anyone)\b", 20, "A request for secrecy is present."),
    ("digital_arrest", r"\b(?:digital arrest|video call arrest)\b|डिजिटल\s+अरेस्ट|डिजिटल\s+गिरफ्तारी", 30, "A digital-arrest claim is a warning sign; verify with the actual authorities independently."),
    ("kyc_pressure", r"\b(?:kyc|know your customer)\b.{0,60}\b(?:expire[ds]?|update|suspend(?:ed)?|block(?:ed)?|verify)\b|\b(?:update|verify|renew)\b.{0,30}\bkyc\b|केवाईसी.{0,30}(?:बंद|अपडेट)", 20, "A request to update or verify KYC may be impersonating a financial institution."),
    ("task_scam", r"\b(?:prepaid task|recharge task|merchant task|paid review task|telegram task)\b", 25, "A paid-task or recharge-task offer may involve escalating deposits."),
    ("refund_trick", r"\b(?:scan|enter|share)\b.{0,45}\b(?:qr(?: code)?|upi pin)\b.{0,45}\b(?:receive|refund|cashback)\b|\b(?:receive|refund|cashback)\b.{0,45}\b(?:scan|enter|share)\b.{0,45}\b(?:qr(?: code)?|upi pin)\b", 30, "A request to scan a QR or enter a PIN to receive a refund may actually authorize a payment."),
    ("job_fee", r"\b(?:job|interview|offer letter|recruitment|joining)\b.{0,70}\b(?:security deposit|training fee|registration fee|processing fee)\b|\b(?:security deposit|training fee|registration fee|processing fee)\b.{0,70}\b(?:job|interview|offer letter|recruitment|joining)\b", 25, "An employment offer tied to an upfront fee needs independent verification."),
)
URL = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.I)

UPI = re.compile(r"\bupi://[^\s<>\"']+", re.I)

def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False

def _check_upi(raw, add):
    """Inspect payment intent locally; never return recipient or query data."""
    add("upi_payload", 15, "UPI payment payload: verify the recipient and amount in your payment app. Entering a UPI PIN authorizes a payment, not receipt of money.")
    try:
        parsed = urlsplit(raw.rstrip(".,;!?)"))
        fields = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=100)
        if parsed.netloc != "pay" or parsed.path not in ("", "/"):
            raise ValueError("Unsupported payment intent")
        recipients = fields.get("pa", [])
        if len(recipients) != 1 or not re.fullmatch(r"[^@\s]+@[^@\s]+", recipients[0]):
            raise ValueError("Missing, ambiguous or malformed recipient")
        amounts = fields.get("am", [])
        if amounts and (len(amounts) != 1 or
                        not re.fullmatch(r"\d+(?:\.\d{1,2})?", amounts[0], re.ASCII) or
                        not any(c in "123456789" for c in amounts[0])):
            raise ValueError("Invalid or ambiguous payment amount")
        if "cu" in fields and fields["cu"] != ["inr"]:
            raise ValueError("Unexpected currency")
    except ValueError:
        add("upi_invalid", 20, "A UPI link has missing, ambiguous or unsupported payment details. Do not approve it without independently verifying the request.")

# Static advice is selected from finding IDs, never from untrusted input.
RESPONSE_PLAYBOOK = (
    (("digital_arrest", "impersonation", "threat"), "End the call or chat if pressured. Contact the agency or institution through its independently verified number."),
    (("remote_access",), "If you granted remote access, disconnect the session and network, then seek trusted device support. Contact your bank from a separate trusted device if financial accounts were exposed."),
    (("upi_payload", "upi_invalid", "refund_trick"), "Check the payee and amount in your payment app. Never approve a collect request or enter a UPI PIN merely to receive money."),
    (("kyc_pressure", "credentials"), "Use the institution's official app or website directly. If you disclosed credentials, contact the institution and change affected passwords from a trusted device."),
    (("task_scam", "job_fee", "reward"), "Do not pay upfront to unlock earnings, prizes or jobs. Verify the employer or offer independently."),
    (("url_userinfo", "idn", "ip_host", "short_url", "malformed_url", "unencrypted"), "Avoid the supplied link. Open the known official website or app independently instead."),
)

def _advice_for(findings):
    advice = [message for keys, message in RESPONSE_PLAYBOOK
              if any(key in findings for key in keys)]
    advice.extend([
        "Do not share OTPs, passwords, or UPI PINs.",
        "Verify the sender or recipient through an independently obtained official channel.",
        "Do not open links or approve payments solely because of this result.",
        "If money was lost in India, contact your bank and report promptly via 1930 or cybercrime.gov.in."
    ])
    return advice

def analyze(text):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Enter a message, URL, or decoded QR payload.")
    if len(text) > 16000:
        raise ValueError("Input must be at most 16,000 characters.")
    normalized = unicodedata.normalize("NFKC", text).casefold()
    findings = {}
    def add(key, weight, reason):
        findings.setdefault(key, {"id": key, "weight": weight, "reason": reason})
    for key, pattern, weight, reason in RULES:
        if re.search(pattern, normalized, re.I):
            add(key, weight, reason)
    links = []
    for raw in URL.findall(normalized)[:20]:
        raw = raw.rstrip(".,;!?)")
        try:
            parsed = urlsplit(raw if not raw.startswith("www.") else "https://" + raw)
            host = parsed.hostname or ""
            if not host:
                raise ValueError("Missing hostname")
            _ = parsed.port  # Validate malformed or out-of-range ports.
        except ValueError:
            add("malformed_url", 15, "A URL could not be parsed.")
            continue
        links.append(host)
        if parsed.username is not None or parsed.password is not None:
            add("url_userinfo", 25, "A URL contains user-info before the actual host.")
        if parsed.scheme == "http":
            add("unencrypted", 10, "A link uses unencrypted HTTP.")
        if not host.isascii() or host.startswith("xn--") or ".xn--" in host:
            add("idn", 10, "An internationalized domain needs independent verification.")
        if _is_ip(host):
            add("ip_host", 15, "A link uses a numeric IP address.")
        if host.rstrip(".") in {"bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd"}:
            add("short_url", 10, "A shortened URL hides its destination.")
    for payload in UPI.findall(normalized)[:20]:
        _check_upi(payload, add)
    score = min(100, sum(f["weight"] for f in findings.values()))
    level = "high" if score >= 65 else "review" if score >= 30 else "limited signals"
    return {
        "score": score, "level": level, "findings": list(findings.values()),
        "hosts": list(dict.fromkeys(links)),
        "advice": _advice_for(findings),
        "disclaimer": "Heuristic triage only; the score is not a probability or a safety guarantee."
    }
