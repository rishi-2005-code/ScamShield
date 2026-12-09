"""Independent local scanner: heuristics, URL checks and TF-IDF retrieval."""
import ipaddress
import json
import math
import re
import unicodedata
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

DATA = Path(__file__).with_name("data")
URL = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.I)
RULES = (
    ("pressure", r"\b(?:urgent|immediately|act now|last chance)\b|तुरंत|अभी", 12, "Pressure to act quickly."),
    ("credentials", r"\b(?:otp|password|cvv|upi pin|verification code)\b|ओटीपी|पासवर्ड", 30, "Sensitive credentials are mentioned."),
    ("payment", r"\b(?:pay|payment|deposit|transfer|send money|registration fee)\b|भुगतान|पैसे भेज", 20, "Payment or transfer is requested."),
    ("authority", r"\b(?:police|customs|bank officer|income tax|technical support)\b|पुलिस", 12, "An authority or service identity is invoked."),
    ("threat", r"\b(?:arrest|suspend(?:ed)?|blocked|legal action|disconnect(?:ed)?)\b|गिरफ्तारी|खाता बंद", 20, "Threats or restrictions are mentioned."),
    ("reward", r"\b(?:lottery|prize|guaranteed returns|free gift|double your money)\b", 18, "Unexpected reward or unrealistic return."),
    ("access", r"\b(?:anydesk|teamviewer|screen sharing|remote access)\b", 25, "Remote access or screen sharing is mentioned."),
    ("secrecy", r"\b(?:keep this secret|do not tell|don't tell anyone)\b", 16, "A request for secrecy is present."),
)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd"}
def normalize(value):
    return unicodedata.normalize("NFKC", value).casefold()

def tokens(value):
    # Preserve combining marks used by Indic scripts.
    words, current = [], []
    for ch in normalize(value):
        if unicodedata.category(ch)[0] in ("L", "M", "N"):
            current.append(ch)
        elif current:
            words.append("".join(current))
            current = []
    if current:
        words.append("".join(current))
    return words

def retrieve(text, examples=None, limit=5):
    if examples is None:
        examples = json.loads((DATA / "examples.json").read_text(encoding="utf-8"))
    if not examples or limit <= 0:
        return []
    documents = [Counter(tokens(e["text"])) for e in examples]
    df = Counter(t for doc in documents for t in doc)
    def vector(counts):
        return {t: n * (1 + math.log((len(documents)+1)/(df[t]+1)))
                for t, n in counts.items()}
    # Keep unknown words in the query norm so partial matches remain partial.
    query = vector(Counter(tokens(text)))
    def norm(v):
        return math.sqrt(sum(x*x for x in v.values()))
    qnorm = norm(query)
    ranked = []
    for doc, example in zip(documents, examples):
        vec = vector(doc)
        denom = qnorm * norm(vec)
        sim = sum(v * vec.get(t, 0) for t, v in query.items()) / denom if denom else 0
        if sim > 0:
            ranked.append({"label": example["label"], "similarity": round(min(1.0, sim), 4), "advice": example["advice"]})
    return sorted(ranked, key=lambda x: x["similarity"], reverse=True)[:max(0, limit)]

def canonical_host(host):
    """Return an ASCII hostname, or reject malformed domain labels."""
    if not isinstance(host,str):
        raise ValueError("Invalid hostname")
    # IDNA treats these Unicode separators as DNS label boundaries.
    host = host.translate(str.maketrans("\u3002\uff0e\uff61", "...")).lower()
    if host.endswith("."):
        host = host[:-1]
    if host.endswith("."):
        raise ValueError("Multiple trailing DNS separators")
    if not host:
        raise ValueError("Empty hostname")
    if "%" in host or any(unicodedata.category(c).startswith("C") for c in host):
        raise ValueError("Ambiguous hostname")
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        pass
    result = host.encode("idna").decode("ascii")
    if len(result) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                for label in result.split(".")):
        raise ValueError("Invalid hostname")
    return result

def normalize_indicators(values):
    hosts = set()
    for value in values:
        try:
            hosts.add(canonical_host(value))
        except (ValueError, UnicodeError):
            continue
    return hosts

def indicators():
    path = DATA / "blocked_domains.txt"
    if not path.exists():
        return set()
    lines = (line.strip() for line in path.read_text(encoding="utf-8").splitlines())
    return normalize_indicators(line for line in lines if line and not line.startswith("#"))

def inspect_url(raw, blocked):
    result = []
    try:
        # Browsers may normalize backslashes or strip control characters before
        # parsing, while urllib treats them differently. Do not present an
        # ambiguous destination as a verified hostname.
        if "\\" in raw or any(ch.isspace() or unicodedata.category(ch).startswith("C") for ch in raw):
            raise ValueError("ambiguous URL separators")
        parts = urlsplit("https://" + raw if raw.lower().startswith("www.") else raw)
        host = canonical_host(parts.hostname or "")
        if not host or parts.scheme not in ("http", "https"):
            raise ValueError("invalid URL")
        if parts.port is not None and not 1 <= parts.port <= 65535:
            raise ValueError("invalid port")
    except (ValueError, UnicodeError):
        return "", [("malformed", 12, "URL could not be parsed.")]
    if parts.scheme == "http":
        result.append(("http", 8, "The URL uses unencrypted HTTP."))
    if parts.username is not None or parts.password is not None:
        result.append(("userinfo", 25, "URL contains user information before its actual host."))
    if host in blocked:
        result.append(("indicator", 55, "Host matches an exact local threat indicator."))
    if host in SHORTENERS:
        result.append(("shortener", 12, "Shortened link hides the destination."))
    if not (parts.hostname or "").isascii() or any(part.startswith("xn--") for part in host.split(".")):
        result.append(("idn", 10, "Internationalized domain: verify the actual identity."))
    try:
        ipaddress.ip_address(host)
        result.append(("ip", 12, "A numeric IP address is used instead of a domain."))
    except ValueError:
        pass
    return host, result

def scan(text, blocked=None):
    if not isinstance(text, str) or not text.strip() or len(text) > 16000:
        raise ValueError("Enter 1–16,000 characters of text.")
    original = text
    text = normalize(text)
    found = {}
    def add(rule, weight, message):
        found.setdefault(rule, {"id": rule, "weight": weight, "message": message})
    for rule, pattern, weight, message in RULES:
        if re.search(pattern, text):
            add(rule, weight, message)
    domains = []
    blocked = indicators() if blocked is None else normalize_indicators(blocked)
    # Repeated links should not exhaust the inspection budget.
    urls = list(dict.fromkeys(raw.rstrip(".,;!?)") for raw in URL.findall(original)))
    inspected = urls[:30]
    for raw in inspected:
        host, signals = inspect_url(raw, blocked)
        if host and host not in domains:
            domains.append(host)
        for signal in signals:
            add(*signal)
    examples = retrieve(text)
    score = min(100, sum(f["weight"] for f in found.values()))
    return {"score": score, "level": "high" if score >= 65 else "review" if score >= 25 else "limited signals",
            "findings": list(found.values()), "domains": domains, "similar_examples": examples,
            "url_coverage": {"unique_links":len(urls),"inspected":len(inspected),"uninspected":len(urls)-len(inspected)},
            "guidance": ["Never disclose OTPs, passwords or UPI PINs.",
                         "Verify the request using a separately obtained official channel.",
                         "If money was lost, contact your bank and the official cybercrime reporting service promptly."],
            "disclaimer": "Heuristic warning score, not a probability or a safety guarantee." +
                          (" Some unique links were not inspected due to the scan limit." if len(urls)>len(inspected) else "")}
