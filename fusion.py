"""Combine both local engines without counting the same warning twice."""
from scanner import scan as shield_scan, RULES
from kavach_engine import analyze as kavach_scan

ALIASES = {"urgency": "pressure", "impersonation": "authority",
           "remote_access": "access", "url_userinfo": "userinfo",
           "unencrypted": "http", "ip_host": "ip", "short_url": "shortener",
           "malformed_url": "malformed"}
WEIGHTS = {rule[0]: rule[2] for rule in RULES}
WEIGHTS.update({"userinfo": 25, "http": 8, "ip": 12, "shortener": 12,
                "malformed": 12, "idn": 10, "indicator": 55})
DISCLAIMER = "Combined heuristic warning score, not a probability or a safety guarantee."

def scan(text, blocked=None):
    shield = shield_scan(text, blocked)
    kavach = kavach_scan(text)
    findings = {}
    for item in shield["findings"]:
        findings[item["id"]] = {**item, "sources": ["ScamShield"]}
    for item in kavach["findings"]:
        key = ALIASES.get(item["id"], item["id"])
        if key in findings:
            findings[key]["sources"].append("KAVACH")
        else:
            findings[key] = {"id": key, "message": item["reason"],
                             "weight": WEIGHTS.get(key, item["weight"]),
                             "sources": ["KAVACH"]}
    score = min(100, sum(x["weight"] for x in findings.values()))
    return {"score": score,
            "level": "high" if score >= 65 else "review" if score >= 25 else "limited signals",
            "findings": list(findings.values()),
            "domains": shield["domains"],
            "similar_examples": shield["similar_examples"],
            "guidance": list(dict.fromkeys(kavach["advice"] + shield["guidance"])),
            "engine_summary": {"ScamShield": len(shield["findings"]), "KAVACH": len(kavach["findings"]),
                               "unique_signals": len(findings)},
            "disclaimer": DISCLAIMER}
