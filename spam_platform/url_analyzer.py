import re
import math
from urllib.parse import urlparse
from spam_platform.config import SUSPICIOUS_TLDS


def _shannon_entropy(s):
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _is_ip_address(host):
    parts = host.split(".")
    if len(parts) == 4:
        return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)
    return False


BRAND_KEYWORDS = [
    "paypal", "apple", "google", "amazon", "microsoft", "netflix",
    "facebook", "instagram", "whatsapp", "bank", "secure", "verify",
    "login", "account", "update", "confirm", "support", "service"
]


def analyze_url(url_string):
    reasons = []
    risk_score = 0.0

    try:
        if not url_string.startswith(("http://", "https://")):
            url_string = "http://" + url_string

        parsed = urlparse(url_string)
        host = parsed.netloc.lower()
        path = parsed.path.lower()
        full = host + path

        if not host:
            return {"url_risk_score": 0.0, "reasons": [], "parsed_domain": ""}

        if _is_ip_address(host.split(":")[0]):
            reasons.append("ip_address_domain")
            risk_score += 0.4

        dot_count = host.count(".")
        if dot_count > 3:
            reasons.append(f"excessive_subdomains: {dot_count} levels")
            risk_score += 0.2

        for tld in SUSPICIOUS_TLDS:
            if host.endswith(tld):
                reasons.append(f"suspicious_tld: {tld}")
                risk_score += 0.15
                break

        domain_part = host.split(":")[0]
        entropy = _shannon_entropy(domain_part)
        if entropy > 3.2:
            reasons.append(f"high_entropy_domain: {entropy:.2f}")
            risk_score += 0.20

        if len(domain_part) > 25:
            reasons.append("unusually_long_domain")
            risk_score += 0.15

        dash_count = domain_part.count("-")
        if dash_count > 1:
            reasons.append(f"excessive_dashes: {dash_count}")
            risk_score += 0.15

        SUSPICIOUS_KEYWORDS = ["login", "verify", "secure", "account", "update", "confirm", "service", "support", "gift", "prize", "win", "claim", "bank"]
        for kw in SUSPICIOUS_KEYWORDS:
             if kw in domain_part and kw not in ["google", "facebook", "amazon"]: # simple whitelist
                 reasons.append(f"suspicious_keyword_in_domain: {kw}")
                 risk_score += 0.25
                 break

        brand_hits = [b for b in BRAND_KEYWORDS if b in full]
        domain_base = domain_part.split(".")[-2] if dot_count >= 1 else domain_part
        for brand in brand_hits:
            if brand not in domain_base:
                reasons.append(f"possible_brand_impersonation: {brand}")
                risk_score += 0.2
                break

        if parsed.scheme == "http":
            reasons.append("insecure_http")
            risk_score += 0.05

    except Exception:
        return {"url_risk_score": 0.0, "reasons": ["parse_error"], "parsed_domain": ""}

    return {
        "url_risk_score": round(min(risk_score, 0.95), 4),
        "reasons": reasons,
        "parsed_domain": host
    }


def analyze_urls_from_text(text):
    urls = re.findall(r"https?://\S+|www\.\S+", text)
    if not urls:
        return {"url_risk_score": 0.0, "reasons": [], "urls_found": 0, "details": []}

    all_reasons = []
    max_score = 0.0
    details = []

    for url in urls:
        result = analyze_url(url)
        details.append(result)
        max_score = max(max_score, result["url_risk_score"])
        all_reasons.extend(result["reasons"])

    return {
        "url_risk_score": round(max_score, 4),
        "reasons": list(set(all_reasons)),
        "urls_found": len(urls),
        "details": details
    }
