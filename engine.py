"""Pure logic: validate, redact, extract, match, score. No network access."""
import hashlib, re
from datetime import datetime, timezone
from urllib.parse import urlsplit

DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b", re.I)
URL = re.compile(r"https?://[^\s\"'<>]+", re.I)
CONFIDENCE = {"Low": 10, "Medium": 20, "High": 30}

def redact(text):
    text = re.sub(r"(https?://)[^/\s:@]+:[^/\s@]+@", r"\1", text)
    text = re.sub(r"(https?://[^\s?#]+)[?#]\S*", r"\1", text)
    text = re.sub(r"[\w.+-]+@([\w-]+\.[\w.-]+)", r"[redacted-email] at \1", text)
    return re.sub(r"(?i)\b(password|passwd|token|api[_-]?key|secret)\b\s*[:=]\s*\S+", r"\1=[redacted]", text)

def normalize(raw):
    if not isinstance(raw, dict):
        raise ValueError("record must be an object")
    for key in ("title", "source", "reference"):
        if not isinstance(raw.get(key), str) or not raw[key].strip():
            raise ValueError(f"'{key}' is required")
    confidence = str(raw.get("confidence", "Low")).capitalize()
    if confidence not in CONFIDENCE:
        raise ValueError("confidence must be Low, Medium or High")
    seen = datetime.fromisoformat(str(raw.get("seen_at", "")).replace("Z", "+00:00"))
    seen = seen.replace(tzinfo=seen.tzinfo or timezone.utc).astimezone(timezone.utc)
    title = redact(raw["title"].strip())[:200]
    details = redact(str(raw.get("description", "")))[:2000]
    text = f"{title} {details}"
    urls = sorted({u.rstrip(".,;)") for u in URL.findall(text)})
    domains = sorted({d.lower() for d in DOMAIN.findall(text)})
    kind = str(raw.get("type", "Other"))[:40]
    key = "|".join([kind.lower(), " ".join(title.lower().split()), *domains])
    return dict(title=title, details=details, kind=kind, source=raw["source"].strip()[:80],
                reference=redact(raw["reference"].strip())[:200], confidence=confidence,
                seen_at=seen.isoformat(), synthetic=raw.get("synthetic") is not False,
                domains=domains, urls=urls, key=hashlib.sha256(key.encode()).hexdigest())

def match(domains, assets):
    """Exact domain or subdomain only. Look-alike names never match."""
    hits = [a for a in assets if any(d == a["domain"] or d.endswith("." + a["domain"]) for d in domains)]
    return max(hits, key=lambda a: a["criticality"], default=None)

def score(criticality, confidence, seen_at, sightings, now=None):
    age = ((now or datetime.now(timezone.utc)) - datetime.fromisoformat(seen_at)).days
    parts = {"Asset criticality": criticality * 8, "Source confidence": CONFIDENCE[confidence],
             "Recency": 20 if age <= 7 else 10 if age <= 30 else 0,
             "Repeat pattern": min(sightings - 1, 5) * 2}
    total = sum(parts.values())
    return total, "High" if total >= 70 else "Medium" if total >= 45 else "Low", parts
