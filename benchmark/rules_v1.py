"""The first version of the rules, kept so the benchmark can compare. The agent does not use it."""
import re

TEXT_EXT = {"txt", "md", "csv", "tsv", "json", "xml", "yaml", "yml", "ini", "cfg", "conf",
            "env", "log", "sql", "html", "htm", "py", "js", "ts", "sh", "pem", "key"}
MAX_READ = 1024 * 1024

# Each rule: id, plain label, pattern. Names are normalised to words first.
NAME_RULES = [
    ("name-password", "file name mentions passwords or logins",
     r"\b(passwords?|passwd|logins?|credentials?|secrets?|recovery codes?|seed phrase)\b"),
    ("name-id", "file name looks like an identity document",
     r"\b(passports?|national id|id card|drivers? licen[cs]e|birth certificate|visa|nin|ssn)\b"),
    ("name-bank", "file name looks like bank details",
     r"\b(bank|iban|account statement|credit card|bvn)\b"),
    ("name-pay", "file name looks like pay information",
     r"\b(payslips?|pay slips?|payroll|salary|salaries|paystub)\b"),
    ("name-contract", "file name looks like a contract",
     r"\b(contracts?|nda|agreements?|offer letter)\b"),
    ("name-key", "file name looks like a private key or settings file",
     r"\b(id rsa|id ed25519|private key|pem|env)\b"),
]
TEXT_RULES = [
    ("text-password", "contains text that looks like a password",
     r"(?i)\b(?:password|passwd|pwd|passcode)\s*[:=]\s*\S+"),
    ("text-api-key", "contains text that looks like an API key",
     r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{30,}|sk-[A-Za-z0-9_-]{20,}|xox[abpr]-[A-Za-z0-9-]{10,})"),
    ("text-private-key", "contains a private key block", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("text-passport", "contains text that looks like a passport number",
     r"(?i)\bpassport\s*(?:no|number|#)?\.?\s*[:#]?\s*[A-Z]{0,2}\d{6,9}\b"),
    ("text-id-number", "contains text that looks like a national ID or bank ID number",
     r"(?i)\b(?:nin|bvn|ssn|national id)\b\D{0,12}\d[\d -]{7,13}\d"),
    ("text-iban", "contains text that looks like a bank account number (IBAN)",
     r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b"),
    ("text-account", "contains text that looks like a bank account number",
     r"(?i)\baccount\s*(?:no|number|#)\.?\s*[:#]?\s*\d{8,17}\b"),
    ("text-pay", "contains text that looks like pay information",
     r"(?i)\b(?:net|gross|basic)\s+(?:salary|pay)\b\s*[:=]"),
]
CARD = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")


def extension(name):
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def _words(name):
    name = re.sub(r"([a-z])([A-Z])", r"\1 \2", name)
    return re.sub(r"[^a-z0-9]+", " ", name.lower()).strip()


def _iban_ok(s):
    s = s.replace(" ", "")
    if not 15 <= len(s) <= 34:
        return False
    return int("".join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1


def _luhn_ok(s):
    d = [int(c) for c in s if c.isdigit()]
    if len(set(d)) == 1:
        return False
    return sum(d[-1::-2]) + sum(sum(divmod(2 * x, 10)) for x in d[-2::-2]) and \
        (sum(d[-1::-2]) + sum(sum(divmod(2 * x, 10)) for x in d[-2::-2])) % 10 == 0


def check_name(name):
    w = _words(name)
    return [{"rule": r, "label": label} for r, label, p in NAME_RULES if re.search(p, w)]


def check_text(text):
    """Returns which rule matched and on which line. Never returns the matched text."""
    hits = []

    def add(rule, label, pos):
        hits.append({"rule": rule, "label": f"{label} (line {text.count(chr(10), 0, pos) + 1})"})

    for rule, label, p in TEXT_RULES:
        for m in re.finditer(p, text):
            if rule == "text-iban" and not _iban_ok(m.group()):
                continue
            add(rule, label, m.start())
            break
    for m in CARD.finditer(text):
        if _luhn_ok(m.group()):
            add("text-card", "contains text that looks like a payment card number", m.start())
            break
    return hits


def exposure(kind, item_id, name, link):
    """One way in: a link on the item, or on a folder above it. None if not exposed."""
    if not link:
        return None
    access = link.get("effective_access") or link.get("access") or "unknown"
    if access == "collaborators":
        return None
    return {"kind": kind, "id": str(item_id), "name": name, "access": access,
            "password": bool(link.get("is_password_enabled"))}


def verdict(exposures, hits, inspected, kind="file"):
    """high | medium | review | clear. Anything we could not check becomes review."""
    if not exposures:
        return "clear"
    if any(e["access"] not in ("open", "company") for e in exposures):
        return "review"
    if hits:
        return "high" if any(e["access"] == "open" and not e["password"] for e in exposures) else "medium"
    if kind == "folder" or not inspected:
        return "review"
    return "clear"


def assess(name, text):
    return check_name(name) + (check_text(text) if text is not None else [])
