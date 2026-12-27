"""The rules decide. No AI in this file."""
import re
import unicodedata

TEXT_EXT = {"txt", "md", "csv", "tsv", "json", "xml", "yaml", "yml", "ini", "cfg", "conf",
            "env", "log", "sql", "html", "htm", "py", "js", "ts", "sh", "pem", "key"}
MAX_READ = 1024 * 1024

# Each rule: id, plain label, pattern. Names are normalised to plain lowercase words first.
NAME_RULES = [
    ("name-password", "file name mentions passwords or logins",
     r"\b(passwords?|passwd|logins?|credentials?|secrets?|recovery codes?|seed phrase|"
     r"contrasenas?|senhas?|mots? de passe|passwort|passworter|kennwort|kennworter)\b"),
    ("name-id", "file name looks like an identity document",
     r"\b(passports?|national id|id card|drivers? licen[cs]e|birth certificate|nin|ssn|"
     r"pasaportes?|passeports?|passaportes?|reisepass|personalausweis)\b"),
    ("name-bank", "file name looks like bank details",
     r"\b(bank (?:details?|accounts?|statements?|transfers?|info)|iban|account statement|credit card|bvn)\b"),
    ("name-pay", "file name looks like pay information",
     r"\b(payslips?|pay slips?|payroll|salary|salaries|paystubs?|nominas?|gehalt|bulletins? de paie)\b"),
    ("name-contract", "file name looks like a contract",
     r"\b(signed|employment|service|rental|lease) (?:contracts?|agreements?)|\b(?:contracts?|agreements?|nda) signed\b|"
     r"\b(offer letter)\b"),
    ("name-key", "file name looks like a private key or settings file",
     r"\b(id rsa|id ed25519|private key|pem|env)\b"),
]
# These words are often harmless. On their own, in a file we could read, they only ask for a look.
WEAK_NAME_RULES = [
    ("name-maybe", "file name might be about something private",
     r"\b(bank|visa|contracts?|nda|agreements?|contratos?|contrats?|vertrag)\b"),
]
# Writing about a topic, not holding the thing itself. Only trusted if the contents were read and clean.
ABOUT = re.compile(r"\b(policy|policies|guide|guidelines|how to|tips|faq|template|sample|example|training|tutorial|"
                   r"checklist|rules|quiz|lesson)\b")

_PASS = r"(?:password|passwd|pwd|passcode|contrase[nñ]a|mot de passe|senha|passwort|kennwort)"
_NOT_A_VALUE = r"(?!(?:required|optional|none|n/a|yes|no|must|your|the|at|minimum|\*+|<|\[|\{)(?:\W|$))"
TEXT_RULES = [
    ("text-password", "contains text that looks like a password",
     rf"(?i)\b{_PASS}[\"']?\s*[:=]\s*[\"']?{_NOT_A_VALUE}\S+"),
    ("text-password", "contains text that looks like a password",
     rf"(?i)\b(?:{_PASS}|pass|pw|pin)\b[^\n:=]{{0,20}}?\s(?:is|es|est|ist|to)\s+[\"']?(?=\S*[A-Za-z])(?=\S*\d)\S{{6,}}"),
    ("text-password", "contains text that looks like a password",
     r"(?i)\b(?:pw|pass|pin)\s*[:=]\s*(?=\S*\d)\S{4,}"),
    ("text-password", "contains a web or database address with a password in it",
     r"\b[a-z][a-z0-9+]*://[^\s:/@]+:[^\s/@]+@\S+"),
    ("text-api-key", "contains text that looks like an API key",
     r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{30,}|sk-[A-Za-z0-9_-]{20,}|xox[abpr]-[A-Za-z0-9-]{10,})"),
    ("text-api-key", "contains text that looks like an API key",
     r"(?i)\b(?:api[_ -]?key|secret[_ -]?key|client[_ -]?secret|access[_ -]?token|auth[_ -]?token)[\"']?\s*[:=]\s*"
     r"[\"']?(?=[\w./+-]*\d)[\w./+-]{16,}"),
    ("text-private-key", "contains a private key block", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("text-passport", "contains text that looks like a passport number",
     r"(?i)\b(?:passport|pasaporte|passeport|reisepass)\s*(?:no|number|num|#|n°)?\.?\s*[:#]?\s*[A-Z]{0,2}\d{6,9}\b"),
    ("text-id-number", "contains text that looks like a national ID or bank ID number",
     r"(?i)\b(?:nin|bvn|ssn|national id)\b\D{0,12}\d[\d -]{7,13}\d"),
    ("text-iban", "contains text that looks like a bank account number (IBAN)",
     r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b"),
    ("text-account", "contains text that looks like a bank account number",
     r"(?i)\baccount\s*(?:no|number|#)\.?\s*[:#]?\s*\d{8,17}\b"),
    ("text-pay", "contains text that looks like pay information",
     r"(?i)\b(?:net|gross|basic)\s+(?:salary|pay)\b\s*[:=]"),
    ("text-pay", "contains text that looks like someone's pay",
     r"(?im)^(?=.*\b(?:salary|pay|paid|wage|earns?|moves? to|raise|offer)\b).*\d{2,3}[,. ]?\d{3}\s*(?:a year|per year|per annum|p\.a\.|/ ?yr)"),
    ("text-health", "contains text that looks like medical information",
     r"(?i)\b(?:diagnosis|prescription|patient(?: name| id)?|blood type)\s*:"),
    ("text-birth", "contains text that looks like a date of birth", r"(?i)\b(?:date of birth|d\.?o\.?b\.?)\s*[:=]\s*\S*\d"),
]
# Table headers, compared with whole column names.
SECRET_COLUMNS = {"password", "passwd", "pwd", "passcode", "pin", "contrasena", "senha", "passwort"}
CONTACT_COLUMNS = {"email", "e mail", "email address", "phone", "phone number", "mobile", "home address", "address",
                   "date of birth", "dob"}
CARD = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")


def extension(name):
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def _words(name):
    name = re.sub(r"([a-z])([A-Z])", r"\1 \2", name)
    name = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()  # contraseña -> contrasena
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


def check_name(name, rules=NAME_RULES):
    w = _words(name)
    return [{"rule": r, "label": label} for r, label, p in rules if re.search(p, w)]


def _check_table(text, add):
    """Looks at the first row that has columns, if there is at least one row under it."""
    lines = text.splitlines(keepends=True)
    pos = 0
    for i, line in enumerate(lines[:20]):
        cols = [_words(c) for c in re.split(r"[,;\t|]", line)]
        if len(cols) > 1 and any(x.strip() for x in lines[i + 1:]):
            if SECRET_COLUMNS & set(cols):
                add("text-password", "has a column of passwords", pos)
            if CONTACT_COLUMNS & set(cols):
                add("text-people", "looks like a list of people's contact details", pos)
            return
        pos += len(line)


def check_text(text):
    """Returns which rule matched and on which line. Never returns the matched text."""
    hits = []

    def add(rule, label, pos):
        hits.append({"rule": rule, "label": f"{label} (line {text.count(chr(10), 0, pos) + 1})"})

    for rule, label, p in TEXT_RULES:
        if any(h["rule"] == rule for h in hits):
            continue
        for m in re.finditer(p, text):
            if rule == "text-iban" and not _iban_ok(m.group()):
                continue
            add(rule, label, m.start())
            break
    for m in CARD.finditer(text):
        if _luhn_ok(m.group()):
            add("text-card", "contains text that looks like a payment card number", m.start())
            break
    _check_table(text, add)
    return hits


def assess(name, text):
    """All reasons to flag a file. text is None when the contents could not be read."""
    named, maybe = check_name(name), check_name(name, WEAK_NAME_RULES)
    if text is None:
        return named or maybe
    found = check_text(text)
    if found:
        return named + found
    if ABOUT.search(_words(name)):  # we read all of it, and it is about the topic
        return []
    return named or [{**h, "weak": True} for h in maybe]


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
    if hits and all(h.get("weak") for h in hits):
        return "review"
    if hits:
        return "high" if any(e["access"] == "open" and not e["password"] for e in exposures) else "medium"
    if kind == "folder" or not inspected:
        return "review"
    return "clear"
