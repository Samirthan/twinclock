"""Secret and personal-data detection, plus redaction.

The same patterns drive detection and redaction, so anything we can find we also hide
before it reaches a report or an AI model.
"""
import hashlib
import math
import re

from .models import Finding

MAX_LINE = 4000

ROTATE = ("Revoke this value at the provider and create a new one. Then load it from an "
          "environment variable or a secrets manager. Deleting the line is not enough.")

# (rule, title, severity, pattern)
TOKEN_RULES = [
    ("aws-access-key", "AWS access key ID", "critical", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("github-token", "GitHub token", "critical",
     r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"),
    ("stripe-live-key", "Stripe live secret key", "critical", r"\b[sr]k_live_[0-9A-Za-z]{20,200}\b"),
    ("google-api-key", "Google API key", "high", r"\bAIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])"),
    ("slack-token", "Slack token", "high", r"\bxox[abprs]-[0-9A-Za-z\-]{10,200}"),
    ("ai-provider-key", "AI provider secret key", "high",
     r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{32,200}"),
    ("jwt", "Hard-coded JSON Web Token", "medium",
     r"\beyJ[A-Za-z0-9_\-]{10,2000}\.eyJ[A-Za-z0-9_\-]{10,4000}\.[A-Za-z0-9_\-]{10,1000}"),
]
TOKEN_RULES = [(r, t, s, re.compile(p)) for r, t, s, p in TOKEN_RULES]

CONNECTION = re.compile(
    r"\b[a-zA-Z][a-zA-Z0-9+.\-]{1,15}://[^\s:/@'\"]{0,64}:(?P<value>[^\s@'\"/]{3,128})@[^\s'\"]+")

_KEYWORD = (r"(?:password|passwd|pwd|secret|token|api[_\-]?key|apikey|access[_\-]?key|"
            r"private[_\-]?key|client[_\-]?secret)")
ASSIGNMENT = re.compile(
    r"(?i)\b[\w.\-]{0,40}" + _KEYWORD + r"[\w.\-]{0,40}[\"']?\s*(?::=|=>|[:=])\s*"
    r"(?:b|f|r)?[\"'](?P<value>[^\"'\r\n]{6,200})[\"']")
UNQUOTED = re.compile(
    r"(?i)^\s*(?:-\s*)?(?:export\s+|set\s+|ENV\s+)?[\w.\-]{0,40}" + _KEYWORD +
    r"[\w.\-]{0,40}\s*[:=]\s*(?P<value>[^\s#'\"]{6,200})\s*$")

UNQUOTED_EXTENSIONS = {".env", ".ini", ".cfg", ".conf", ".properties", ".yml", ".yaml",
                       ".toml", ".sh", ".ps1", ".bat", ""}

PLACEHOLDER = re.compile(
    r"(?i)(change[_\-]?me|example|placeholder|your[_\-]|xxxx|\*\*\*\*|<[^>]*>|\$\{|\{\{|%\(|%s|"
    r"process\.env|os\.environ|getenv|^\$|^(password|passwd|secret|token|none|null|true|false|"
    r"undefined)$|^\.+$)")

NOT_A_SECRET_KEY = re.compile(r"(?i)(name|file|path|dir|url|uri|endpoint|type|expiry|expires|ttl|length|field|header|prefix|algorithm|env)[\"']?\s*(?::=|=>|[:=])\s*(?:b|f|r)?[\"']?$")
NOT_A_SECRET_VALUE = re.compile(r"^(\.{0,2}/[\w\-./]+|https?://[^@]*)$")

DUMMY_WORDS = {"pass", "password", "passwd", "pwd", "secret", "token"}
DUMMY_URL = re.compile(r"://(?:user|username|usr)[^/]*:|@(?:[\w\-]+\.)*(?:example\.(?:com|org|net)|localhost|127\.0\.0\.1|host|proxy|hostname)\b", re.I)
LOW_TRUST_PATH = re.compile(r"(?i)(^|/)(tests?|testing|docs?|examples?|fixtures|samples?)/|(^|/)test_[^/]*$|\.(md|rst)$")

PRIVATE_BEGIN = re.compile(r"-----BEGIN [A-Z ]{0,20}PRIVATE KEY(?: BLOCK)?-----")
PRIVATE_END = re.compile(r"-----END [A-Z ]{0,20}PRIVATE KEY(?: BLOCK)?-----")

EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]{1,64}@(?!openssh\.com|libssh\.org)[A-Za-z0-9.\-]{1,120}\.[A-Za-z]{2,12}\b")
NIC_OLD = re.compile(r"\b\d{9}[VvXx]\b")
NIC_NEW = re.compile(r"\b(?:19|20)\d{10}\b")
CARD = re.compile(r"\b(?:\d[ \-]?){12,18}\d\b")
DATA_EXTENSIONS = {".csv", ".tsv", ".sql", ".json", ".txt", ".log", ".xml"}

LONG_TOKEN = re.compile(r"(?<=[\"'=:])\s?([A-Za-z0-9+/_\-]{24,400}={0,2})")


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:20]


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def luhn_ok(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1 or digits[0] not in (2, 3, 4, 5, 6):
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def mask(value: str, keep: int = 0) -> str:
    return f"{value[:keep]}****[hidden, {len(value)} chars]"


def _mask_group(pattern, text, group="value", keep=0):
    def repl(m):
        value = m.group(group)
        if PLACEHOLDER.search(value) or "****[hidden" in value:
            return m.group(0)
        start, end = m.start(group) - m.start(0), m.end(group) - m.start(0)
        return m.group(0)[:start] + mask(value, keep) + m.group(0)[end:]
    return pattern.sub(repl, text)


def redact_private_keys(text: str) -> str:
    """Hide private key bodies while keeping the number of lines unchanged."""
    if "PRIVATE KEY" not in text:
        return text
    lines = text.split("\n")
    inside = False
    for i, line in enumerate(lines):
        begin = PRIVATE_BEGIN.search(line)
        if begin:
            end = PRIVATE_END.search(line, begin.end())
            if end:  # whole key on one line, e.g. with literal \n separators
                lines[i] = line[:begin.end()] + "[key hidden]" + line[end.start():]
            else:
                inside = True
                lines[i] = line[:begin.end()]
        elif inside:
            if PRIVATE_END.search(line):
                inside = False
            else:
                lines[i] = "[key hidden]"
    return "\n".join(lines)


def redact_text(text: str) -> str:
    text = redact_private_keys(text)
    for _, _, _, pattern in TOKEN_RULES:
        text = pattern.sub(lambda m: mask(m.group(0), 4), text)
    text = _mask_group(CONNECTION, text)
    text = _mask_group(ASSIGNMENT, text)
    text = "\n".join(_mask_group(UNQUOTED, line) for line in text.split("\n"))
    text = EMAIL.sub("[email hidden]", text)
    text = NIC_OLD.sub("[NIC hidden]", text)
    text = NIC_NEW.sub("[NIC hidden]", text)
    text = CARD.sub(lambda m: "[card hidden]" if luhn_ok(m.group(0)) else m.group(0), text)

    def long_token(m):
        value = m.group(1)
        if any(c.isdigit() for c in value) and any(c.isalpha() for c in value) and entropy(value) >= 4.2:
            return m.group(0).replace(value, mask(value))
        return m.group(0)

    return LONG_TOKEN.sub(long_token, text)


def _evidence(line: str) -> str:
    return redact_text(line.strip())[:220]


def scan_secrets(path: str, text: str, ext: str) -> list:
    findings = []
    lines = text.split("\n")

    for index, line in enumerate(lines):
        if not PRIVATE_BEGIN.search(line):
            continue
        body = []
        for follow in lines[index:index + 200]:
            body.append(follow)
            if PRIVATE_END.search(follow):
                break
        inner = PRIVATE_END.sub("", PRIVATE_BEGIN.sub("", "".join(body)))
        material = re.sub(r"\\n|[^A-Za-z0-9+/=]", "", inner)
        if len(material) >= 40:
            findings.append(Finding(
                "secret", "private-key", "Private key stored in the project", "critical", path,
                index + 1, "-----BEGIN ... PRIVATE KEY----- [key hidden]",
                "Treat this key as stolen: create a new key pair, replace the certificate or "
                "authorised key, and keep private keys out of the repository.",
                fingerprint=fingerprint(material)))

    for number, raw in enumerate(lines, 1):
        line = raw[:MAX_LINE]
        taken = []  # spans already reported on this line

        def overlaps(start, end):
            return any(start < b and end > a for a, b in taken)

        for rule, title, severity, pattern in TOKEN_RULES:
            for m in pattern.finditer(line):
                if "EXAMPLE" in m.group(0) or overlaps(*m.span()):
                    continue
                taken.append(m.span())
                findings.append(Finding("secret", rule, title, severity, path, number,
                                        _evidence(line), ROTATE, fingerprint=fingerprint(m.group(0))))

        generic = [("connection-string", "Password inside a connection string", "high", CONNECTION),
                   ("hardcoded-secret", "Hard-coded password or secret", "high", ASSIGNMENT)]
        if ext in UNQUOTED_EXTENSIONS:
            generic.append(("config-secret", "Password or secret in a config file", "high", UNQUOTED))
        for rule, title, severity, pattern in generic:
            for m in pattern.finditer(line):
                value = m.group("value")
                if overlaps(*m.span("value")) or PLACEHOLDER.search(value):
                    continue
                if rule != "connection-string" and (
                        " " in value or entropy(value) < 2.0 or NOT_A_SECRET_VALUE.match(value)
                        or NOT_A_SECRET_KEY.search(line[m.start():m.start("value")])):
                    continue
                if rule == "connection-string" and value.lower() in DUMMY_WORDS and DUMMY_URL.search(m.group(0)):
                    continue
                if rule == "config-secret" and (value.startswith(("{", "[", "(")) or "(" in value):
                    continue
                taken.append(m.span("value"))
                finding = Finding("secret", rule, title, severity, path, number,
                                  _evidence(line), ROTATE, fingerprint=fingerprint(value))
                if LOW_TRUST_PATH.search(path):
                    finding.severity = "medium"
                    finding.note = "Found in a test, example or documentation file. Check whether it is real."
                findings.append(finding)
    return findings


def scan_pii(path: str, text: str, ext: str) -> list:
    """One finding per kind of personal data per data file."""
    if ext not in DATA_EXTENSIONS:
        return []
    fix = ("Remove real personal data from the project. Use made-up test data, or encrypt the "
           "file and limit who can read it.")
    kinds = [
        ("pii-card", "Payment card numbers", "critical",
         [m for m in CARD.finditer(text) if luhn_ok(m.group(0))], 1),
        ("pii-nic", "Values that look like Sri Lankan NIC numbers", "high",
         list(NIC_OLD.finditer(text)), 1),
        ("pii-nic-new", "Values that look like 12-digit NIC numbers", "medium",
         list(NIC_NEW.finditer(text)), 3),
        ("pii-email", "Bulk email addresses", "medium", list(EMAIL.finditer(text)), 5),
    ]
    findings = []
    for rule, title, severity, matches, minimum in kinds:
        if len(matches) < minimum:
            continue
        line = text.count("\n", 0, matches[0].start()) + 1
        findings.append(Finding("pii", rule, f"{title}: {len(matches)} found", severity, path, line,
                                f"{len(matches)} values (hidden)", fix,
                                fingerprint=fingerprint(path + rule)))
    return findings
