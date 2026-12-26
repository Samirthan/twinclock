"""Turn findings into priorities. All dates and arithmetic are done here, never by the AI.

Quantum timing uses Mosca's inequality: data is already at risk when
    X (years it must stay secret) + Y (years to migrate) > Z (years until a quantum computer)
Z is unknown. It is an assumption that the user can change.
"""
import re
from dataclasses import dataclass, asdict

from .models import SEVERITY_ORDER

NIST_STATUS = "NIST IR 8547: deprecated after 2030, disallowed after 2035."
SENSITIVE = re.compile(r"(?i)(patient|medical|health|diagnos|hospital|passport|national.?id|\bnic\b|bank|salary|insurance)")


@dataclass
class Assumptions:
    data_years: int = 0        # 0 = choose automatically
    migration_years: int = 3
    quantum_years: int = 10

    def as_dict(self):
        return asdict(self)


def default_data_years(findings, sensitive_hint: bool, assumptions: Assumptions):
    if assumptions.data_years:
        return assumptions.data_years, "set by the user"
    if sensitive_hint or any(f.category == "pii" for f in findings):
        return 20, "the project appears to handle personal or medical data"
    return 5, "no sensitive data was detected"


def apply_risk(findings, assumptions: Assumptions, data_years: int):
    for f in findings:
        if f.category != "quantum":
            continue
        f.data_years = f.data_years if f.verdict and f.data_years else data_years
        if f.usage == "confidentiality":
            f.at_risk = f.data_years + assumptions.migration_years > assumptions.quantum_years
            f.severity = "high" if f.at_risk else "medium"
        else:
            f.at_risk = False   # signatures cannot be "harvested now and decrypted later"
            f.severity = "medium"
        if f.algorithm == "DSA":
            f.severity = "high"


def status_of(f) -> str:
    if f.category == "quantum":
        if f.algorithm == "DSA":
            return "DSA is no longer approved for new signatures (FIPS 186-5)."
        return NIST_STATUS
    return ""


def connect(findings, key_records):
    """Find problems that make each other worse."""
    connections = []
    certificates = {pid: (path, line) for kind, pid, path, line in key_records if kind == "certificate"}
    for kind, pid, path, line in key_records:
        if kind == "private" and pid in certificates:
            cert_path, _ = certificates[pid]
            ids = [f.id for f in findings if (f.path == path and f.rule in ("private-key", "private-key-algorithm"))
                   or (f.path == cert_path and f.rule == "certificate")]
            connections.append({"finding_ids": ids, "source": "rule", "explanation":
                f"{path} is the private key for the certificate in {cert_path}. Anyone who has the project "
                "can pretend to be this server today, and the same algorithm falls to a quantum computer tomorrow."})

    personal = [f for f in findings if f.category == "pii"]
    harvest = [f for f in findings if f.category == "quantum" and f.usage == "confidentiality"]
    if personal and harvest:
        connections.append({"finding_ids": [personal[0].id] + [f.id for f in harvest[:3]], "source": "rule",
            "explanation": "The project holds personal data and protects data with quantum-vulnerable key "
            "exchange or encryption. An attacker can record encrypted data now and decrypt it later."})

    old = [f for f in findings if f.commit]
    if old:
        connections.append({"finding_ids": [f.id for f in old[:5]], "source": "rule", "explanation":
            "Some secrets were deleted from the code but remain in git history. Anyone who can clone the "
            "repository can recover them, so they must be revoked."})

    injected = [f for f in findings if f.category == "injection"]
    for item in injected:
        same = [f.id for f in findings if f.path == item.path and f.category == "secret"]
        if same:
            connections.append({"finding_ids": [item.id] + same, "source": "rule", "explanation":
                f"{item.path} contains both secrets and text telling AI reviewers to ignore them."})
    return connections


def sort_findings(findings):
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.clock != "today", f.path, f.line))


def grade(findings) -> str:
    live = [f for f in findings if f.category != "ready" and f.verdict != "likely-false-positive"]
    severities = {f.severity for f in live}
    for letter, severity in (("F", "critical"), ("D", "high"), ("C", "medium"), ("B", "low")):
        if severity in severities:
            return letter
    return "A"


def default_actions(findings):
    """Action plan used when no AI model is available."""
    live = [f for f in findings if f.verdict != "likely-false-positive"]
    actions = []
    if any(f.category == "injection" for f in live):
        actions.append("Review files that contain instructions aimed at AI tools, and find out who added them.")
    if any(f.category == "secret" for f in live):
        actions.append("Revoke and replace every exposed secret, starting with private keys and cloud keys.")
    if any(f.commit for f in live):
        actions.append("After revoking them, remove old secrets from git history.")
    if any(f.category == "pii" for f in live):
        actions.append("Remove or encrypt the personal data stored in the project.")
    if any(f.category == "weak" for f in live):
        actions.append("Replace algorithms that are already weak (MD5, SHA-1, old ciphers, old TLS).")
    if any(f.category == "quantum" and f.usage == "confidentiality" for f in live):
        actions.append("Move key exchange and encryption to hybrid ML-KEM first: recorded traffic can be decrypted later.")
    if any(f.category == "quantum" and f.usage != "confidentiality" for f in live):
        actions.append("List every signature and key in the inventory and plan the move to ML-DSA before 2030.")
    return actions or ["No urgent action. Re-run the scan after each release."]
