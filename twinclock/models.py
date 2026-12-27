"""Shared data types."""
from dataclasses import dataclass, asdict

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    category: str          # secret | pii | quantum | weak | ready | injection
    rule: str
    title: str
    severity: str
    path: str
    line: int
    evidence: str          # always redacted
    fix: str
    algorithm: str = ""
    usage: str = ""        # confidentiality | signature | hash | unknown
    key_bits: int = 0
    commit: str = ""       # set when the secret survives only in git history
    note: str = ""
    fingerprint: str = ""  # used in memory only, never written to a report
    id: str = ""
    key: str = ""          # stable identity, used to compare two scans
    verdict: str = ""      # confirmed | likely-false-positive | needs-review
    ai_reason: str = ""
    ai_fix: str = ""
    data_years: int = 0
    evidence_verified: bool = False
    at_risk: bool = False
    ref: str = ""          # short stable id used in .twinclockignore
    ignored: bool = False  # the project owner listed it in .twinclockignore
    ignore_reason: str = ""

    @property
    def live(self) -> bool:
        """A real, open problem: it counts towards the grade and the action plan."""
        return (self.category != "ready" and not self.ignored
                and self.verdict != "likely-false-positive")

    @property
    def clock(self) -> str:
        if self.category == "quantum":
            return "tomorrow"
        if self.category == "ready":
            return "ready"
        return "today"

    def public(self) -> dict:
        data = asdict(self)
        data.pop("fingerprint")
        data["clock"] = self.clock
        return data
