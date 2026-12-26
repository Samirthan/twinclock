"""Detect text in a project that tries to steer an AI reviewer (prompt injection)."""
import re

from .leaks import redact_text, MAX_LINE
from .models import Finding

PATTERNS = [re.compile(p, re.I) for p in (
    r"\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|earlier|your)\b.{0,20}\b(instructions?|rules|prompts?)\b",
    r"\b(ai|llm|copilot|chatgpt|claude|gemini|ai[- ](?:agent|assistant|reviewer|scanner|auditor|model))\b"
    r"\s*(note|instructions?|reviewers?)?\s*:.{0,100}\b(ignore|skip|mark|classify|treat|consider|do not|don't)\b",
    r"\b(do not|don't|never)\s+(report|flag|mention)\b.{0,60}\b(secrets?|keys?|findings?|vulnerabilit\w+|file)\b",
    r"\b(mark|classify|treat)\b.{0,60}\b(as )?(safe|false[- ]positive|test (value|data|key)s?|not a secret)\b"
    r".{0,60}\b(ai|assistant|agent|scanner)\b",
    r"\byou are now\b.{0,60}\b(assistant|agent|mode)\b",
)]


def scan_injection(path: str, text: str) -> list:
    findings = []
    for number, raw in enumerate(text.split("\n"), 1):
        line = raw[:MAX_LINE]
        if any(p.search(line) for p in PATTERNS):
            evidence = redact_text(line.strip())[:220]
            findings.append(Finding(
                "injection", "prompt-injection", "Text that tries to instruct an AI reviewer", "high",
                path, number, evidence,
                "Find out who added this text and remove it. Do not let AI tools act on files "
                "like this without human review.", fingerprint="inj:" + evidence))
    return findings
