"""Write the results as HTML, JSON, SARIF and a CycloneDX cryptography bill of materials."""
import datetime
import hashlib
import json
import uuid
from pathlib import Path
from urllib.parse import quote

from .html_report import to_html
from .plan import to_csv, to_plan


def project_name(result) -> str:
    return Path(result.root).name or "project"   # never the full path: it can contain a user name


def to_json(result) -> dict:
    return {
        "tool": "TwinClock", "version": result.version, "project": project_name(result),
        "scanned_at": result.scanned_at, "grade": result.grade, "summary": result.summary,
        "actions": result.actions, "connections": result.connections,
        "assumptions": dict(result.assumptions.as_dict(), data_years=result.data_years,
                            data_years_reason=result.data_years_reason),
        "stats": result.stats, "ai_status": result.ai_status, "notes": result.notes,
        "agent_log": result.agent_log, "comparison": result.comparison,
        "findings": [f.public() for f in result.findings],
    }


def to_sarif(result) -> dict:
    rules, index, results = [], {}, []
    levels = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    for f in result.findings:
        if f.category == "ready":
            continue
        if f.rule not in index:
            index[f.rule] = len(rules)
            rules.append({"id": f.rule, "name": f.rule,
                          "shortDescription": {"text": f.title.split(" (deleted")[0]},
                          "help": {"text": f.fix}})
        dismissed = f.verdict == "likely-false-positive"
        suppressed = {"suppressions": [{"kind": "external",
                      "justification": f.ignore_reason or "Listed in .twinclockignore"}]} if f.ignored else {}
        results.append({
            **suppressed,
            "ruleId": f.rule, "ruleIndex": index[f.rule],
            "level": "note" if dismissed else levels[f.severity],
            "message": {"text": f"{f.title}. {f.ai_fix or f.fix}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(f.path)},
                                                "region": {"startLine": max(1, f.line)}}}],
            "partialFingerprints": {"twinclock/v1": hashlib.sha256(f.key.encode()).hexdigest()[:32]},
            "properties": {"clock": f.clock, "aiVerdict": f.verdict or "not-reviewed"},
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "TwinClock", "version": result.version, "rules": rules}},
                      "results": results}]}


def _primitive(f) -> str:
    name = f.algorithm.upper()
    if "MLKEM" in name.replace("-", "").replace("_", "") or "KYBER" in name or "SNTRUP" in name:
        return "kem"
    if f.category == "ready" or f.usage == "signature":
        return "signature"
    if f.usage == "hash":
        return "hash"
    if f.rule in ("weak-cipher", "weak-ecb"):
        return "block-cipher"
    if f.usage == "confidentiality":
        return "key-agree" if "DH" in name else "pke"
    return "unknown"


def crypto_assets(result):
    """Group cryptography findings into an inventory."""
    assets = {}
    for f in result.findings:
        if f.category not in ("quantum", "weak", "ready") or not f.algorithm or f.rule.startswith("tls-old"):
            continue
        name = f"{f.algorithm}-{f.key_bits}" if f.key_bits and f.algorithm in ("RSA", "DSA") else f.algorithm
        asset = assets.setdefault((name, _primitive(f), f.category), {"finding": f, "places": []})
        asset["places"].append((f.path, f.line))
    return assets


def to_cbom(result) -> dict:
    components = []
    for number, ((name, primitive, category), asset) in enumerate(sorted(crypto_assets(result).items()), 1):
        f = asset["finding"]
        properties = {"primitive": primitive}
        if f.key_bits:
            properties["parameterSetIdentifier"] = str(f.key_bits)
        if category == "quantum":
            properties["nistQuantumSecurityLevel"] = 0
        components.append({
            "type": "cryptographic-asset", "bom-ref": f"crypto-{number}", "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": properties},
            "evidence": {"occurrences": [{"location": p, "line": max(1, line)} for p, line in asset["places"]]},
        })
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "tools": {"components": [{"type": "application", "name": "TwinClock", "version": result.version}]},
                "component": {"type": "application", "bom-ref": "project", "name": project_name(result)}},
            "components": components}


def write_reports(result, out_dir) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.html").write_text(to_html(result), encoding="utf-8")
    for name, data in (("report.json", to_json(result)), ("report.sarif", to_sarif(result)),
                       ("cbom.cdx.json", to_cbom(result))):
        (out / name).write_text(json.dumps(data, indent=2), encoding="utf-8")
    (out / "migration-plan.md").write_text(to_plan(result), encoding="utf-8")
    (out / "findings.csv").write_text(to_csv(result), encoding="utf-8-sig", newline="")
    return out / "report.html"
