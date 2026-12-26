"""Write the results as HTML, JSON, SARIF and a CycloneDX cryptography bill of materials."""
import datetime
import hashlib
import html
import json
import uuid
from pathlib import Path
from urllib.parse import quote

from .risk import status_of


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
        results.append({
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


# --- HTML -----------------------------------------------------------------------

CSS = """
:root{--bg:#f4f5f7;--card:#fff;--ink:#161a22;--mute:#5d6675;--line:#e1e4ea;--code:#f0f2f5;
--today:#c2410c;--tomorrow:#5b46d6;--ok:#15803d;--crit:#b91c1c;--high:#c2410c;--med:#a16207;--low:#2563eb}
@media (prefers-color-scheme:dark){:root{--bg:#0d1016;--card:#161b24;--ink:#e8ebf1;--mute:#9aa3b5;
--line:#262d3a;--code:#0f131b;--today:#fb923c;--tomorrow:#a594ff;--ok:#4ade80;--crit:#f87171;
--high:#fb923c;--med:#facc15;--low:#60a5fa}}
a{color:var(--low)}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:980px;margin:0 auto;padding:24px 16px 64px}
h1{margin:0;font-size:28px;letter-spacing:-.02em}h2{font-size:18px;margin:34px 0 12px}
.mute{color:var(--mute);font-size:13px}.top{display:flex;justify-content:space-between;align-items:center;gap:16px}
.grade{font-size:40px;font-weight:800;width:72px;height:72px;border-radius:16px;display:grid;place-items:center;
border:3px solid currentColor;flex:none}
.gA,.gB{color:var(--ok)}.gC{color:var(--med)}.gD{color:var(--high)}.gF{color:var(--crit)}
.clocks{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px}
.clock{border-top:4px solid var(--today)}.clock.t2{border-top-color:var(--tomorrow)}
.big{font-size:44px;font-weight:800;line-height:1.1;font-variant-numeric:tabular-nums}
.today .big{color:var(--today)}.t2 .big{color:var(--tomorrow)}
ol,ul{padding-left:22px;margin:8px 0}li{margin:6px 0}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px}
button{font:inherit;cursor:pointer;border:1px solid var(--line);background:var(--card);color:var(--ink);
border-radius:999px;padding:5px 14px}button[aria-pressed=true]{background:var(--ink);color:var(--bg)}
details{background:var(--card);border:1px solid var(--line);border-radius:12px;margin:8px 0}
summary{cursor:pointer;padding:12px 14px;display:flex;flex-wrap:wrap;gap:8px;align-items:center}
summary b{font-weight:600}.body{padding:0 14px 14px}.path{font:12px ui-monospace,Consolas,monospace;
color:var(--mute);overflow-wrap:anywhere}
.tag{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;border:1px solid currentColor;
border-radius:6px;padding:1px 7px}
.critical{color:var(--crit)}.high{color:var(--high)}.medium{color:var(--med)}.low{color:var(--low)}.info{color:var(--ok)}
pre{background:var(--code);border-radius:8px;padding:10px;overflow-x:auto;font:12.5px ui-monospace,Consolas,monospace;
white-space:pre-wrap;overflow-wrap:anywhere}
.ai{border-left:3px solid var(--tomorrow);padding-left:10px;margin:10px 0}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:8px;
border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
input[type=range]{width:100%;accent-color:var(--tomorrow)}
@media (max-width:640px){.clocks{grid-template-columns:1fr}}
@media print{.filters,input{display:none}}
"""

JS = """
(function(){
var items=[].slice.call(document.querySelectorAll('.finding'));
var buttons=[].slice.call(document.querySelectorAll('[data-filter]'));
buttons.forEach(function(b){b.addEventListener('click',function(){
  var f=b.getAttribute('data-filter');
  buttons.forEach(function(x){x.setAttribute('aria-pressed',x===b)});
  items.forEach(function(i){
    var show=f==='all'||(f==='dismissed'?i.dataset.dismissed==='1':i.dataset.clock===f&&i.dataset.dismissed!=='1');
    i.style.display=show?'':'none';});
});});
function openTarget(){var t=location.hash&&document.getElementById(location.hash.slice(1));if(t&&t.tagName==='DETAILS'){t.open=true;t.scrollIntoView();}}
window.addEventListener('hashchange',openTarget);openTarget();
var z=document.getElementById('z');
function update(){
  var years=+z.value,y=+z.dataset.y,n=0,total=0;
  items.forEach(function(i){
    if(i.dataset.x===undefined)return;
    total++;var risk=+i.dataset.x+y>years;if(risk)n++;
    var tag=i.querySelector('.hndl');
    tag.textContent=risk?'harvest-now risk':'time to migrate';
    tag.className='tag hndl '+(risk?'high':'info');});
  document.getElementById('zv').textContent=years;
  document.getElementById('risk').textContent=n+' of '+total;
}
if(z){z.addEventListener('input',update);update();}
})();
"""


def _e(value) -> str:
    return html.escape(str(value), quote=True)


def _finding_html(f, assumptions) -> str:
    dismissed = f.verdict == "likely-false-positive"
    conf = f.category == "quantum" and f.usage == "confidentiality"
    attributes = f'data-clock="{f.clock}" data-dismissed="{int(dismissed)}"'
    if conf:
        attributes += f' data-x="{int(f.data_years)}"'
    tags = f'<span class="tag {f.severity}">{f.severity}</span>'
    if conf:
        tags += '<span class="tag hndl"></span>'
    if f.verdict:
        label = {"confirmed": "AI: confirmed", "likely-false-positive": "AI: likely false alarm",
                 "needs-review": "AI: needs a human"}[f.verdict]
        tags += f'<span class="tag">{label}</span>'
    body = f"<pre>{_e(f.evidence)}</pre>"
    if f.ai_reason:
        checked = " (quote checked against the file)" if f.evidence_verified else ""
        body += f'<div class="ai"><strong>AI assessment{checked}:</strong> {_e(f.ai_reason)}</div>'
    body += f"<p><strong>What to do:</strong> {_e(f.ai_fix or f.fix)}</p>"
    if f.ai_fix:
        body += f'<p class="mute">Standard advice: {_e(f.fix)}</p>'
    for extra in (status_of(f), f.note):
        if extra:
            body += f'<p class="mute">{_e(extra)}</p>'
    if f.commit:
        body += f'<p class="mute">Found in git commit {_e(f.commit)}.</p>'
    if conf:
        body += f'<p class="mute">Assumed: this data must stay secret for {int(f.data_years)} years.</p>'
    return (f'<details class="finding" id="{f.id}" {attributes}><summary>{tags}<b>{_e(f.title)}</b>'
            f'<span class="path">{f.id} &middot; {_e(f.path)}:{f.line}</span></summary>'
            f'<div class="body">{body}</div></details>')


def to_html(result) -> str:
    today_date = datetime.date.today()
    to_2030 = max(0, (datetime.date(2030, 12, 31) - today_date).days)
    to_2035 = max(0, (datetime.date(2035, 12, 31) - today_date).days)
    live = [f for f in result.findings if f.category != "ready" and f.verdict != "likely-false-positive"]
    today = [f for f in live if f.clock == "today"]
    tomorrow = [f for f in live if f.clock == "tomorrow"]
    serious = sum(1 for f in today if f.severity in ("critical", "high"))
    ready = sum(1 for f in result.findings if f.category == "ready")
    a = result.assumptions

    parts = [f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline';script-src 'unsafe-inline';form-action 'none'">
<title>TwinClock report: {_e(project_name(result))}</title><style>{CSS}</style></head><body><main>
<div class="top"><div><h1>TwinClock</h1><div class="mute">{_e(project_name(result))} &middot; {result.stats.get('files', 0)} files &middot; {_e(result.scanned_at)}</div></div>
<div class="grade g{result.grade}" title="Grade">{result.grade}</div></div>
<div class="clocks">
<section class="card clock today"><strong>Clock 1: today</strong><div class="big">{len(today)}</div>
<div>problems that can be abused now ({serious} critical or high)</div></section>
<section class="card clock t2"><strong>Clock 2: tomorrow</strong><div class="big">{len(tomorrow)}</div>
<div>uses of quantum-vulnerable cryptography</div>
<div class="mute">NIST deprecates them after 2030 ({to_2030:,} days left) and disallows them after 2035 ({to_2035:,} days left). {ready} quantum-ready item(s) found.</div></section>
</div>
<p>{_e(result.summary)}</p>
<p class="mute">{_e(result.ai_status)}</p>"""]

    if result.comparison:
        c = result.comparison
        parts.append(f'<div class="card"><strong>Since the last scan:</strong> {c["fixed"]} fixed, '
                     f'{c["remaining"]} remaining, {c["new"]} new. Grade {_e(c["previous_grade"])} &rarr; {result.grade}.</div>')

    parts.append("<h2>Do these first</h2><ol>" + "".join(f"<li>{_e(x)}</li>" for x in result.actions) + "</ol>")

    if result.connections:
        parts.append("<h2>How the problems connect</h2>")
        for c in result.connections:
            links = " ".join(f'<a href="#{_e(i)}">{_e(i)}</a>' for i in c["finding_ids"])
            who = "Found by the AI agent" if c["source"] == "ai" else "Found by rule"
            parts.append(f'<div class="card" style="margin:8px 0">{_e(c["explanation"])}'
                         f'<div class="mute">{who}: {links}</div></div>')

    if any(f.category == "quantum" and f.usage == "confidentiality" for f in result.findings):
        parts.append(f"""<h2>When will the quantum computer arrive?</h2><div class="card">
<label for="z">In <strong id="zv">{a.quantum_years}</strong> years (your assumption; nobody knows the real date)</label>
<input id="z" type="range" min="3" max="30" value="{a.quantum_years}" data-y="{a.migration_years}">
<div><strong id="risk"></strong> encryption and key-exchange uses are already exposed to
&ldquo;harvest now, decrypt later&rdquo;.</div>
<div class="mute">Rule (Mosca): years the data must stay secret + {a.migration_years} years to migrate &gt; years until a quantum computer.
Default data lifetime {result.data_years} years because {_e(result.data_years_reason)}.</div></div>""")

    dismissed = sum(1 for f in result.findings if f.verdict == "likely-false-positive")
    parts.append('<h2>Findings</h2><div class="filters">'
                 '<button data-filter="all" aria-pressed="true">All</button>'
                 '<button data-filter="today" aria-pressed="false">Today</button>'
                 '<button data-filter="tomorrow" aria-pressed="false">Tomorrow</button>'
                 '<button data-filter="ready" aria-pressed="false">Quantum-ready</button>'
                 f'<button data-filter="dismissed" aria-pressed="false">AI false alarms ({dismissed})</button></div>')
    parts += [_finding_html(f, a) for f in result.findings]
    if not result.findings:
        parts.append('<div class="card">Nothing found by these checks.</div>')

    assets = crypto_assets(result)
    if assets:
        rows = ""
        for (name, primitive, category), asset in sorted(assets.items()):
            state = {"quantum": "Quantum-vulnerable", "weak": "Weak today", "ready": "Quantum-ready"}[category]
            places = ", ".join(f"{p}:{n}" for p, n in asset["places"][:6])
            rows += f"<tr><td>{_e(name)}</td><td>{_e(primitive)}</td><td>{state}</td><td class='path'>{_e(places)}</td></tr>"
        parts.append('<h2>Cryptography inventory</h2><div class="card"><table><tr><th>Algorithm</th><th>Type</th>'
                     f'<th>Status</th><th>Where</th></tr>{rows}</table></div>')

    if result.agent_log:
        parts.append('<h2>What the AI agent did</h2><details><summary>Show the steps</summary><div class="body"><ul>'
                     + "".join(f"<li>{_e(x)}</li>" for x in result.agent_log) + "</ul></div></details>")

    notes = "".join(f"<li>{_e(n)}</li>" for n in result.notes)
    parts.append(f"""<h2>Limits</h2><ul class="mute">{notes}
<li>TwinClock looks for known patterns. It can miss problems and can raise false alarms. A clean report does not prove a project is secure.</li>
<li>Secrets are hidden in this report and are never tested against any live service.</li></ul>
</main><script>{JS}</script></body></html>""")
    return "".join(parts)


def write_reports(result, out_dir) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.html").write_text(to_html(result), encoding="utf-8")
    for name, data in (("report.json", to_json(result)), ("report.sarif", to_sarif(result)),
                       ("cbom.cdx.json", to_cbom(result))):
        (out / name).write_text(json.dumps(data, indent=2), encoding="utf-8")
    return out / "report.html"
