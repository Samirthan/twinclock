"""The HTML report: two clock dials, a timeline and the findings.

It is one self-contained file. A Content Security Policy allows only the exact style and script
below (by their hash), so text from a scanned project can never run, even if escaping failed.
"""
import base64
import datetime
import hashlib
import html
import math

from .guides import guide_for
from .risk import status_of

STYLE = """
:root{--bg:#eef1f6;--panel:#fff;--ink:#182033;--mute:#55607a;--line:#d6dce8;--code:#f2f4f9;
--today:#c2410c;--tomorrow:#5b46d6;--soft:#8b7cf0;--ok:#15803d;--crit:#8f1322;--high:#d1480b;--med:#e39b2c;--low:#9aa6bd;--link:#1d4ed8;
--gf:#b91c1c;--gd:#c2410c;--gc:#8a6100}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#11182a;--panel:#1a2238;--ink:#e7eaf3;
--mute:#a2acc6;--line:#2e3a59;--code:#131a2d;--today:#fb923c;--tomorrow:#a594ff;--soft:#7363d6;--ok:#4ade80;
--crit:#f0506e;--high:#fb923c;--med:#fde047;--low:#7c87a3;--link:#7db4ff;--gf:#f87171;--gd:#fb923c;--gc:#facc15}}
:root[data-theme=dark]{--bg:#11182a;--panel:#1a2238;--ink:#e7eaf3;--mute:#a2acc6;--line:#2e3a59;--code:#131a2d;
--today:#fb923c;--tomorrow:#a594ff;--soft:#7363d6;--ok:#4ade80;--crit:#f0506e;--high:#fb923c;--med:#fde047;--low:#7c87a3;--link:#7db4ff;--gf:#f87171;--gd:#fb923c;--gc:#facc15}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1040px;margin:0 auto;padding:20px 16px 72px}
h1,h2,h3,.num,.grade,.brand{font-family:Bahnschrift,"DIN Alternate","Roboto Condensed","Segoe UI",system-ui,sans-serif}
h2{font-size:21px;margin:36px 0 12px}h3{font-size:16px;margin:0 0 8px}
a{color:var(--link)}code,pre,.path{font-family:ui-monospace,Consolas,monospace}
.mute{color:var(--mute);font-size:13.5px}
header{display:flex;flex-wrap:wrap;gap:10px 24px;align-items:center;margin-bottom:18px}
.brand{display:flex;align-items:center;gap:9px;font-size:24px;font-weight:700}
.meta{display:flex;flex-wrap:wrap;gap:4px 18px;color:var(--mute);font-size:13.5px;flex:1}
.tools{display:flex;gap:8px}
button,.button{font:inherit;font-size:14px;cursor:pointer;border:1px solid var(--line);background:var(--panel);
color:var(--ink);border-radius:8px;padding:5px 13px;text-decoration:none;display:inline-block}
button[aria-pressed=true]{background:var(--ink);border-color:var(--ink);color:var(--bg)}
button:focus-visible,a:focus-visible,summary:focus-visible,input:focus-visible{outline:2px solid var(--link);outline-offset:2px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px}
.verdict{display:flex;gap:20px;align-items:center}
.verdict p{margin:0 0 4px}.verdict .lead{font-size:18px;line-height:1.45}
.grade{font-size:52px;font-weight:700;width:92px;height:92px;border-radius:50%;display:grid;place-items:center;
border:6px solid currentColor;flex:none}
.gA,.gB{color:var(--ok)}.gC{color:var(--gc)}.gD{color:var(--gd)}.gF{color:var(--gf)}
.clocks{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:14px}
.clock{display:flex;flex-wrap:wrap;gap:14px;align-items:center;justify-content:center}
.clock h3{width:100%;font-size:19px}.today h3{color:var(--today)}.tomorrow h3{color:var(--tomorrow)}
.dial{width:190px;height:190px;flex:none}
.tick{stroke:var(--mute);stroke-width:1;opacity:.45}.tick.major{stroke-width:2;opacity:.9}
.track{fill:none;stroke:var(--line);stroke-width:14}
.seg{fill:none;stroke-width:14}
.s-critical{stroke:var(--crit)}.s-high{stroke:var(--high)}.s-medium{stroke:var(--med)}.s-low{stroke:var(--low)}
.s-harvest{stroke:var(--tomorrow)}.s-later{stroke:var(--soft)}
.f-critical{fill:var(--crit)}.f-high{fill:var(--high)}.f-medium{fill:var(--med)}.f-low{fill:var(--low)}
.f-harvest{fill:var(--tomorrow)}.f-later{fill:var(--soft)}.f-ok{fill:var(--ok)}
.num{font-size:50px;font-weight:700;fill:var(--ink);text-anchor:middle}
.cap{font-size:11.5px;fill:var(--mute);text-anchor:middle}
.legend{list-style:none;margin:0;padding:0;flex:1;min-width:170px;font-size:14px}
.legend li{display:flex;gap:8px;align-items:center;margin:5px 0}
.legend svg{width:11px;height:11px;flex:none}
ol{padding-left:22px;margin:0}ol li{margin:5px 0}
.timeline{display:block;width:100%;height:172px;font-size:12px;overflow:visible}
.timeline text{fill:var(--mute);paint-order:stroke;stroke:var(--panel);stroke-width:5px;stroke-linejoin:round}.timeline .strong{fill:var(--ink);font-weight:600}
.timeline .q{fill:var(--tomorrow);font-weight:700}
.axis{stroke:var(--line);stroke-width:2}.mark{stroke:var(--mute);stroke-width:1;stroke-dasharray:3 3}
.qline{stroke:var(--tomorrow);stroke-width:3}
.move{fill:var(--line)}.secret{fill:var(--soft)}.exposed{fill:var(--crit)}
.keys{display:flex;flex-wrap:wrap;gap:4px 18px;font-size:13px;margin:4px 0 10px}
.keys span{display:flex;gap:6px;align-items:center}.keys svg{width:11px;height:11px}
.f-move{fill:var(--line)}.f-secret{fill:var(--soft)}
input[type=range]{width:100%;accent-color:var(--tomorrow)}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px;align-items:center}
input[type=search]{font:inherit;flex:1;min-width:200px;padding:7px 12px;border-radius:8px;border:1px solid var(--line);
background:var(--panel);color:var(--ink)}
.list{background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow:hidden}
.finding{border-left:5px solid var(--line)}.finding+.finding{border-top:1px solid var(--line)}
.finding[data-severity=critical]{border-left-color:var(--crit)}.finding[data-severity=high]{border-left-color:var(--high)}
.finding[data-severity=medium]{border-left-color:var(--med)}.finding[data-severity=low]{border-left-color:var(--low)}
.finding[data-severity=info]{border-left-color:var(--ok)}
summary{cursor:pointer;padding:11px 14px;display:flex;flex-wrap:wrap;gap:6px 10px;align-items:center}
summary b{font-weight:600}.body{padding:0 16px 16px}
.path{font-size:12px;color:var(--mute);overflow-wrap:anywhere}
.tag{font-size:12px;font-weight:600;border:1px solid var(--line);border-radius:6px;padding:0 7px}
.tag.critical{border-color:var(--crit);background:var(--crit);color:var(--panel)}
.tag.high{border:2px solid var(--high)}.tag.medium{border:2px solid var(--med)}.tag.low{border:2px solid var(--low)}
.tag.info{border:2px solid var(--ok)}
pre{background:var(--code);border-radius:8px;padding:11px;margin:8px 0;font-size:12.5px;line-height:1.5;
white-space:pre-wrap;overflow-wrap:anywhere}
.ai{border-left:3px solid var(--tomorrow);padding-left:12px;margin:12px 0}
.guide{border:1px dashed var(--line);border-radius:10px;padding:12px 14px;margin:12px 0}
.copy{font-size:12px;padding:2px 10px}
.link{margin:8px 0}
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:14px}
table{min-width:560px}
th,td{text-align:left;padding:8px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:16px}
.hidden{display:none}
@media (max-width:760px){.clocks{grid-template-columns:1fr}.verdict{flex-direction:column;align-items:flex-start}}
@media print{.tools,.filters,.toolbar,input,.copy{display:none}body{background:#fff}
.panel,.list{break-inside:auto}.finding{break-inside:avoid}}
"""

SCRIPT = """
(function(){
var root=document.documentElement;
function all(s){return [].slice.call(document.querySelectorAll(s));}
function byId(i){return document.getElementById(i);}
try{var saved=localStorage.getItem('twinclock-theme');if(saved)root.setAttribute('data-theme',saved);}catch(e){}
byId('theme').addEventListener('click',function(){
  var dark=root.getAttribute('data-theme')?root.getAttribute('data-theme')==='dark':matchMedia('(prefers-color-scheme: dark)').matches;
  var next=dark?'light':'dark';root.setAttribute('data-theme',next);
  try{localStorage.setItem('twinclock-theme',next);}catch(e){}
});
byId('print').addEventListener('click',function(){window.print();});
var items=all('.finding'),buttons=all('[data-filter]'),search=byId('search'),filter='all';
function matches(i){
  if(filter==='all')return i.dataset.hidden!=='ignored';
  if(filter==='dismissed')return i.dataset.hidden==='dismissed';
  if(filter==='ignored')return i.dataset.hidden==='ignored';
  if(i.dataset.hidden)return false;
  if(filter==='serious')return i.dataset.severity==='critical'||i.dataset.severity==='high';
  return i.dataset.clock===filter;
}
function apply(){
  var text=search.value.toLowerCase(),shown=0;
  items.forEach(function(i){
    var show=matches(i)&&(!text||i.textContent.toLowerCase().indexOf(text)>=0);
    i.classList.toggle('hidden',!show);if(show)shown++;});
  byId('none').classList.toggle('hidden',shown>0);
}
buttons.forEach(function(b){b.addEventListener('click',function(){
  filter=b.getAttribute('data-filter');
  buttons.forEach(function(x){x.setAttribute('aria-pressed',x===b);});apply();});});
search.addEventListener('input',apply);apply();
byId('expand').addEventListener('click',function(){
  var open=items.some(function(i){return !i.open&&!i.classList.contains('hidden');});
  items.forEach(function(i){if(!i.classList.contains('hidden'))i.open=open;});
  this.textContent=open?'Close all':'Open all';
});
var before=[];
window.addEventListener('beforeprint',function(){before=all('details').map(function(d){var o=d.open;d.open=true;return o;});});
window.addEventListener('afterprint',function(){all('details').forEach(function(d,n){d.open=before[n];});});
all('.copy').forEach(function(b){b.addEventListener('click',function(){
  var source=byId(b.getAttribute('data-copy'));
  function done(word){b.textContent=word;setTimeout(function(){b.textContent='Copy';},1500);}
  try{navigator.clipboard.writeText(source.textContent).then(function(){done('Copied');},function(){done('Select and copy');});}
  catch(e){done('Select and copy');}
});});
function openTarget(){var t=location.hash&&byId(location.hash.slice(1));
  if(t&&t.tagName==='DETAILS'){t.classList.remove('hidden');t.open=true;t.scrollIntoView();}}
window.addEventListener('hashchange',openTarget);openTarget();

var slider=byId('z');
if(slider){
  var line=byId('timeline'),start=+line.dataset.start,end=+line.dataset.end,now=+line.dataset.now,
      x=+line.dataset.x,y=+line.dataset.y;
  function pct(v){return 2+(v-start)/(end-start)*96;}
  var update=function(){
    var z=+slider.value,q=now+z,n=0,total=0;
    items.forEach(function(i){
      if(i.dataset.x===undefined)return;
      var risk=+i.dataset.x+y>z,tag=i.querySelector('.hndl');
      if(!i.dataset.hidden){total++;if(risk)n++;}
      tag.textContent=risk?'harvest-now risk':'time to migrate';
      tag.className='tag hndl '+(risk?'high':'info');});
    byId('zv').textContent=z;byId('zyear').textContent=Math.round(q);
    byId('risk').textContent=n+' of '+total;
    ['qline','qlabel'].forEach(function(id){var e=byId(id),p=pct(q)+'%';
      if(id==='qline'){e.setAttribute('x1',p);e.setAttribute('x2',p);}else{e.setAttribute('x',p);
      e.setAttribute('text-anchor',pct(q)>78?'end':pct(q)<20?'start':'middle');}});
    var from=Math.max(q,now+y),to=now+y+x,bad=byId('exposed');
    bad.setAttribute('x',pct(Math.min(from,to))+'%');bad.setAttribute('width',Math.max(0,pct(to)-pct(Math.min(from,to)))+'%');
    byId('answer').textContent=to>q?'Data protected just before you finish migrating could be read for about '+
      Math.ceil(to-Math.max(q,now+y))+' years.':'You still have time, if you start the migration now.';
    var dial=byId('harvest');
    if(dial){
      var later=byId('later'),count=+dial.dataset.total,c=+dial.dataset.c,h=Math.min(n,count),gap=(h&&h<count)?3:0;
      var a=c*h/count,b=c-a;
      dial.setAttribute('stroke-dasharray',Math.max(0,a-gap)+' '+(c-Math.max(0,a-gap)));
      later.setAttribute('stroke-dasharray',Math.max(0,b-gap)+' '+(c-Math.max(0,b-gap)));
      later.setAttribute('stroke-dashoffset',-a);
      byId('n-harvest').textContent=h;byId('n-later').textContent=count-h;
    }
  };
  slider.addEventListener('input',update);update();
}
})();
"""


def _hash(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


POLICY = (f"default-src 'none'; style-src {_hash(STYLE)}; script-src {_hash(SCRIPT)}; "
          "base-uri 'none'; form-action 'none'")

LOGO = ('<svg width="34" height="24" viewBox="0 0 34 24" aria-hidden="true" fill="none" stroke-width="2.4">'
        '<circle cx="12" cy="12" r="9.5" stroke="#ea580c"/><circle cx="22" cy="12" r="9.5" stroke="#7c66ea"/>'
        '<path d="M12 7v5l3 2M22 7v5l-3 2" stroke="currentColor" stroke-linecap="round"/></svg>')


def _e(value) -> str:
    return html.escape(str(value), quote=True)


def _dot(kind):
    return f'<svg viewBox="0 0 10 10" aria-hidden="true"><rect class="f-{kind}" width="10" height="10" rx="3"/></svg>'


def _dial(segments, number, caption, ids=()):
    """segments: [(kind, count)]. `ids` lets the script update the ring."""
    radius = 74
    around = 2 * math.pi * radius
    total = sum(count for _, count in segments)
    parts = [f'<svg class="dial" viewBox="0 0 200 200" role="img" aria-label="{number} {caption}">']
    for tick in range(60):
        angle = math.radians(tick * 6)
        inner, major = (88, " major") if tick % 5 == 0 else (91, "")
        parts.append(f'<line class="tick{major}" x1="{100 + inner * math.sin(angle):.1f}" '
                     f'y1="{100 - inner * math.cos(angle):.1f}" x2="{100 + 96 * math.sin(angle):.1f}" '
                     f'y2="{100 - 96 * math.cos(angle):.1f}"/>')
    parts.append(f'<circle class="track" cx="100" cy="100" r="{radius}"/>')
    offset, visible = 0.0, sum(1 for _, count in segments if count)
    for index, (kind, count) in enumerate(segments):
        length = around * count / total if total else 0
        drawn = max(0, length - (3 if visible > 1 and count else 0))
        extra = f' id="{ids[index]}" data-total="{total}" data-c="{around:.2f}"' if ids and total else ""
        parts.append(f'<circle class="seg s-{kind}" cx="100" cy="100" r="{radius}" transform="rotate(-90 100 100)" '
                     f'stroke-dasharray="{drawn:.2f} {around - drawn:.2f}" stroke-dashoffset="{-offset:.2f}"{extra}/>')
        offset += length
    parts.append(f'<text class="num" x="100" y="111">{number}</text>'
                 f'<text class="cap" x="100" y="131">{caption}</text></svg>')
    return "".join(parts)


def _clocks(result):
    live = [f for f in result.findings if f.live]
    today = [f for f in live if f.clock == "today"]
    tomorrow = [f for f in live if f.clock == "tomorrow"]
    ready = sum(1 for f in result.findings if f.category == "ready")
    counts = [(s, sum(1 for f in today if f.severity == s)) for s in ("critical", "high", "medium", "low")]
    harvest = sum(1 for f in tomorrow if f.usage == "confidentiality" and f.at_risk)
    later = len(tomorrow) - harvest

    now = datetime.date.today()
    to_2030 = max(0, (datetime.date(2030, 12, 31) - now).days)
    to_2035 = max(0, (datetime.date(2035, 12, 31) - now).days)

    legend = "".join(f"<li>{_dot(s)}<span><b>{n}</b> {s}</span></li>" for s, n in counts if n) \
        or "<li>Nothing open was found.</li>"
    return f"""<div class="clocks">
<section class="panel clock today"><h3>Clock 1: today</h3>
{_dial(counts, len(today), "can be abused now")}<ul class="legend">{legend}</ul></section>
<section class="panel clock tomorrow"><h3>Clock 2: tomorrow</h3>
{_dial([("harvest", harvest), ("later", later)], len(tomorrow), "to replace", ("harvest", "later"))}
<ul class="legend"><li>{_dot("harvest")}<span><b id="n-harvest">{harvest}</b> harvest-now risk</span></li>
<li>{_dot("later")}<span><b id="n-later">{later}</b> signatures, keys and others</span></li>
<li>{_dot("ok")}<span><b>{ready}</b> quantum-ready</span></li>
<li class="mute">{to_2030:,} days until NIST deprecates these, {to_2035:,} until it disallows them</li></ul></section>
</div>"""


def _timeline(result):
    a = result.assumptions
    today = datetime.date.today()
    now = today.year + (today.timetuple().tm_yday - 1) / 365.25
    start = today.year
    needed = now + a.migration_years + result.data_years
    end = int(max(start + 30, needed + 2, now + a.quantum_years + 2))

    def pct(value):
        return 2 + (value - start) / (end - start) * 96

    def anchor(value):
        return "end" if pct(value) > 78 else "start" if pct(value) < 20 else "middle"

    ticks = "".join(f'<line class="mark" x1="{pct(y):.2f}%" x2="{pct(y):.2f}%" y1="86" y2="94"/>'
                    f'<text x="{pct(y):.2f}%" y="108" text-anchor="middle">{y}</text>'
                    for y in range(start, end + 1) if y % 5 == 0)
    q = now + a.quantum_years
    moved, secret = now + a.migration_years, needed
    exposed_from = min(max(q, moved), secret)
    return f"""<h2>When does tomorrow become a problem?</h2><div class="panel">
<svg class="timeline" id="timeline" data-start="{start}" data-end="{end}" data-now="{now:.3f}"
 data-x="{result.data_years}" data-y="{a.migration_years}" role="img"
 aria-label="Timeline of NIST dates, your assumed quantum computer and how long your data must stay secret">
<line class="axis" x1="0" x2="100%" y1="90" y2="90"/>
<line class="qline" id="qline" x1="{pct(q):.2f}%" x2="{pct(q):.2f}%" y1="70" y2="150"/>
<line class="mark" x1="{pct(2030):.2f}%" x2="{pct(2030):.2f}%" y1="22" y2="90"/>
<text class="strong" x="{pct(2030):.2f}%" y="16" text-anchor="{anchor(2030)}">2030 deprecated</text>
<line class="mark" x1="{pct(2035):.2f}%" x2="{pct(2035):.2f}%" y1="46" y2="90"/>
<text class="strong" x="{pct(2035):.2f}%" y="40" text-anchor="{anchor(2035)}">2035 disallowed</text>
{ticks}
<rect class="move" x="{pct(now):.2f}%" y="122" height="16" width="{pct(moved) - pct(now):.2f}%"/>
<rect class="secret" x="{pct(moved):.2f}%" y="122" height="16" width="{pct(secret) - pct(moved):.2f}%"/>
<rect class="exposed" id="exposed" x="{pct(exposed_from):.2f}%" y="122" height="16" width="{pct(secret) - pct(exposed_from):.2f}%"/>
<text class="q" id="qlabel" x="{pct(q):.2f}%" y="166" text-anchor="{anchor(q)}">quantum computer (your guess)</text>
</svg>
<div class="keys"><span>{_dot("move")}{a.migration_years} years to migrate</span>
<span>{_dot("secret")}then data must stay secret {result.data_years} more years</span>
<span>{_dot("critical")}exposed</span></div>
<label for="z">A quantum computer arrives in <strong id="zv">{a.quantum_years}</strong> years, around
<strong id="zyear">{round(q)}</strong>. Nobody knows the real date, so move the slider.</label>
<input id="z" type="range" min="3" max="30" value="{a.quantum_years}">
<p><strong id="answer"></strong> <span><strong id="risk"></strong> encryption and key-exchange uses are
exposed to &ldquo;harvest now, decrypt later&rdquo;.</span></p>
<div class="mute">Rule (Mosca): years the data must stay secret + years to migrate &gt; years until a quantum computer.
Default data lifetime is {result.data_years} years because {_e(result.data_years_reason)}.</div></div>"""


def _finding(f) -> str:
    dismissed = f.verdict == "likely-false-positive"
    conf = f.category == "quantum" and f.usage == "confidentiality"
    attributes = f'data-clock="{f.clock}" data-severity="{_e(f.severity)}"'
    if f.ignored:
        attributes += ' data-hidden="ignored"'
    elif dismissed:
        attributes += ' data-hidden="dismissed"'
    if conf:
        attributes += f' data-x="{int(f.data_years)}"'
    tags = f'<span class="tag {f.severity}">{f.severity}</span>'
    if conf:
        tags += '<span class="tag hndl"></span>'
    if f.ignored:
        tags += '<span class="tag">ignored</span>'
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
    guide = guide_for(f)
    if guide:
        body += '<div class="guide"><h3>How to fix it</h3><ol>' \
            + "".join(f"<li>{_e(step)}</li>" for step in guide["steps"]) + "</ol>"
        if guide["code"]:
            body += (f'<pre id="code-{f.id}">{_e(guide["code"])}</pre>'
                     f'<button class="copy" data-copy="code-{f.id}">Copy</button>')
        if guide["note"]:
            body += f'<div class="mute">{_e(guide["note"])}</div>'
        body += "</div>"
    for extra in (status_of(f), f.note):
        if extra:
            body += f'<p class="mute">{_e(extra)}</p>'
    if f.commit:
        body += f'<p class="mute">Found in git commit {_e(f.commit)}.</p>'
    if conf:
        body += f'<p class="mute">Assumed: this data must stay secret for {int(f.data_years)} years.</p>'
    if f.ignored:
        body += f'<p class="mute">Ignored by .twinclockignore. Reason given: {_e(f.ignore_reason or "none")}</p>'
    elif f.category not in ("injection", "ready"):
        body += (f'<div class="mute">False alarm? Add this line to <code>.twinclockignore</code> in the project:'
                 f'<pre id="ignore-{f.id}">{_e(f.ref)}  # your reason</pre>'
                 f'<button class="copy" data-copy="ignore-{f.id}">Copy</button></div>')
    return (f'<details class="finding" id="{f.id}" {attributes}><summary>{tags}<b>{_e(f.title)}</b>'
            f'<span class="path">{f.id} in {_e(f.path)}, line {f.line}</span></summary>'
            f'<div class="body">{body}</div></details>')


def to_html(result, toolbar="") -> str:
    from .report import crypto_assets, project_name

    parts = [f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{POLICY}">
<title>TwinClock report: {_e(project_name(result))}</title><style>{STYLE}</style></head><body><main>
{toolbar}<header><div class="brand">{LOGO}TwinClock</div>
<div class="meta"><span>{_e(project_name(result))}</span><span>{result.stats.get('files', 0)} files</span>
<span>{_e(result.scanned_at)}</span></div>
<div class="tools"><button id="theme">Light or dark</button><button id="print">Print or save PDF</button></div></header>
<section class="panel verdict"><div class="grade g{result.grade}" role="img" aria-label="Grade {result.grade}">{result.grade}</div>
<div><p class="lead">{_e(result.summary)}</p><p class="mute">{_e(result.ai_status)}</p>"""]
    if result.comparison:
        c = result.comparison
        parts.append(f'<p><strong>Since the last scan:</strong> {c["fixed"]} fixed, {c["remaining"]} remaining, '
                     f'{c["new"]} new. Grade {_e(c["previous_grade"])} &rarr; {result.grade}.</p>')
        worst = [f for f in result.findings if f.live and f.severity == "critical"]
        if worst and all(f.commit for f in worst):
            parts.append("<p>The only critical problems left are secrets that were deleted but are still in "
                         "git history. Deleting a line is not enough: revoke them.</p>")
    parts.append("</div></section>")
    parts.append(_clocks(result))

    parts.append('<h2>Do these first</h2><div class="panel"><ol>'
                 + "".join(f"<li>{_e(x)}</li>" for x in result.actions) + "</ol></div>")

    if any(f.category == "quantum" and f.usage == "confidentiality" for f in result.findings):
        parts.append(_timeline(result))

    if result.connections:
        parts.append('<h2>How the problems connect</h2><div class="panel">')
        for c in result.connections:
            links = " ".join(f'<a href="#{_e(i)}">{_e(i)}</a>' for i in c["finding_ids"])
            who = "Found by the AI agent" if c["source"] == "ai" else "Found by rule"
            parts.append(f'<div class="link">{_e(c["explanation"])}<div class="mute">{who}: {links}</div></div>')
        parts.append("</div>")

    dismissed = sum(1 for f in result.findings if f.verdict == "likely-false-positive")
    ignored = sum(1 for f in result.findings if f.ignored)
    chips = [("all", "All"), ("serious", "Critical and high"), ("today", "Today"), ("tomorrow", "Tomorrow"),
             ("ready", "Quantum-ready"), ("dismissed", f"AI false alarms ({dismissed})"),
             ("ignored", f"Ignored ({ignored})")]
    parts.append('<h2>Findings</h2><div class="filters">'
                 '<input type="search" id="search" placeholder="Search by file, title or id" aria-label="Search findings">'
                 '<button id="expand">Open all</button></div><div class="filters">'
                 + "".join(f'<button data-filter="{key}" aria-pressed="{str(key == "all").lower()}">{label}</button>'
                           for key, label in chips)
                 + '</div><div class="list">' + "".join(_finding(f) for f in result.findings) + "</div>")
    parts.append('<p class="mute hidden" id="none">No findings match. Clear the search or choose All.</p>')

    assets = crypto_assets(result)
    if assets:
        rows = ""
        for (name, primitive, category), asset in sorted(assets.items()):
            state = {"quantum": "Quantum-vulnerable", "weak": "Weak today", "ready": "Quantum-ready"}[category]
            places = ", ".join(f"{p}:{n}" for p, n in asset["places"][:6])
            rows += f"<tr><td>{_e(name)}</td><td>{_e(primitive)}</td><td>{state}</td><td class='path'>{_e(places)}</td></tr>"
        parts.append('<h2>Cryptography inventory</h2><div class="panel scroll"><table><tr><th>Algorithm</th><th>Type</th>'
                     f'<th>Status</th><th>Where</th></tr>{rows}</table></div>')

    if result.agent_log:
        parts.append('<h2>What the AI agent did</h2><details class="panel"><summary>Show the steps</summary><ul>'
                     + "".join(f"<li>{_e(x)}</li>" for x in result.agent_log) + "</ul></details>")

    notes = "".join(f"<li>{_e(n)}</li>" for n in result.notes)
    parts.append(f"""<h2>Limits</h2><ul class="mute">{notes}
<li>TwinClock looks for known patterns. It can miss problems and can raise false alarms. A clean report does not prove a project is secure.</li>
<li>Secrets are hidden in this report and are never tested against any live service.</li></ul>
</main><script>{SCRIPT}</script></body></html>""")
    return "".join(parts)
