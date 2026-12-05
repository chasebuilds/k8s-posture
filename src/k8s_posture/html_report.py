"""Self-contained HTML report in the frosted-glass style. No external requests: system fonts only,
inline CSS, inline SVG, one small inline script for view switching, filtering and the theme toggle."""

from __future__ import annotations

from html import escape

from . import PSS_DOCS_VERSION, __version__
from .audit import Report
from .findings import RULES, Finding
from .rbac import TERMINAL_TEXT

CSS = """
:root {
  --wall: #cdb9a3; --wall-2: #e9ddcf; --wood: #6b4a33; --wood-2: #8a6447; --floor: #b89a80; --glow: #fff6e6; --leaf: #6f7f52; --rack: #3a2f28; --rack-2: #4e4038; --led: #7fd6a8;
  --ink: #2a2019; --ink-2: rgba(42, 32, 25, .66); --ink-3: rgba(42, 32, 25, .40);
  --glass: rgba(255, 250, 244, .22); --glass-edge: rgba(255, 255, 255, .55); --card: rgba(255, 252, 248, .55); --card-hi: rgba(255, 255, 255, .80); --solidcard: rgba(255, 252, 248, .86);
  --shadow: rgba(70, 40, 20, .22);
  --me: #e2583a; --good: #1f9a72; --good-bg: rgba(31, 154, 114, .14); --bad: #c8452c; --bad-bg: rgba(226, 88, 58, .14); --warn: #a8670f; --warn-bg: rgba(200, 130, 20, .15); --crit: #9b1c4a; --crit-bg: rgba(155, 28, 74, .14);
  --solid: #2a2019; --solid-fg: #fbf5ee;
  --f-ui: "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif; --f-num: ui-monospace, "Cascadia Mono", "SF Mono", Menlo, Consolas, monospace;
  --r-lg: 28px; --r-md: 18px; --r-pill: 999px;
}
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --rack: #120d0a; --rack-2: #231a14; --led: #4fd1a1;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .68); --ink-3: rgba(246, 236, 226, .40);
  --glass: rgba(34, 24, 18, .34); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .58); --card-hi: rgba(70, 54, 42, .78); --solidcard: rgba(40, 30, 23, .90);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15); --crit: #ff6f9f; --crit-bg: rgba(255, 111, 159, .16);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark } }
:root[data-theme="dark"] {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --rack: #120d0a; --rack-2: #231a14; --led: #4fd1a1;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .68); --ink-3: rgba(246, 236, 226, .40);
  --glass: rgba(34, 24, 18, .34); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .58); --card-hi: rgba(70, 54, 42, .78); --solidcard: rgba(40, 30, 23, .90);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15); --crit: #ff6f9f; --crit-bg: rgba(255, 111, 159, .16);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark }
* { box-sizing: border-box }
html, body { min-height: 100%; margin: 0 }
body { background: var(--wall); color: var(--ink); font-family: var(--f-ui); font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased }
.num, code { font-family: var(--f-num); font-variant-numeric: tabular-nums }
code { font-size: 12px }
.room { position: fixed; inset: 0; z-index: 0; overflow: hidden;
  background: radial-gradient(60% 50% at 78% 18%, var(--glow), transparent 70%), linear-gradient(180deg, var(--wall-2) 0%, var(--wall) 62%, var(--floor) 62.2%, var(--floor) 100%) }
.room i { position: absolute; display: block }
.room .rack { left: 2%; top: 10%; width: 11%; height: 62%; border-radius: 8px; background: repeating-linear-gradient(180deg, var(--rack-2) 0 22px, var(--rack) 22px 26px); box-shadow: inset 0 0 0 6px var(--rack) }
.room .leds { left: 3.2%; top: 12%; width: 2px; height: 56%; background: repeating-linear-gradient(180deg, var(--led) 0 3px, transparent 3px 26px); opacity: .8 }
.room .shelf { right: 6%; top: 8%; width: 30%; height: 46%; border-radius: 6px; background: linear-gradient(180deg, var(--wood-2), var(--wood)); box-shadow: inset 0 -14px 0 rgba(0,0,0,.18) }
.room .window { right: 9%; top: 11%; width: 24%; height: 34%; border-radius: 4px; background: linear-gradient(160deg, var(--glow), var(--wall-2)); opacity: .9 }
.room .lamp { left: 26%; top: 18%; width: 160px; height: 160px; border-radius: 50%; background: radial-gradient(circle, var(--glow) 0%, transparent 65%) }
.room .plant { right: 2%; bottom: 14%; width: 120px; height: 240px; border-radius: 60px 60px 20px 20px; background: radial-gradient(ellipse at 50% 30%, var(--leaf), transparent 70%) }
.room .table { left: 40%; bottom: 4%; width: 26%; height: 9%; border-radius: 50%; background: radial-gradient(ellipse, var(--wood-2), var(--wood) 70%, transparent 72%) }
.glass { background: var(--glass); -webkit-backdrop-filter: blur(26px) saturate(150%); backdrop-filter: blur(26px) saturate(150%);
  border: 1px solid var(--glass-edge); box-shadow: inset 0 1px 0 var(--glass-edge), 0 24px 60px -20px var(--shadow) }
.card { background: var(--card); border: 1px solid var(--glass-edge); border-radius: var(--r-md); box-shadow: inset 0 1px 0 var(--glass-edge); transition: transform .25s cubic-bezier(.2,.8,.2,1), background .25s }
.card.lift:hover { transform: translateY(-4px); background: var(--card-hi) }
.card.solid-read { background: var(--solidcard) }
.app { position: relative; z-index: 1; max-width: 1180px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px; padding: 18px 16px 110px }
.bar { display: flex; align-items: center; gap: 12px; padding: 7px 8px; border-radius: var(--r-pill) }
.who { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 13px; white-space: nowrap }
.who b { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; background: var(--solid); color: var(--solid-fg); font-size: 11px; letter-spacing: .04em }
.mid { flex: 1; min-width: 0; max-width: 460px; margin: 0 auto; padding: 7px 14px; border-radius: var(--r-pill); background: var(--card); font-size: 13px; color: var(--ink-2); overflow: hidden; white-space: nowrap; text-overflow: ellipsis }
.chip { font-size: 12px; padding: 6px 12px; border-radius: var(--r-pill); background: var(--card); white-space: nowrap; color: var(--ink-2); border: 0; font-family: inherit; cursor: pointer }
.stage { border-radius: var(--r-lg); padding: clamp(18px, 3vw, 30px); min-height: 60vh }
.head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 20px }
h1 { margin: 0; font-size: clamp(24px, 3.4vw, 32px); font-weight: 600; letter-spacing: -.025em }
h2 { margin: 0 0 10px; font-size: 15px; font-weight: 600 }
.sub { margin: 4px 0 0; color: var(--ink-2); max-width: 70ch }
.tag { font-family: var(--f-num); font-size: 11px; padding: 7px 12px; border-radius: var(--r-pill); background: var(--solid); color: var(--solid-fg); white-space: nowrap }
.view { display: none; flex-direction: column; gap: 14px }
.view.on { display: flex; animation: unfrost .45s cubic-bezier(.2,.8,.2,1) both }
.nojs .view { display: flex; margin-bottom: 40px }
@keyframes unfrost { from { filter: blur(14px); opacity: .25; transform: scale(.985) } to { filter: none; opacity: 1; transform: none } }
.tiles { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px }
.tile { padding: 16px 18px; display: flex; flex-direction: column; gap: 6px; min-width: 0 }
.tile .lbl { font-size: 12px; color: var(--ink-2) }
.tile .big { font-size: 30px; font-weight: 500 }
.tile .big small { font-size: 16px; opacity: .55 }
.tile.solid { background: var(--solid); color: var(--solid-fg); border-color: transparent }
.tile.solid .lbl, .tile.solid .note { color: inherit; opacity: .75 }
.note { font-size: 12px; color: var(--ink-2) }
.pill { display: inline-flex; align-items: center; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: var(--r-pill); white-space: nowrap }
.sev-critical { background: var(--crit-bg); color: var(--crit) } .sev-high { background: var(--bad-bg); color: var(--bad) }
.sev-medium { background: var(--warn-bg); color: var(--warn) } .sev-low { background: var(--card); color: var(--ink-2) }
.lv-restricted { background: var(--good-bg); color: var(--good) } .lv-baseline { background: var(--warn-bg); color: var(--warn) } .lv-privileged { background: var(--bad-bg); color: var(--bad) }
.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr)); gap: 14px }
.panel-card { padding: 18px 20px; min-width: 0 }
.panel-card p { margin: 0 0 10px; max-width: 72ch }
.bars { display: grid; grid-template-columns: minmax(110px, 200px) minmax(0, 1fr) 44px; gap: 6px 12px; align-items: center; font-size: 13px }
.track { height: 12px; border-radius: 6px; background: var(--card); overflow: hidden }
.track i { display: block; height: 100%; border-radius: 0 6px 6px 0; background: var(--c) }
table { width: 100%; border-collapse: collapse; font-size: 13px }
th { text-align: left; font-weight: 500; color: var(--ink-2); font-size: 12px; padding: 0 10px 10px; white-space: nowrap }
td { padding: 9px 10px; border-top: 1px solid var(--glass-edge); vertical-align: top }
tbody tr:hover td { background: var(--card) }
.scroll { overflow-x: auto }
.scroll table { min-width: 640px }
.filter { width: 100%; max-width: 360px; padding: 9px 14px; border-radius: var(--r-pill); border: 1px solid var(--glass-edge); background: var(--card-hi); color: var(--ink); font: inherit }
.svgwrap { overflow-x: auto }
.svgwrap svg { display: block; max-width: 100%; height: auto }
svg text { fill: var(--ink); font-family: var(--f-ui); font-size: 12px }
svg .muted { fill: var(--ink-2); font-size: 11px }
svg .node { fill: var(--card-hi); stroke: var(--glass-edge) }
svg .node.subj { fill: var(--card-hi) } svg .node.cap { fill: var(--bad-bg); stroke: var(--bad) } svg .node.term { fill: var(--crit-bg); stroke: var(--crit) }
svg .edge { stroke: var(--ink-3); fill: none; stroke-width: 1.2 }
svg .esc { stroke: var(--me); fill: none; stroke-width: 2; stroke-dasharray: 5 4 }
.legend { display: flex; flex-wrap: wrap; gap: 14px; font-size: 12px; color: var(--ink-2); margin-top: 8px }
.legend span::before { content: ""; display: inline-block; width: 14px; height: 8px; border-radius: 3px; margin-right: 6px; background: var(--c); border: 1px solid var(--b, transparent) }
ol.path { margin: 6px 0 0; padding-left: 20px; display: flex; flex-direction: column; gap: 4px; font-size: 12.5px }
.dock { position: fixed; z-index: 5; left: 50%; transform: translateX(-50%); bottom: 16px; display: flex; gap: 4px; padding: 6px; border-radius: var(--r-pill); max-width: calc(100vw - 24px); overflow-x: auto }
.dock button { font: inherit; font-size: 13px; font-weight: 500; color: var(--ink-2); background: transparent; border: 0; padding: 9px 15px; border-radius: var(--r-pill); cursor: pointer; white-space: nowrap }
.dock button:hover { color: var(--ink) }
.dock button[aria-current="page"] { background: var(--card-hi); color: var(--ink); box-shadow: 0 4px 14px -6px var(--shadow) }
button:focus-visible, input:focus-visible, [tabindex]:focus-visible { outline: 2px solid var(--me); outline-offset: 2px }
.hint { font-size: 11.5px; color: var(--ink-3); margin-top: 10px }
@media (prefers-reduced-motion: reduce) { .view.on { animation: none } .card { transition: none } }
@media (max-width: 860px) { .tiles { grid-template-columns: repeat(2, minmax(0, 1fr)) } .bar .chip.src { display: none } }
@media (max-width: 520px) { .who span { display: none } .tile .big { font-size: 24px } .dock button { padding: 9px 11px; font-size: 12.5px } }
"""

JS = """
document.documentElement.classList.remove('nojs');
const views = [...document.querySelectorAll('.view')];
function show(name) {
  const v = views.find(x => x.id === 'v-' + name) ? name : 'overview';
  views.forEach(x => x.classList.toggle('on', x.id === 'v-' + v));
  document.querySelectorAll('.dock button').forEach(b => b.dataset.view === v ? b.setAttribute('aria-current', 'page') : b.removeAttribute('aria-current'));
}
document.querySelectorAll('.dock button').forEach(b => b.addEventListener('click', () => { try { history.replaceState(null, '', '#' + b.dataset.view) } catch (_) {} show(b.dataset.view); scrollTo({top: 0}) }));
addEventListener('hashchange', () => show(location.hash.slice(1)));
show(location.hash.slice(1));
const f = document.getElementById('ffilter');
if (f) f.addEventListener('input', () => { const q = f.value.toLowerCase(); document.querySelectorAll('#ftable tbody tr').forEach(r => { r.style.display = r.textContent.toLowerCase().includes(q) ? '' : 'none' }) });
const t = document.getElementById('theme');
t.addEventListener('click', () => { const r = document.documentElement; const dark = r.dataset.theme ? r.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches; r.dataset.theme = dark ? 'light' : 'dark'; t.textContent = dark ? 'Dark' : 'Light' });
"""

SEV_COLOR = {"critical": "var(--crit)", "high": "var(--bad)", "medium": "var(--warn)", "low": "var(--ink-3)"}


def _e(x: object) -> str:
    return escape(str(x), quote=True)


def _overview(report: Report, findings: list[Finding]) -> str:
    c = report.counts()
    lv = report.levels()
    total_pods = max(1, len(report.pods))
    rbac = report.rbac.to_dict()
    paths = sum(len(s["escalation_paths"]) for s in rbac["subjects"])
    by_rule: dict[str, int] = {}
    for f in findings:
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
    top = sorted(by_rule.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
    peak = max([n for _, n in top] or [1])
    bars = "".join(
        f'<span title="{_e(RULES[r].help)}">{_e(r)}</span><div class="track"><i style="width:{n / peak * 100:.1f}%;'
        f'--c:{SEV_COLOR[RULES[r].severity]}"></i></div><span class="num">{n}</span>' for r, n in top
    ) or "<p>No findings.</p>"
    lv_bars = "".join(
        f'<span>{name}</span><div class="track"><i style="width:{lv[name] / total_pods * 100:.1f}%;--c:{col}"></i>'
        f'</div><span class="num">{lv[name]}</span>'
        for name, col in (("restricted", "var(--good)"), ("baseline", "var(--warn)"), ("privileged", "var(--bad)"))
    )
    errors = ""
    if report.load.errors:
        errors = '<section class="card panel-card solid-read"><h2>Load problems</h2><ul>' + "".join(
            f"<li><code>{_e(e.file)}:{e.line}</code> {_e(e.message)}</li>" for e in report.load.errors) + "</ul></section>"
    return f"""
<div class="head"><div><h1>Manifest security posture</h1>
<p class="sub">Static audit of {len(report.load.files)} files ({len(report.load.resources)} resources, {len(report.pods)} pod specs).
Nothing here came from a live cluster: no admission webhooks, runtime state or controllers were consulted.</p></div>
<span class="tag">PSS v1.37 docs</span></div>
<div class="tiles">
<div class="card lift tile solid"><span class="lbl">Critical + high findings</span><span class="big num">{c['critical'] + c['high']}<small>/{len(report.findings)}</small></span><span class="note">{c['critical']} critical, {c['high']} high</span></div>
<div class="card lift tile"><span class="lbl">Pods meeting restricted</span><span class="big num">{lv['restricted']}<small>/{len(report.pods)}</small></span><span class="pill lv-privileged">{lv['privileged']} privileged only</span></div>
<div class="card lift tile"><span class="lbl">Escalation paths</span><span class="big num">{paths}</span><span class="note">subject to cluster-level power</span></div>
<div class="card lift tile"><span class="lbl">NetworkPolicies</span><span class="big num">{len(report.net.policies)}</span><span class="note">{len(report.net.pods)} pods modelled</span></div>
</div>
<div class="grid2">
<section class="card panel-card"><h2>Findings by rule</h2><div class="bars">{bars}</div><p class="hint">Bar color is the rule's severity. Hover a rule id for what it checks.</p></section>
<section class="card panel-card"><h2>Pod Security Standards level</h2><div class="bars">{lv_bars}</div>
<p class="hint">Highest profile each pod satisfies, from the {_e(PSS_DOCS_VERSION)}.</p></section>
</div>{errors}"""


def _findings_view(findings: list[Finding]) -> str:
    rows = "".join(
        f'<tr><td><span class="pill sev-{f.severity}">{f.severity}</span></td><td><code>{_e(f.rule_id)}</code></td>'
        f"<td>{_e(f.resource)}{'<br><span class=note>' + _e(f.detail) + '</span>' if f.detail else ''}</td>"
        f"<td>{_e(f.message)}</td><td><code>{_e(f.file)}:{f.line}</code></td></tr>"
        for f in findings
    )
    return f"""
<div class="head"><div><h1>Findings</h1><p class="sub">{len(findings)} findings, worst first. Secret-looking env vars are reported by name only; values are never read into the report.</p></div></div>
<input id="ffilter" class="filter" type="search" placeholder="Filter by rule, resource, file..." aria-label="Filter findings">
<section class="card panel-card solid-read"><div class="scroll"><table id="ftable"><thead><tr><th>Severity</th><th>Rule</th><th>Resource</th><th>Message</th><th>Location</th></tr></thead>
<tbody>{rows or '<tr><td colspan=5>No findings.</td></tr>'}</tbody></table></div></section>"""


def _pods_view(report: Report) -> str:
    rows = []
    for p in report.pods:
        fails = ", ".join(f"<code>{_e(c)}</code>" for c in p.failures) or "none"
        rows.append(f'<tr><td><span class="pill lv-{p.level}">{p.level}</span></td><td>{_e(p.pod.ref)}'
                    f"{' (windows)' if p.windows else ''}</td><td>{fails}</td>"
                    f"<td><code>{_e(p.pod.resource.file)}:{p.pod.resource.line}</code></td></tr>")
    return f"""
<div class="head"><div><h1>Pod Security Standards</h1><p class="sub">Baseline and restricted controls encoded field by field from the {_e(PSS_DOCS_VERSION)}. Workloads are unwrapped to their pod template (CronJob: spec.jobTemplate.spec.template).</p></div></div>
<section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th>Level met</th><th>Workload</th><th>Failed controls</th><th>Location</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan=4>No pod specs found.</td></tr>'}</tbody></table></div></section>"""


def _rbac_svg(report: Report) -> str:
    model = report.rbac
    subjects = []
    for s in model.subjects():
        caps = model.capabilities(s)
        paths = model.escalation_paths(s)
        if caps or paths:
            subjects.append((s, caps, paths))
    subjects = subjects[:28]
    if not subjects:
        return "<p>No subject holds a risky capability.</p>"
    roles: list[str] = []
    caps_order: list[str] = []
    sr_edges, rc_edges = set(), set()
    for s, caps, _ in subjects:
        for cap in caps:
            if cap.rule_id not in caps_order:
                caps_order.append(cap.rule_id)
            for g in cap.grants:
                if g.role.label not in roles:
                    roles.append(g.role.label)
                sr_edges.add((s.id, g.role.label))
                rc_edges.add((g.role.label, cap.rule_id))
    caps_order.sort()
    row_h, top = 30, 40
    height = top + row_h * max(len(subjects), len(roles), len(caps_order)) + 20
    x_s, x_r, x_c, w_s, w_r, w_c = 150, 420, 700, 240, 230, 230
    ys = {s.id: top + i * row_h for i, (s, _, _) in enumerate(subjects)}
    yr = {r: top + i * row_h for i, r in enumerate(roles)}
    yc = {c: top + i * row_h for i, c in enumerate(caps_order)}
    terminals = {c.rule_id for s, _, _ in subjects if (c := model.terminal(s))}
    parts = [f'<svg viewBox="0 0 960 {height}" width="960" height="{height}" role="img" aria-label="RBAC graph">',
             '<text x="150" y="20" class="muted">Subjects</text><text x="420" y="20" class="muted">Roles (via bindings)</text>'
             '<text x="700" y="20" class="muted">Risky capabilities</text>']
    for a, b in sorted(sr_edges):
        y1, y2 = ys[a] + 10, yr[b] + 10
        parts.append(f'<path class="edge" d="M{x_s + w_s} {y1} C{x_s + w_s + 40} {y1} {x_r - 40} {y2} {x_r} {y2}"/>')
    for a, b in sorted(rc_edges):
        y1, y2 = yr[a] + 10, yc[b] + 10
        parts.append(f'<path class="edge" d="M{x_r + w_r} {y1} C{x_r + w_r + 30} {y1} {x_c - 30} {y2} {x_c} {y2}"/>')
    for s, _, paths in subjects:
        for p in paths:
            hop = p.hops[0].target.id
            if hop in ys:
                y1, y2 = ys[s.id] + 10, ys[hop] + 10
                bend = 40 + abs(y2 - y1) * 0.25
                parts.append(f'<path class="esc" d="M{x_s} {y1} C{x_s - bend} {y1} {x_s - bend} {y2} {x_s} {y2}">'
                             f"<title>{_e(' | '.join(p.explain()))}</title></path>")
    for s, caps, paths in subjects:
        y = ys[s.id]
        cls = "node subj"
        parts.append(f'<g><title>{_e(s.id)}: {len(caps)} capabilities, {len(paths)} paths</title>'
                     f'<rect class="{cls}" x="{x_s}" y="{y}" width="{w_s}" height="22" rx="11"/>'
                     f'<text x="{x_s + 10}" y="{y + 15}">{_e(_short(s.id.replace("ServiceAccount:", "sa:"), 36))}</text></g>')
    for r in roles:
        parts.append(f'<g><title>{_e(r)}</title><rect class="node" x="{x_r}" y="{yr[r]}" width="{w_r}" height="22" rx="6"/>'
                     f'<text x="{x_r + 10}" y="{yr[r] + 15}">{_e(_short(r, 32))}</text></g>')
    for c in caps_order:
        cls = "node term" if c in terminals else "node cap"
        parts.append(f'<g><title>{_e(RULES[c].help)}</title><rect class="{cls}" x="{x_c}" y="{yc[c]}" width="{w_c}" height="22" rx="6"/>'
                     f'<text x="{x_c + 10}" y="{yc[c] + 15}">{_e(c)}</text></g>')
    parts.append("</svg>")
    return "".join(parts)


def _short(text: str, n: int) -> str:
    return text if len(text) <= n else text[: n - 3] + "..."


def _rbac_view(report: Report) -> str:
    data = report.rbac.to_dict()
    blocks = []
    for s in data["subjects"]:
        for p in s["escalation_paths"]:
            steps = "".join(f"<li>{_e(step)}</li>" for step in p["explanation"])
            blocks.append(f'<section class="card panel-card"><h2>{_e(s["subject"])}</h2>'
                          f'<p class="note">reaches {_e(TERMINAL_TEXT.get(p["terminal"], p["terminal"]))}</p><ol class="path">{steps}</ol></section>')
    notes = "".join(f"<li>{_e(n)}</li>" for n in data["notes"])
    return f"""
<div class="head"><div><h1>RBAC</h1><p class="sub">Subject to role to capability graph, with wildcards and aggregated ClusterRoles resolved. Dashed coral arcs are escalation hops (create a pod as, request a token for, impersonate, read a legacy token of).</p></div></div>
<section class="card panel-card"><div class="svgwrap">{_rbac_svg(report)}</div>
<div class="legend"><span style="--c:var(--card-hi);--b:var(--glass-edge)">subject or role</span><span style="--c:var(--bad-bg);--b:var(--bad)">risky capability</span><span style="--c:var(--crit-bg);--b:var(--crit)">cluster-level capability held by a shown subject</span><span style="--c:var(--me)">escalation hop</span></div></section>
<div class="grid2">{''.join(blocks) or '<section class="card panel-card"><p>No escalation paths found.</p></section>'}</div>
{'<section class="card panel-card solid-read"><h2>Notes</h2><ul>' + notes + '</ul></section>' if notes else ''}"""


def _matrix_svg(report: Report) -> str:
    m = report.net.matrix()
    ns = m["namespaces"]
    if not ns:
        return "<p>No pods found.</p>"
    cell, left, top = 64, 150, 110
    size_w, size_h = left + cell * len(ns) + 20, top + cell * len(ns) + 20
    parts = [f'<svg viewBox="0 0 {size_w} {size_h}" width="{size_w}" height="{size_h}" role="img" aria-label="Namespace reachability matrix">']
    for j, b in enumerate(ns):
        x = left + j * cell + cell / 2
        parts.append(f'<text x="{x}" y="{top - 10}" transform="rotate(-40 {x} {top - 10})">{_e(_short(b, 16))}</text>')
    for i, a in enumerate(ns):
        y = top + i * cell
        parts.append(f'<text x="{left - 10}" y="{y + cell / 2 + 4}" text-anchor="end">{_e(_short(a, 18))}</text>')
        for j, b in enumerate(ns):
            c = m["cells"][a][b]
            frac = c["reachable"] / c["pairs"] if c["pairs"] else 0
            x = left + j * cell
            op = 0.08 + 0.8 * frac
            parts.append(f'<g><title>{_e(a)} to {_e(b)}: {c["reachable"]} of {c["pairs"]} pod pairs can connect</title>'
                         f'<rect x="{x + 2}" y="{y + 2}" width="{cell - 4}" height="{cell - 4}" rx="8" fill="var(--me)" fill-opacity="{op:.2f}" stroke="var(--glass-edge)"/>'
                         f'<text x="{x + cell / 2}" y="{y + cell / 2 + 4}" text-anchor="middle" class="num">{c["reachable"]}/{c["pairs"]}</text></g>')
    parts.append(f'<text x="{left}" y="{size_h - 4}" class="muted">rows: from, columns: to</text></svg>')
    return "".join(parts)


def _network_view(report: Report) -> str:
    pols = "".join(
        f"<tr><td>{_e(p.name)}</td><td>{_e(', '.join(sorted(p.types)))}</td><td><code>{_e(p.resource.file)}:{p.resource.line}</code></td></tr>"
        for p in report.net.policies
    )
    return f"""
<div class="head"><div><h1>Network reachability</h1><p class="sub">Each cell counts pod pairs where the source's egress and the destination's ingress both allow at least one probed port (declared container ports, every port named by a policy, and one unnamed port). Pods no policy selects stay open, as the docs define.</p></div></div>
<section class="card panel-card"><div class="svgwrap">{_matrix_svg(report)}</div><p class="hint">Darker means more pairs can connect. Use <code>k8s-posture reach</code> for a single question with the responsible policies.</p></section>
<section class="card panel-card solid-read"><h2>NetworkPolicies</h2><div class="scroll"><table><thead><tr><th>Policy</th><th>policyTypes (effective)</th><th>Location</th></tr></thead><tbody>{pols or '<tr><td colspan=3>None: every pod is non-isolated.</td></tr>'}</tbody></table></div></section>"""


def render_html(report: Report, findings: list[Finding]) -> str:
    views = [("overview", "Overview", _overview(report, findings)), ("findings", "Findings", _findings_view(findings)),
             ("pods", "Pod security", _pods_view(report)), ("rbac", "RBAC", _rbac_view(report)),
             ("network", "Network", _network_view(report))]
    body = "".join(f'<div class="view" id="v-{k}">{html}</div>' for k, _, html in views)
    dock = "".join(f'<button type="button" data-view="{k}">{label}</button>' for k, label, _ in views)
    return f"""<!doctype html>
<html lang="en" class="nojs"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>k8s-posture report</title><style>{CSS}</style></head>
<body><div class="room" aria-hidden="true"><i class="rack"></i><i class="leds"></i><i class="shelf"></i><i class="window"></i><i class="lamp"></i><i class="plant"></i><i class="table"></i></div>
<div class="app"><header class="bar glass"><div class="who"><b>K8</b><span>k8s-posture {__version__}</span></div>
<div class="mid">Offline audit of Kubernetes manifests</div><span class="chip src">{len(report.load.files)} files</span>
<button type="button" class="chip" id="theme" aria-label="Toggle light or dark theme">Theme</button></header>
<main class="stage glass">{body}</main></div>
<nav class="dock glass" aria-label="Views">{dock}</nav>
<script>{JS}</script></body></html>
"""
