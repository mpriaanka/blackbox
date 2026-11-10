"""Render an incident dict as text (terminal), JSON, and a self-contained HTML
page (inline SVG charts, no JavaScript, no external requests).

SECURITY: process names (`comm`) are attacker-controlled - any local user can
name a process `<script>...`. Every dynamic string that reaches HTML goes
through `esc()`, and the page ships a CSP that forbids scripts entirely.
"""
from __future__ import annotations

import json
import os
from html import escape
from pathlib import Path

from .util import fmt_bytes, fmt_ts

PALETTE = ["#ff6b6b", "#4dabf7", "#ffd43b", "#69db7c", "#da77f2"]


def esc(x) -> str:
    return escape(str(x), quote=True)


def _safe(s: str) -> str:
    """Strip control characters (terminal-escape injection via comm)."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(s))


# --------------------------------------------------------------------------- text
def _fmt_val(r: dict) -> str:
    if r["unit"] == "bytes":
        return fmt_bytes(r["value"])
    if r["unit"] == "MB":
        return f"+{r['value']:.0f} MB"
    if r["unit"] == "cpu-ms":
        return f"{r['value'] / 1000:.1f} cpu-s"
    return f"{r['value']:.0f} {r['unit']}"


def to_text(inc: dict) -> str:
    w = inc["window"]
    L = ["=" * 78, f" BLACKBOX INCIDENT REPORT  {inc['id']}   host={_safe(inc['host'])}  os={inc['os']}",
         "=" * 78, "", f" {_safe(inc['headline'])}", "",
         f" Trigger    : {inc['trigger']['label']} - {_safe(inc['trigger']['detail'])}",
         f" Time       : {inc['trigger']['time']}",
         f" Confidence : {inc['confidence']}   (attribution window: {w['pre_s']}s before / {w['post_s']}s after)",
         ""]
    for name, title in (("io", "DISK I/O"), ("cpu", "CPU TIME"), ("mem", "MEMORY GROWTH"),
                        ("sched", "SCHEDULER WAIT (victims)")):
        rows = inc["dimensions"].get(name) or []
        if not rows:
            continue
        mark = "  <== primary" if name == inc["primary_dimension"] else ""
        L.append(f" Top by {title}{mark}")
        for r in rows[:5]:
            bar = "#" * int(r["share"] / 5)
            who = f"pid {r['pid']}" if r.get("count", 1) == 1 else f"{r['count']} procs"
            L.append(f"   {r['share']:5.1f}%  {_safe(r['comm'])[:22]:<22} {who:<9} "
                     f"{_fmt_val(r):>12}  {bar}")
        L.append("")
    L.append(" Timeline (t = 0 at trigger)")
    for x in inc["timeline"]:
        L.append(f"   {fmt_ts(x['ts'])}  {x['rel']:+6.1f}s  [{x['sev']:<7}] {_safe(x['msg'])}")
    L.append("")
    lim = inc.get("limitations") or {}
    L.append(" Limitations")
    L.append(f"   last recorded event : {lim.get('last_event_time')}   dropped events: {lim.get('dropped_events', 0)}   gaps: {len(lim.get('gaps', []))}")
    for n in lim.get("notes", []):
        L.append(f"   - {_safe(n)}")
    L.append("")
    return "\n".join(L)


# --------------------------------------------------------------------------- svg
def _svg_lines(xs, series: dict[str, list], title: str, unit: str, w=520, h=170,
               colors=None, ymax=None) -> str:
    colors = colors or PALETTE
    pad_l, pad_r, pad_t, pad_b = 44, 10, 22, 22
    if not xs or not any(series.values()):
        return f'<div class="chart"><h4>{esc(title)}</h4><p class="muted">no data</p></div>'
    x0, x1 = min(xs), max(xs)
    top = ymax or max(max(v) for v in series.values() if v) or 1
    top = top * 1.1 if not ymax else top
    sx = lambda x: pad_l + (x - x0) / ((x1 - x0) or 1) * (w - pad_l - pad_r)  # noqa: E731
    sy = lambda y: h - pad_b - (y / top) * (h - pad_t - pad_b)               # noqa: E731
    g = [f'<line class="grid" x1="{pad_l}" x2="{w - pad_r}" y1="{sy(top * f):.1f}" y2="{sy(top * f):.1f}"/>'
         f'<text class="ax" x="{pad_l - 5}" y="{sy(top * f) + 3:.1f}" text-anchor="end">{top * f:.3g}</text>'
         for f in (0, 0.5, 1)]
    if x0 <= 0 <= x1:
        g.append(f'<line class="trig" x1="{sx(0):.1f}" x2="{sx(0):.1f}" y1="{pad_t}" y2="{h - pad_b}"/>'
                 f'<text class="ax" x="{sx(0) + 3:.1f}" y="{pad_t + 8}">trigger</text>')
    g.append(f'<text class="ax" x="{pad_l}" y="{h - 6}">{x0:+.0f}s</text>'
             f'<text class="ax" x="{w - pad_r}" y="{h - 6}" text-anchor="end">{x1:+.0f}s</text>')
    legend = []
    for i, (name, ys) in enumerate(series.items()):
        c = colors[i % len(colors)]
        pts = " ".join(f"{sx(x):.1f},{sy(min(y, top)):.1f}" for x, y in zip(xs, ys))
        g.append(f'<polyline fill="none" stroke="{c}" stroke-width="2" points="{pts}"/>')
        legend.append(f'<span><i style="background:{c}"></i>{esc(name)}</span>')
    return (f'<div class="chart"><h4>{esc(title)} <small>{esc(unit)}</small></h4>'
            f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="{esc(title)}">{"".join(g)}</svg>'
            f'<div class="legend">{"".join(legend)}</div></div>')


# --------------------------------------------------------------------------- html
_CSS = """
:root{--bg:#0f1218;--card:#171b24;--ink:#e6e9ef;--mut:#8b93a7;--line:#262c3a;--red:#ff6b6b;--amb:#ffd43b;--grn:#69db7c;--blu:#4dabf7}
@media(prefers-color-scheme:light){:root{--bg:#f5f6f9;--card:#fff;--ink:#1b1f2a;--mut:#667;--line:#e2e5ec}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,Segoe UI,sans-serif}
main{max-width:1060px;margin:0 auto;padding:24px 16px 60px}
.top{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;color:var(--mut);font-size:13px}
.hero{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--red);border-radius:10px;padding:20px 22px;margin:14px 0}
.hero h1{font-size:22px;line-height:1.35;margin:4px 0 10px}.kv{display:flex;gap:22px;flex-wrap:wrap;color:var(--mut);font-size:13px}
.kv b{color:var(--ink)}.pill{padding:2px 10px;border-radius:99px;font-size:12px;font-weight:600;background:var(--line)}
.pill.high{background:#2b8a3e;color:#fff}.pill.medium{background:#e67700;color:#fff}.pill.low,.pill.none{background:#868e96;color:#fff}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin:14px 0}
h2{font-size:15px;margin:0 0 10px;text-transform:uppercase;letter-spacing:.06em;color:var(--mut)}
table{width:100%;border-collapse:collapse;font-size:14px}td,th{padding:5px 6px;text-align:left;border-bottom:1px solid var(--line)}
td.n{text-align:right;font-variant-numeric:tabular-nums}.bar{height:8px;background:var(--line);border-radius:4px;min-width:90px}
.bar i{display:block;height:100%;background:var(--red);border-radius:4px}
.chart h4{margin:0 0 4px;font-size:13px}.chart small{color:var(--mut);font-weight:400}svg{width:100%;height:auto}
.grid{stroke:var(--line)}.trig{stroke:var(--red);stroke-dasharray:4 3}.ax{fill:var(--mut);font-size:10px}
.legend{display:flex;gap:12px;flex-wrap:wrap;font-size:12px;color:var(--mut)}.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px}
.tl{list-style:none;margin:0;padding:0}.tl li{display:grid;grid-template-columns:78px 62px 70px 1fr;gap:8px;padding:5px 0;border-bottom:1px solid var(--line);font-size:14px}
.tl .t,.tl .r{color:var(--mut);font-variant-numeric:tabular-nums}.sev{font-size:11px;font-weight:700;text-transform:uppercase}
.sev.crit{color:var(--red)}.sev.warn{color:var(--amb)}.sev.culprit{color:var(--blu)}.muted{color:var(--mut)}
footer{color:var(--mut);font-size:12px;margin-top:24px}
@media(max-width:560px){.tl li{grid-template-columns:62px 52px 1fr}.tl .sev{display:none}}
"""


def _dim_table(rows, title, primary) -> str:
    if not rows:
        return ""
    body = "".join(
        f'<tr><td>{esc(r["comm"])}<br><small class="muted">{"pid " + str(int(r["pid"])) if r.get("count", 1) == 1 else str(int(r["count"])) + " processes"}</small></td>'
        f'<td class="n">{esc(_fmt_val(r))}</td><td class="n">{r["share"]:.1f}%</td>'
        f'<td><div class="bar"><i style="width:{min(100, r["share"]):.0f}%"></i></div></td></tr>'
        for r in rows[:5])
    star = " ★" if primary else ""
    return f'<div class="card"><h2>{esc(title)}{star}</h2><table>{body}</table></div>'


def to_html(inc: dict) -> str:
    s, tr = inc["series"], inc["trigger"]
    primary = inc["primary_dimension"]
    t = s["t"]
    charts = [
        _svg_lines(t, {"memory available": s["mem_avail_pct"]}, "Memory available", "%", ymax=100),
        _svg_lines(t, {"I/O full stall": s["psi_io_full"], "memory full stall": s["psi_mem_full"],
                       "CPU some stall": s["psi_cpu_some"]}, "Pressure (PSI)", "% of time stalled", ymax=100),
        _svg_lines(t, {"all processes": s["io_mb_s"]}, "Disk throughput", "MB/s"),
        _svg_lines(t, {"CPU busy": s["cpu_pct"]}, "CPU utilisation", "%", ymax=100),
    ]
    if s.get("procs"):
        charts.insert(0, _svg_lines(t, s["procs"], f"Top processes - {primary}", s["procs_unit"]))
    dims = inc["dimensions"]
    tables = (_dim_table(dims.get("io"), "Disk I/O share", primary == "io")
              + _dim_table(dims.get("cpu"), "CPU time share", primary == "cpu")
              + _dim_table(dims.get("mem"), "Memory growth share", primary == "mem")
              + _dim_table(dims.get("sched"), "Scheduler wait (who was starved)", False))
    tl = "".join(
        f'<li><span class="t">{esc(fmt_ts(x["ts"]))}</span><span class="r">{x["rel"]:+.1f}s</span>'
        f'<span class="sev {esc(x["sev"])}">{esc(x["sev"])}</span><span>{esc(x["msg"])}</span></li>'
        for x in inc["timeline"])
    oom = ""
    if inc["oom_kills"]:
        oom = '<div class="card"><h2>OOM kills</h2>' + "".join(
            f'<p>{esc(fmt_ts(o["ts"]))} - <b>{esc(o["comm"])}</b> (pid {int(o["pid"])})'
            f'{" - RSS " + esc(o["rss_mb"]) + " MB" if o.get("rss_mb") else ""}</p>'
            for o in inc["oom_kills"]) + "</div>"
    lim = inc.get("limitations") or {}
    lim_html = ""
    if lim:
        items = "".join(f"<li>{esc(n)}</li>" for n in lim.get("notes", [])) or "<li>None.</li>"
        lim_html = ('<div class="card"><h2>Limitations</h2><p class="muted">Last recorded event: <b>'
                    f'{esc(lim.get("last_event_time"))}</b> · dropped events: <b>{int(lim.get("dropped_events", 0))}</b> · '
                    f'gaps: <b>{len(lim.get("gaps", []))}</b></p><ul>{items}</ul></div>')
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>BlackBox incident {esc(inc['id'])}</title>
<style>{_CSS}</style></head><body><main>
<div class="top"><span><b>BlackBox</b> incident report</span><span>{esc(inc['host'])} · {esc(inc['os'])} · {esc(tr['time'])}</span></div>
<section class="hero"><span class="pill {esc(inc['confidence'])}">confidence: {esc(inc['confidence'])}</span>
<h1>{esc(inc['headline'])}</h1>
<div class="kv"><span>Trigger <b>{esc(tr['label'])}</b></span><span>Detail <b>{esc(tr['detail'])}</b></span>
<span>Window <b>{inc['window']['pre_s']}s before / {inc['window']['post_s']}s after</b></span></div></section>
<div class="grid2">{tables}</div>{oom}
<div class="card"><h2>Timeline</h2><ul class="tl">{tl}</ul></div>
{lim_html}<div class="card"><h2>Signals</h2><div class="grid2">{"".join(charts)}</div></div>
<footer>{inc['recorder']['events_analyzed']} events analysed · sources: {esc(', '.join(inc['recorder']['sources']))}.
Attribution = a process's share of machine-wide consumption in the pre-incident window.</footer>
</main></body></html>"""


# --------------------------------------------------------------------------- files
def write_all(inc: dict, out_dir: str, events=None) -> dict[str, str]:
    """Write txt/json/html (+ the raw events of the incident window when given).
    Everything is admin-only (0640 files, 0750 dir): reports name processes."""
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True, mode=0o750)
    os.chmod(d, 0o750)
    stem = f"incident-{inc['id']}"
    paths = {}
    for ext, body in (("json", json.dumps(inc, indent=2)), ("txt", to_text(inc)), ("html", to_html(inc))):
        p = d / f"{stem}.{ext}"
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(body)
        paths[ext] = str(p)
    if events:
        p = d / f"{stem}.events.jsonl"
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            for e in events:
                f.write(e.to_json() + "\n")
        paths["events"] = str(p)
    return paths
