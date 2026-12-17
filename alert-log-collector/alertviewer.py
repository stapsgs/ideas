#!/usr/bin/env python3
"""alertviewer: pull recent alert-log entries and the trace files they mention from
one or more Oracle hosts (collect.sh over ssh, read-only on the host) and build a
local web page.  Python 3.8+, standard library only, works on Windows/macOS/Linux.

  python alertviewer.py -m 120 oracle@primary oracle@standby
  python alertviewer.py --from-file out/x/raw/01_host.txt          (no ssh, re-render)
"""
import argparse
import concurrent.futures as cf
import datetime as dt
import html
import os
import pathlib
import re
import subprocess
import sys
import webbrowser

HERE = os.path.dirname(os.path.abspath(__file__))
HEAD_RE = re.compile(rb"^(@@ALERTVIEWER@@\d+\|)HOST\|")
TS_RE = re.compile(r"^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)\.(\d{1,6})\d* ([+-]\d\d:\d\d)$")
ERR_RE = re.compile(r"\b(?:ORA|TNS)-\d{3,5}\b")
# Oracle often writes the number alone: "terminated with error 1578", "PARSE ERROR: ... error=942"
ARG_RE = re.compile(r"\bORA-0*(600|7445)\b[^\[\n]*\[([^\]\n]{1,40})\]")      # ORA-600 [3020]: the first argument matters
NUM_RE = re.compile(r"\b(?:error|exception)[ :=]+(\d{1,5})\b|\bError (\d{1,5}) during\b", re.I)
LEVELS = {"err": 3, "warn": 2, "event": 1}
# (level, kind, pattern) per alert line; the first rule that matches a line decides that line, and an
# entry takes the most severe level of its lines. Specific rules come before the generic ones below them.
RULES = [(lv, kind, re.compile(rx, re.I)) for lv, kind, rx in (
    ("", "", r"Unable to obtain current patch information|Dumping current patch information"),  # normal on a standby
    ("warn", "Parse errors", r"PARSE ERROR:|too many parse errors|Parse failure in sqlid"),
    ("warn", "Redo transport", r"Error \d+ received logging on to the standby|Error \d+ for LNO|"
                               r"Error \d+ connecting to standby|krsg_check_connection"),
    ("warn", "Network (TNS)", r"Fatal NI connect error|\bTNS-\d{5}\b|"
                              r"ORA-0*(?:609|3113|3135|3136|12170|12514|12537|12541|12543|12547|12560)\b|opiodr aborting process|Tns error struct|"
                              r"n[st] (?:main|secondary) err code|nt OS err code|inbound connection timed out"),
    ("warn", "Slow redo write", r"long redo log write elapsed|log write elapsed time"),
    ("warn", "Datafile resize refused", r"ORA-0*3297\b"),
    ("warn", "MMON slave suspended", r"Suspending MMON slave"),
    ("err", "Deadlock", r"ORA-0*60\b|Deadlock detected|Global Enqueue Services Deadlock"),
    ("err", "Oracle Text", r"\bDRG-\d+"),
    ("warn", "Trace file size limit", r"Non critical error ORA-48913|ORA-48913: Writing into trace file failed"),
    ("warn", "Control file enqueue, retried", r"Error ORA-0*235 occurred|This error can be ignored"),
    ("err", "Lost write", r"Lost write in file|lost write on the primary|data block with invalid SCN"),
    ("err", "Backup failed", r"autobackup failed|backup failed|RMAN-0*3009"),
    ("err", "Block corruption", r"corrupt|Hex dump of \(file|CORRUPTING BLOCK|block checksum|fractured block"),
    ("err", "Instance terminated", r"terminating the instance|Instance terminated by|Shutting down ORACLE instance "
                                   r"\(abort\)|instance crash|killing the instance"),
    ("err", "Process died", r"Restarting dead background process|background process \S+ died|"
                            r"process \S+ (?:died|is hung)|PMON failed"),
    ("err", "Incident", r"incident=\d+|\bIncident details in\b|package the incident|internal routine has requested a dump"),
    ("err", "Recovery failed", r"Recovery (?:failed|aborted|interrupted)|(?:terminated|aborted|exited|failed) (?:with|due to) "
                               r"(?:error|exception)|open resetlogs may fail|left media fuzzy|Errors with log"),
    ("err", "ASM disk / diskgroup", r"is offline for (?:reads|writes)|(?:force )?dismount(?:ing|ed)? (?:of )?(?:disk)?group|"
                                    r"disk \S+ .*offlined|diskgroup \S+ was dismounted"),
    ("err", "Space", r"unable to extend|Archiver is unable|Archival stopped, error|archiver error|no free space|"
                     r"out of space|ORA-19809"),
    ("warn", "Data Guard", r"MRP has not responded|Wait timeout: thread|\bgap\b.*(?:detected|sequence)|"
                           r"FAL\[.*(?:failed|unable)|not shipping logs|Fetching gap"),
    ("warn", "Space", r"db_recovery_file_dest_size of .* used|ORA-19815|free up space from recovery area|Checkpoint not complete|"
                      r"cannot allocate new log|Private strand flush not complete"),
    ("warn", "Change tracking", r"change tracking (?:error|file is not usable)|KRC_TRACE_DUMP"),
    ("err", "Error", r"Errors in file|\b(?:ORA|TNS)-\d{3,5}\b|\bfatal\b|\bError \d+ during\b|\bfailed with (?:error|status)"),
    ("warn", "Warning", r"\bWARNING\b|\bWarning:"),
    ("event", "Start / stop", r"Starting ORACLE instance|Shutting down ORACLE instance|Instance shutdown complete|"
                              r"Shutdown is initiated by|Database mounted|opened for read only access|"
                              r"Completed: ALTER (?:DATABASE|PLUGGABLE DATABASE) (?:OPEN|MOUNT|CLOSE|DISMOUNT)"),
    ("event", "Session killed", r"KILL SESSION for sid"),
    ("event", "DBA action", r"^(?:\S+\(\d+\):)?ALTER (?:DATABASE|SYSTEM|PLUGGABLE|TABLESPACE|DISKGROUP)\b|"
                            r"Managed Standby Recovery Canceled|Media Recovery Start"),
)]


# Data Guard role from the alert text itself: the newest line that only one role writes wins.
ROLE_RULES = [(re.compile(rx), role) for rx, role in (
    (r"Thread \d+ advanced to log sequence", "primary"),          # log switch: only the primary switches logs
    (r"Switchover: Complete - Database mounted as primary|DBROLE: +\S+ +to a PRIMARY|Standby became primary|"
     r"Failover complete|Database role changed to PRIMARY", "primary"),
    (r"Physical Standby Database mounted|Media Recovery Waiting for|Recovery of Online Redo Log|"
     r"rfs \(PID:\d+\): (?:Selected LNO|Opened log)|Managed Standby Recovery starting|"
     r"Switchover: Complete - Database mounted as (?:physical )?standby|DBROLE: +\S+ +to a (?:PHYSICAL )?STANDBY",
     "standby"),
)]
ROLE_RANK = {"primary": 0, "standby": 1}


def role(entries):
    """[(datetime, lines)] -> (role or None, time of the evidence, the line)"""
    for t, lines in reversed(entries):
        for ln in reversed(lines):
            for rx, r in ROLE_RULES:
                if rx.search(ln):
                    return r, t, ln.strip()
    return None, None, None


def classify(text):
    """Alert entry text -> (level '', 'event', 'warn' or 'err'; [(kind, level)]; ORA codes incl. bare numbers)."""
    level, kinds, codes = "", [], set(ERR_RE.findall(text))
    for ln in text.split("\n"):
        for lv, kind, rx in RULES:
            if rx.search(ln):
                if lv:
                    old = dict(kinds).get(kind)
                    if old is None:
                        kinds.append((kind, lv))
                    elif LEVELS[lv] > LEVELS[old]:
                        kinds[[k for k, _ in kinds].index(kind)] = (kind, lv)
                    if LEVELS[lv] > LEVELS.get(level, 0):
                        level = lv
                    if lv == "err":
                        for m in NUM_RE.finditer(ln):
                            codes.add("ORA-%05d" % int(m.group(1) or m.group(2)))
                break
    codes = {c if "-0" in c or len(c) >= 9 else "%s-%05d" % (c[:3], int(c[4:])) for c in codes}
    for m in ARG_RE.finditer(text):                  # ORA-00600 -> ORA-00600 [3020]
        codes.discard("ORA-%05d" % int(m.group(1)))
        codes.add("ORA-%05d [%s]" % (int(m.group(1)), m.group(2)))
    return level, kinds, codes
TRC_RE = re.compile(r"/[A-Za-z0-9_./+-]+\.trc")
TRC_CAP = 2_000_000          # bytes per trace, as in collect.sh (head -c)
ALERT_CAP = 5_000_000        # bytes of alert text per ADR home, as in collect.sh (tail -c)


def pull(dest, minutes, ssh_opts, timeout):
    """Run collect.sh on dest through ssh; return (stream bytes, stderr text)."""
    with open(os.path.join(HERE, "collect.sh"), "rb") as f:
        script = f.read().replace(b"\r\n", b"\n")      # Windows checkouts add CR
    remote = "timeout -k 10 %d bash --norc --noprofile -s -- %d" % (timeout, minutes)
    p = subprocess.run(["ssh", "-C", "-o", "BatchMode=yes", *ssh_opts, dest, remote],
                       input=script, capture_output=True, timeout=timeout + 30)
    return p.stdout, p.stderr.decode("utf-8", "replace").strip()


def parse(raw):
    """Collector stream -> dict(host, epoch, minutes, alerts[], traces[], skipped[], complete)."""
    m = HEAD_RE.match(raw)
    if not m:
        raise ValueError("not a collector stream: %r" % raw[:80])
    MARK = m.group(1)                                # per-run marker chosen by the host
    out = {"host": "?", "minutes": 0, "alerts": [], "traces": [], "skipped": [], "complete": False}
    cur = None

    def close():
        if cur is not None:
            body = b"".join(cur["buf"])
            cur["text"] = (body[:-1] if body.endswith(b"\n") else body).decode("utf-8", "replace")
            del cur["buf"]

    for line in raw.splitlines(keepends=True):
        if not line.startswith(MARK):
            if cur is not None:
                cur["buf"].append(line)
            continue
        close()
        cur = None
        f = line.rstrip(b"\n").decode("utf-8", "replace").split("|")
        f += [""] * 4                                # older collectors send fewer fields
        if f[1] == "HOST":
            out["host"], out["minutes"] = f[2], int(f[3])
        elif f[1] == "ALERT":
            cur = {"home": f[2], "buf": []}
            out["alerts"].append(cur)
        elif f[1] == "SKIP":
            out["skipped"].append((f[2], f[3] or "adrci returned no alert text or timed out"))
        elif f[1] == "COUNT":                        # home|alert_cut|traces_sent|traces_unreadable|refs_not_followed
            for a in out["alerts"]:
                if a["home"] == f[2]:
                    a["count"] = [int(x) if x.isdigit() else 0 for x in f[3:7]]
        elif f[1] == "TRACE":
            cur = {"path": f[2], "buf": []}
            out["traces"].append(cur)
        elif f[1] == "END":
            out["complete"] = True
    close()
    for t in out["traces"]:
        t["cut"] = len(t["text"].encode("utf-8", "replace")) >= TRC_CAP
    bad = [a for a in out["alerts"] if a["text"].lstrip().startswith("DIA-")]   # adrci error, not alert text
    out["skipped"] += [(a["home"], "adrci error") for a in bad]
    out["alerts"] = [a for a in out["alerts"] if a not in bad]
    for a in out["alerts"]:                          # parse here so a bad host fails alone
        a["entries"] = entries(a["text"])
        a["role"], a["role_t"], a["role_line"] = role(a["entries"])
    done = {a["home"] for a in out["alerts"]}
    out["skipped"] = sorted({s for s in out["skipped"] if s[0] not in done})
    return out


def entries(alert_text):
    """adrci 'show alert -term' text -> [(datetime, [lines])]"""
    res, cur = [], None
    for ln in alert_text.split("\n"):
        m = TS_RE.match(ln)
        if m:
            frac = (m.group(3) + "000000")[:6]
            try:
                t = dt.datetime.fromisoformat("%sT%s.%s%s" % (m.group(1), m.group(2), frac, m.group(4)))
            except ValueError:                       # looks like a timestamp but is not one
                if cur is not None:
                    cur[1].append(ln)
                continue
            cur = (t, [])
            res.append(cur)
        elif cur is not None and ln.strip():
            cur[1].append(ln)
    return [e for e in res if e[1]]


def limits(a):
    """Warnings for one ADR home: what the collector's limits left out."""
    c = a.get("count")
    if c is None:                                    # older collector: guess from the size
        return "" if len(a["text"]) < ALERT_CAP - 10 else ' &middot; <span class="warn">only the newest 5 MB shown</span>'
    cut, sent, bad, left = c
    w = []
    if cut:
        w.append("only the newest 5 MB shown")
    if left:
        w.append("%d trace references not followed (limit 100 traces)" % left)
    if bad:
        w.append("%d trace names missing or outside the ADR home" % bad)
    return "".join(' &middot; <span class="warn">%s</span>' % x for x in w)


def group(rows, gap=180):
    """Fold repeats: consecutive entries of one source whose text differs only in numbers, within gap seconds."""
    sig = lambda r: (r[1], r[3], re.sub(r"0x[0-9a-f]+|\d+", "#", r[2])[:300])
    out, last = [], {}
    for r in rows:                                   # newest first
        g = last.get(r[1])
        if g is not None and sig(g[-1]) == sig(r) and (g[-1][0] - r[0]).total_seconds() <= gap:
            g.append(r)
            continue
        g = [r]
        out.append(g)
        last[r[1]] = g
    return out


def activity(rows, srcs, width=1100):
    """One strip per source: entries per time bucket, coloured by the worst level in the bucket (inline SVG)."""
    if not rows:
        return ""
    t0, t1 = rows[-1][0], rows[0][0]
    secs = max(60, (t1 - t0).total_seconds())
    step = next(s for s in (60, 120, 300, 600, 900, 1800, 3600, 7200, 21600, 86400, 10 ** 9) if secs / s <= 150)
    nb = int(secs // step) + 1
    base = t0.timestamp() // step * step
    lw = 200
    bw, rh = (width - lw) / nb, 46
    data = {s: [[0, 0] for _ in range(nb)] for s in srcs}
    for t, src, text, level, ks, hl in rows:
        b = min(nb - 1, int((t.timestamp() - base) // step))
        cell = data[src][b]
        cell[0] += 1
        cell[1] = max(cell[1], LEVELS.get(level, 0))
    top = max(1, max(c[0] for s in srcs for c in data[s]))
    col = {0: "var(--bar0)", 1: "var(--acc)", 2: "var(--wrn)", 3: "var(--err)"}
    svg = ['<svg class="act" viewBox="0 0 %d %d" width="100%%" role="img" aria-label="Alert activity per %d s">'
           % (width, rh * len(srcs) + 22, step)]
    for i, s in enumerate(srcs):
        y = i * rh
        svg.append('<text x="0" y="%d" class="lbl">%s</text>' % (y + rh / 2 + 4, html.escape(s[:30])))
        svg.append('<line x1="%d" x2="%d" y1="%d" y2="%d" class="ax"/>' % (lw, width, y + rh - 4, y + rh - 4))
        for b, (n, lv) in enumerate(data[s]):
            if n:
                hgt = max(2, (rh - 10) * (n ** 0.5) / (top ** 0.5))       # square root: one error still shows
                tb = dt.datetime.fromtimestamp(base + b * step, t0.tzinfo)
                svg.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="%s" rx="1"/>'
                           % (lw + b * bw, y + rh - 4 - hgt, max(1, bw - 1), hgt, col[lv]))
                a0 = int(base + b * step)              # full-height click target: thin bars stay clickable
                svg.append('<rect class="hit" x="%.1f" y="%d" width="%.1f" height="%d" data-src="%s" data-a="%d" '
                           'data-b="%d"><title>%s %s: %d entries (click to open)</title></rect>'
                           % (lw + b * bw, y + 2, max(1, bw), rh - 6, html.escape(s, True), a0, a0 + step,
                              html.escape(s), tb.strftime("%m-%d %H:%M"), n))
    for k in range(0, nb, max(1, nb // 8)):
        tb = dt.datetime.fromtimestamp(base + k * step, t0.tzinfo)
        svg.append('<text x="%.1f" y="%d" class="tick">%s</text>' % (lw + k * bw, rh * len(srcs) + 16,
                                                                     tb.strftime("%H:%M" if secs < 172800 else "%m-%d")))
    svg.append("</svg>")
    return ('<h2>Activity</h2><div class="actbox">%s<div class="legend"><i style="background:var(--err)"></i>errors '
            '<i style="background:var(--wrn)"></i>warnings <i style="background:var(--acc)"></i>events '
            '<i style="background:var(--bar0)"></i>other &middot; one bar per %s, height = entries (square root)</div></div>'
            % ("".join(svg), "%d min" % (step // 60) if step < 3600 else "%d h" % (step // 3600)))


def safe_name(s):
    return re.sub(r"[^A-Za-z0-9_.+-]", "_", s)[-80:]


def linkify(text, links):
    """HTML-escape text; trace paths that were collected become links."""
    if ".trc" not in text:
        return html.escape(text)
    out, pos = [], 0
    for m in TRC_RE.finditer(text):
        out.append(html.escape(text[pos:m.start()]))
        p = m.group(0)
        if p in links:
            out.append('<a href="%s">%s</a>' % (html.escape(links[p], True), html.escape(p)))
        else:
            out.append(html.escape(p))
        pos = m.end()
    out.append(html.escape(text[pos:]))
    return "".join(out)


CSS = """
:root{--bg:#f6f7f9;--card:#fff;--fg:#1c2330;--mut:#687385;--line:#e3e6eb;--err:#c62828;--errbg:#fdecec;
--acc:#1f5fbf;--chip:#eef2f8;--bar0:#c3cad5;--wrn:#9a6700;--warnbg:#fff6dc;--mono:ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace}
@media(prefers-color-scheme:dark){:root{--bg:#12161c;--card:#1a2029;--fg:#e4e8ee;--mut:#93a0b4;--line:#2a323e;
--err:#ff7b72;--errbg:#3a1d1f;--bar0:#4a5566;--wrn:#e3b341;--warnbg:#33290f;--acc:#6aa5ff;--chip:#232b37}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1500px;margin:0 auto;padding:20px}h1{font-size:20px;margin:0 0 2px}h2{font-size:15px;margin:26px 0 10px}
.sub{color:var(--mut);margin-bottom:16px}a{color:var(--acc)}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.card b{display:block;font-size:13px;word-break:break-all}.card .n{font-size:22px;font-weight:650}
.card .n.bad{color:var(--err)}.card small{color:var(--mut)}.card.fail{border-color:var(--err)}
table{border-collapse:collapse;width:100%;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--mut);font-weight:600}tr:last-child td{border-bottom:0}
td.num{text-align:right;font-variant-numeric:tabular-nums}
.code{font-family:var(--mono);cursor:pointer;color:var(--err);font-weight:600}
.bar{position:sticky;top:0;background:var(--bg);padding:10px 0;display:flex;gap:14px;align-items:center;flex-wrap:wrap;z-index:2}
.bar input[type=search]{flex:1;min-width:220px;padding:7px 10px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg)}
.e{display:grid;grid-template-columns:175px 210px 1fr;gap:10px;padding:6px 10px;border-bottom:1px solid var(--line);background:var(--card)}
.e.err{background:var(--errbg);border-left:3px solid var(--err);padding-left:7px}
.e .t{font-family:var(--mono);font-size:12px;color:var(--mut);white-space:nowrap}
.chip{display:inline-block;background:var(--chip);border-radius:10px;padding:1px 8px;font-size:12px;word-break:break-all}
.e pre{margin:0;font-family:var(--mono);font-size:12.5px;white-space:pre-wrap;word-break:break-word}
.e pre mark{background:none;color:var(--err);font-weight:700}
#tl{border:1px solid var(--line);border-radius:8px;overflow:hidden}.hide{display:none!important}
.warn{color:var(--err)}
.e.warn{background:var(--warnbg);border-left:3px solid var(--wrn);padding-left:7px;color:inherit}
.e.event{border-left:3px solid var(--acc);padding-left:7px}
.kind{display:inline-block;border-radius:10px;padding:1px 8px;font-size:11.5px;margin-top:3px;font-weight:600}
.kind.err{background:var(--errbg);color:var(--err)}.kind.warn{background:var(--warnbg);color:var(--wrn)}
.kind.event{background:var(--chip);color:var(--acc)}
.act{display:block}.act .lbl{font-size:12px;fill:var(--fg)}.act .tick{font-size:11px;fill:var(--mut)}
.act .ax{stroke:var(--line)}.act .hit{fill:transparent;cursor:pointer}.act .hit:hover{fill:var(--acc);fill-opacity:.12}
.act .hit.sel{fill:var(--acc);fill-opacity:.22}
@keyframes fl{0%{box-shadow:inset 0 0 0 3px var(--acc)}100%{box-shadow:inset 0 0 0 3px transparent}}.e.flash{animation:fl 2.2s ease-out}.actbox{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px}
.legend{font-size:12px;color:var(--mut);margin-top:6px}.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin:0 3px 0 10px}
td.t{font-family:var(--mono);font-size:12px;white-space:nowrap}.e .x{color:var(--mut);font-weight:600}
.e details summary{cursor:pointer;color:var(--mut);font-size:12px;margin-top:4px}.e details pre{opacity:.85;margin-top:4px}
.kind.filt{cursor:pointer}
.rolel{margin:6px 0 2px}.role{display:inline-block;border-radius:4px;padding:1px 7px;font-size:11.5px;font-weight:700;letter-spacing:.04em}
.role.primary{background:#1f6f43;color:#fff}.role.standby{background:#2b5aa8;color:#fff}
.role.mismatch{background:var(--err);color:#fff}.role.unknown{background:var(--chip);color:var(--mut)}
.chip.s0{background:#e3ecfb}.chip.s1{background:#f6e3f2}.chip.s2{background:#e2f3ea}.chip.s3{background:#f7ecdd}
.chip.s4{background:#e8e4f7}.chip.s5{background:#e0f1f4}
@media(prefers-color-scheme:dark){.chip.s0{background:#1f3350}.chip.s1{background:#43253d}.chip.s2{background:#1d3a2b}
.chip.s3{background:#41321e}.chip.s4{background:#2f2a4a}.chip.s5{background:#1c3a40}}
.bar select{padding:6px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg)}
"""

JS = """
const q=document.getElementById('q'),eo=document.getElementById('eo'),cnt=document.getElementById('cnt');
function f(){const s=q.value.toLowerCase();let n=0;
 const off=new Set([...document.querySelectorAll('.src:not(:checked)')].map(x=>x.value));
 document.querySelectorAll('.e').forEach(e=>{
  const ok=(+e.dataset.l>=+eo.value)&&!off.has(e.dataset.src)&&(!s||e.textContent.toLowerCase().includes(s));
  e.classList.toggle('hide',!ok);if(ok)n++;});cnt.textContent=n+' entries shown';}
q.addEventListener('input',f);eo.addEventListener('change',f);
document.querySelectorAll('.src').forEach(x=>x.addEventListener('change',f));
document.querySelectorAll('.act .hit').forEach(r=>r.addEventListener('click',()=>{
 const a=+r.dataset.a,b=+r.dataset.b,src=r.dataset.src;
 const es=[...document.querySelectorAll('.e')].filter(e=>e.dataset.src===src&&+e.dataset.t0<b&&+e.dataset.t>=a);
 if(!es.length)return;
 es.sort((x,y)=>(+y.dataset.lm-+x.dataset.lm)||(+x.dataset.t0-+y.dataset.t0));   // worst first, then earliest
 const e=es[0];
 if(e.classList.contains('hide')){q.value='';eo.value='0';document.querySelectorAll('.src').forEach(x=>x.checked=true);f();}
 const d=e.querySelector('details');if(d&&(+e.dataset.t>=b||+e.dataset.l<+e.dataset.lm))d.open=true;
 document.querySelectorAll('.act .hit.sel').forEach(x=>x.classList.remove('sel'));r.classList.add('sel');
 e.scrollIntoView({behavior:'smooth',block:'center'});
 e.classList.remove('flash');void e.offsetWidth;e.classList.add('flash');}));
document.querySelectorAll('.kind.filt').forEach(c=>c.addEventListener('click',()=>{q.value=c.textContent;f();
 document.getElementById('tlh').scrollIntoView();}));
document.querySelectorAll('.code').forEach(c=>c.addEventListener('click',()=>{q.value=c.textContent;f();
 document.getElementById('tlh').scrollIntoView();}));f();
"""


def build(results, outdir, minutes, title="Oracle alert logs and traces", extra=""):
    """results: [(label, parsed|None, error text)] -> writes index.html, returns its path.
    A parsed result may carry "label" (shown instead of host + ADR home); extra is HTML put above the tables."""
    os.makedirs(os.path.join(outdir, "traces"), exist_ok=True)
    trace_rows, rows, cards, codes, kinds = [], [], [], {}, {}
    n = 0
    rank = lambda d: min([ROLE_RANK.get(a.get("role"), 2) for a in d["alerts"]] or [2]) if d else 3
    results = sorted(results, key=lambda r: rank(r[1]))      # primary first, then standby, then the rest
    srank = {}
    for label, d, err in results:
        if d is None:
            cards.append('<div class="card fail"><b>%s</b><div class="n bad">failed</div><small>%s</small></div>'
                         % (html.escape(label), html.escape(err or "no data")))
            continue
        hl = {}                                      # trace path on this host -> local file
        for t in d["traces"]:
            n += 1
            fn = "%03d_%s_%s.txt" % (n, safe_name(d["host"]), safe_name(os.path.basename(t["path"])))
            with open(os.path.join(outdir, "traces", fn), "w", encoding="utf-8", newline="\n") as f:
                f.write(t["text"])
            hl[t["path"]] = "traces/" + fn
            trace_rows.append((d["host"], t["path"], "traces/" + fn, len(t["text"]), t["cut"]))
        for a in d["alerts"]:
            src = "%s %s" % (d.get("label") or d["host"], a["home"].rsplit("/", 1)[-1])
            if d.get("label") and len(d["alerts"]) == 1:
                src = d["label"]
            if a.get("role") and a["role"] not in src.lower():
                src += " (%s)" % a["role"]
            srank[src] = ROLE_RANK.get(a.get("role"), 2)
            es = a["entries"]
            nerr = nwarn = 0
            for t, lines in es:
                text = "\n".join(lines)
                level, ks, found = classify(text)
                nerr += level == "err"
                nwarn += level == "warn"
                for c in found if level == "err" else ():
                    k = codes.setdefault(c, {"n": 0, "src": set(), "first": t, "last": t})
                    k["n"] += 1
                    k["src"].add(src)
                    k["first"], k["last"] = min(k["first"], t), max(k["last"], t)
                for kind, klv in ks:
                    k = kinds.setdefault(kind, {"n": 0, "src": {}, "first": t, "last": t, "codes": {}, "level": klv})
                    k["n"] += 1
                    k["src"][src] = k["src"].get(src, 0) + 1
                    k["first"], k["last"] = min(k["first"], t), max(k["last"], t)
                    if LEVELS[klv] > LEVELS[k["level"]]:
                        k["level"] = klv
                    for c in found:
                        k["codes"][c] = k["codes"].get(c, 0) + 1
                rows.append((t, src, text, level, ks, hl))
            rl = ('<span class="role %s">%s</span> <small title="%s">as of %s</small>'
                  % (a["role"], a["role"].upper(), html.escape(a["role_line"], True), a["role_t"].strftime("%m-%d %H:%M:%S"))
                  if a.get("role") else "")
            want = d.get("expected_role")                # the role the caller said this database has
            if want and a.get("role") and want != a["role"]:
                rl += ' <span class="role mismatch" title="the log says %s">given as %s</span>' % (a["role"], want.upper())
            elif want and not a.get("role"):
                rl = '<span class="role unknown" title="no role line in this window">given as %s</span>' % want.upper()
            rl = '<div class="rolel">%s</div>' % rl if rl else ""
            cards.append('<div class="card"><b>%s</b><small>%s</small>%s<div class="n%s">%d errors</div>'
                         '<small>%d warnings &middot; %d entries in window%s%s</small></div>'
                         % (html.escape(src), html.escape(a["home"]), rl, " bad" if nerr else "", nerr, nwarn, len(es),
                            "" if d["complete"] else ' &middot; <span class="warn">stream incomplete</span>',
                            limits(a)))
        for home, why in d["skipped"]:
            cards.append('<div class="card fail"><b>%s</b><small>%s</small><div class="n bad">not read</div>'
                         '<small>%s</small></div>'
                         % (html.escape(d["host"]), html.escape(home), html.escape(why)))
        if not d["alerts"] and not d["skipped"]:
            cards.append('<div class="card fail"><b>%s</b><div class="n bad">nothing read</div><small>%s</small></div>'
                         % (html.escape(label), html.escape(err[:600] or "no database or ASM diagnostic home found "
                                                            "through /etc/oratab" if d["complete"] else "stream ended early")))
    rows.sort(key=lambda r: r[0], reverse=True)
    srcs = sorted({r[1] for r in rows}, key=lambda s: (srank.get(s, 2), s))
    span = ("%s &ndash; %s" % (rows[-1][0].strftime("%Y-%m-%d %H:%M"), rows[0][0].strftime("%Y-%m-%d %H:%M %z"))
            if rows else "no entries")

    h = ['<!doctype html><html lang="en"><head><meta charset="utf-8"><title>%s</title>' % html.escape(title),
         '<meta name="viewport" content="width=device-width,initial-scale=1"><style>', CSS, "</style></head><body><main>",
         "<h1>%s</h1>" % html.escape(title),
         '<div class="sub">Last %d minutes &middot; entries %s &middot; generated %s &middot; %d hosts</div>'
         % (minutes, span, dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"), len(results)),
         '<div class="cards">', "".join(cards), "</div>", activity(rows, srcs), extra]
    if kinds:
        h.append("<h2>Problems by kind</h2><table><tr><th>Kind</th><th>Entries</th><th>First seen</th><th>Last seen</th>"
                 "<th>Codes</th><th>Where</th></tr>")
        for kind, k in sorted(kinds.items(), key=lambda x: (-LEVELS[x[1]["level"]], x[1]["first"])):
            top = sorted(k["codes"].items(), key=lambda c: -c[1])[:6]
            h.append('<tr><td><span class="kind %s filt">%s</span></td><td class="num">%d</td><td class="t">%s</td>'
                     '<td class="t">%s</td><td>%s</td><td>%s</td></tr>'
                     % (k["level"], html.escape(kind), k["n"], k["first"].strftime("%m-%d %H:%M:%S"),
                        k["last"].strftime("%m-%d %H:%M:%S"),
                        " ".join('<span class="code">%s</span>&times;%d' % c for c in top),
                        " ".join('<span class="chip">%s &times;%d</span>' % (html.escape(s), n)
                                 for s, n in sorted(k["src"].items()))))
        h.append("</table>")
    if codes:
        h.append("<h2>Errors by code</h2><table><tr><th>Code</th><th>Entries</th><th>First seen</th><th>Last seen</th><th>Where</th></tr>")
        for c, k in sorted(codes.items(), key=lambda x: (-x[1]["n"], x[0])):
            h.append('<tr><td><span class="code">%s</span></td><td class="num">%d</td><td>%s</td><td>%s</td><td>%s</td></tr>'
                     % (c, k["n"], k["first"].strftime("%Y-%m-%d %H:%M:%S %z"), k["last"].strftime("%Y-%m-%d %H:%M:%S %z"),
                        " ".join('<span class="chip">%s</span>' % html.escape(s) for s in sorted(k["src"]))))
        h.append("</table>")
    if trace_rows:
        h.append("<h2>Trace files collected</h2><table><tr><th>Host</th><th>Trace file</th><th>Pulled</th><th></th></tr>")
        for host, path, link, size, cut in trace_rows:
            h.append('<tr><td>%s</td><td><a href="%s">%s</a></td><td class="num">%d KB</td><td>%s</td></tr>'
                     % (html.escape(host), html.escape(link, True), html.escape(path), size // 1000,
                        "first 2 MB of the file only" if cut else "whole file"))
        h.append("</table>")
    h.append('<h2 id="tlh">Timeline, newest first</h2><div class="bar"><input id="q" type="search" '
             'placeholder="Filter: ORA-00600, file name, any text">'
             '<select id="eo"><option value="0">all entries</option><option value="1">events, warnings, errors</option>'
             '<option value="2">warnings and errors</option><option value="3">errors only</option></select>')
    for s in srcs:
        h.append('<label><input class="src" type="checkbox" checked value="%s"> %s</label>'
                 % (html.escape(s, True), html.escape(s)))
    h.append('<span id="cnt" class="sub" style="margin:0"></span></div><div id="tl">')
    for g in group(rows):
        t, src, text, level, ks, hl = g[0]
        body = ERR_RE.sub(lambda m: "<mark>%s</mark>" % m.group(0), linkify(text, hl))
        more = ""
        if len(g) > 1:                               # newest shown, the rest folded
            rest = "\n".join("%s  %s" % (r[0].strftime("%H:%M:%S"), r[2]) for r in g[1:])
            more = ('<details><summary>%d more like this, %s &ndash; %s</summary><pre>%s</pre></details>'
                    % (len(g) - 1, g[-1][0].strftime("%H:%M:%S"), g[1][0].strftime("%H:%M:%S"),
                       ERR_RE.sub(lambda m: "<mark>%s</mark>" % m.group(0), linkify(rest, hl))))
        lv_max = max(LEVELS.get(r[3], 0) for r in g)
        h.append('<div class="e %s" data-l="%d" data-lm="%d" data-t="%d" data-t0="%d" data-src="%s" data-k="%s">'
                 '<span class="t">%s%s</span><span><span class="chip s%d">%s</span>%s</span><div><pre>%s</pre>%s</div></div>'
                 % (level, LEVELS.get(level, 0), lv_max, t.timestamp(), g[-1][0].timestamp(),
                    html.escape(src, True), html.escape("|".join(k for k, _ in ks), True),
                    t.strftime("%Y-%m-%d %H:%M:%S"), ' <span class="x">&times;%d</span>' % len(g) if len(g) > 1 else "",
                    srcs.index(src) % 6, html.escape(src),
                    "".join(' <span class="kind %s">%s</span>' % (kl, html.escape(k)) for k, kl in ks), body, more))
    if not rows:
        h.append('<div class="e"><span></span><span></span><pre>No alert-log entries in this window.</pre></div>')
    h.append("</div></main><script>" + JS + "</script></body></html>")
    path = os.path.join(outdir, "index.html")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("".join(h))
    return path


def main():
    ap = argparse.ArgumentParser(description="Pull Oracle alert logs and traces over ssh and build a web page.")
    ap.add_argument("hosts", nargs="+", help="ssh destinations (oracle@host), or saved streams with --from-file")
    ap.add_argument("-m", "--minutes", type=int, default=60, help="how far back to look (default 60)")
    ap.add_argument("-o", "--out", default="", help="output directory (default: ./out/<timestamp>)")
    ap.add_argument("--ssh-opt", action="append", default=[], metavar="OPT",
                    help="extra ssh argument, repeatable, e.g. --ssh-opt=-i --ssh-opt=C:/keys/id")
    ap.add_argument("--timeout", type=int, default=300, help="seconds per host (default 300)")
    ap.add_argument("--from-file", action="store_true", help="hosts are saved collector outputs (raw/*.txt); no ssh")
    ap.add_argument("--no-open", action="store_true", help="do not open the page in the browser")
    a = ap.parse_args()
    if not 1 <= a.minutes <= 99999:
        ap.error("--minutes must be 1..99999")
    if not 10 <= a.timeout <= 3600:
        ap.error("--timeout must be 10..3600")
    out = a.out or os.path.join("out", dt.datetime.now().strftime("%Y%m%d_%H%M%S"))
    os.makedirs(os.path.join(out, "raw"), exist_ok=True)

    def one(arg):
        i, dest = arg
        try:
            if a.from_file:
                with open(dest, "rb") as f:
                    raw, err = f.read(), ""
            else:
                raw, err = pull(dest, a.minutes, a.ssh_opt, a.timeout)
                if raw:
                    with open(os.path.join(out, "raw", "%02d_%s.txt" % (i, safe_name(dest))), "wb") as f:
                        f.write(raw)
            return dest, (parse(raw) if raw else None), err
        except Exception as e:                       # one bad host must not lose the others
            return dest, None, "%s: %s" % (type(e).__name__, e)

    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(one, enumerate(a.hosts, 1)))
    minutes = a.minutes
    if a.from_file:
        minutes = max([d["minutes"] for _, d, _ in results if d] or [a.minutes])
    page = build(results, out, minutes)
    for dest, d, err in results:
        print("%-40s %s" % (dest, "FAILED: " + err if d is None else
                            "%d alert logs, %d traces%s%s" % (len(d["alerts"]), len(d["traces"]),
                                                              "" if d["complete"] else " (INCOMPLETE)",
                                                              ", %d homes not read" % len(d["skipped"]) if d["skipped"] else "")))
    print("page:", os.path.abspath(page))
    if not a.no_open:
        webbrowser.open(pathlib.Path(page).resolve().as_uri())    # file:///C:/... on Windows
    return 0


if __name__ == "__main__":
    sys.exit(main())
