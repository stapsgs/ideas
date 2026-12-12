#!/usr/bin/env python3
"""dgviewer: one page for a Data Guard pair. Alert logs and trace files of the primary and the standby on one
time axis, plus redo generated, received and applied and the state of redo apply, read from the alert logs.

Live, over ssh (runs collect.sh on both hosts, read-only):
    python dgviewer.py --primary-name PROD --primary oracle@db1 --standby-name PRODSB --standby oracle@db2 -m 120

Offline, from copied files (alert_SID.log or .log.gz, plus a folder with the trace files, optional):
    python dgviewer.py --primary-name PROD --primary-alert alert_P.log.gz --primary-traces trc_P/ \\
                       --standby-name PRODSB --standby-alert alert_S.log.gz --standby-traces trc_S/ \\
                       --from "2026-12-10 16:00" --to "2026-12-10 18:15"
The two sides may mix: one live, one from files. Without --from/--to an offline side shows the last -m minutes
of its file. Python 3.8+, standard library only; reuses alertviewer.py from the same folder.
"""
import argparse
import concurrent.futures as cf
import datetime as dt
import gzip
import html
import os
import pathlib
import re
import sys
import webbrowser

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import alertviewer as av                             # noqa: E402

ISO_RE = re.compile(r"^(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)\.(\d{1,9})([+-]\d\d:\d\d)\s*$")   # alert_SID.log, 12.2+
GEN_RE = re.compile(r"Thread (\d+) advanced to log sequence (\d+)")
RECV_RE = re.compile(r"rfs \(PID:\d+\): (?:Selected LNO:\d+ for|Opened log for) T-(\d+)\.S-(\d+)")
APPLY_RE = re.compile(r"Recovery of Online Redo Log: Thread (\d+) Group \d+ Seq (\d+)|"
                      r"Media Recovery Log \S*thread_(\d+)_seq_(\d+)")
WAIT_RE = re.compile(r"Media Recovery Waiting for T-(\d+)\.S-(\d+)")
MRP_RE = [(re.compile(rx, re.I), state, bad) for rx, state, bad in (
    (r"MRP\d?: Background Media Recovery terminated with error (\d+)", "stopped by error ORA-%05d", True),
    (r"Media Recovery failed with error (\d+)", "failed with ORA-%05d", True),
    (r"Recovery Slave \S+ previously exited with exception (\d+)", "recovery slave died, ORA-%05d", True),
    (r"Managed Standby Recovery Canceled", "cancelled", True),
    (r"Background Media Recovery process shutdown", "MRP shut down", True),
    (r"Managed Standby Recovery starting Real Time Apply", "running, real-time apply", False),
    (r"Managed Standby Recovery not using Real Time Apply", "running, no real-time apply", False),
    (r"Background Managed Standby Recovery process started", "started", False),
    (r"Media Recovery Waiting for", "running, waiting for redo", False),
    (r"Recovery of Online Redo Log|Media Recovery Log ", "running, applying", False),
)]
NOTES = []                                           # remarks about the inputs, shown on the page
TRC_MAX, TRC_CAP, ALERT_CAP = 100, 2_000_000, 5_000_000      # the same limits as collect.sh


def read_text(path):
    with open(path, "rb") as f:
        head = f.read(2)
    op = gzip.open if head == b"\x1f\x8b" else open
    with op(path, "rb") as f:
        return f.read().decode("utf-8", "replace")


def file_stream(name, alert_path, trace_dir, lo, hi, minutes):
    """alert_SID.log (text, ISO timestamps) + trace folder -> the byte stream collect.sh would have sent."""
    blocks, cur = [], None
    for ln in read_text(alert_path).split("\n"):
        m = ISO_RE.match(ln)
        if m:
            cur = [dt.datetime.fromisoformat("%sT%s%s" % (m.group(1), m.group(2), m.group(4))), m, []]
            blocks.append(cur)
        elif cur is not None:
            cur[2].append(ln)
    if not blocks:
        raise ValueError("%s: no ISO timestamps (alert_SID.log of 12.2 or later expected)" % alert_path)
    end = blocks[-1][0]
    lo = lo.replace(tzinfo=end.tzinfo) if lo else end - dt.timedelta(minutes=minutes)
    hi = hi.replace(tzinfo=end.tzinfo) if hi else end
    text = []
    for t, m, lines in blocks:
        if lo <= t <= hi:
            text.append("%s %s.%s %s" % (m.group(1), m.group(2), (m.group(3) + "000000")[:6], m.group(4)))
            text.extend(lines)
    text = "\n".join(text)
    cut = len(text.encode()) > ALERT_CAP
    if cut:                                          # newest 5 MB, from a whole line, as collect.sh does
        text = text.encode()[-ALERT_CAP:].decode("utf-8", "ignore").split("\n", 1)[-1]
    homes = re.findall(r"(/\S+/diag/rdbms/[^/\s]+/[^/\s]+)/trace/", text)
    home = max(set(homes), key=homes.count) if homes else "file:" + os.path.basename(alert_path)
    mark = "@@ALERTVIEWER@@%d" % (abs(hash(name)) % 10 ** 9)
    out = ["%s|HOST|%s|%d" % (mark, name, int((hi - lo).total_seconds() // 60)), "",
           "%s|ALERT|%s" % (mark, home), "", "ADR Home = %s:" % home, "*" * 73, text]
    sent = bad = left = 0
    seen = set()
    if not trace_dir:                                # nothing to look in: say so once, do not count as unreadable
        NOTES.append("%s: no trace folder given, so %d trace files named in the window are not linked."
                     % (name, len(set(av.TRC_RE.findall(text)))))
        out += ["", "%s|COUNT|%s|%d|0|0|0" % (mark, home, cut), "", "%s|END|1" % mark, ""]
        return "\n".join(out).encode("utf-8")
    for ref in av.TRC_RE.findall(text):
        if ref in seen:
            continue
        seen.add(ref)
        if sent >= TRC_MAX:
            left += 1
            continue
        base = os.path.basename(ref)
        hit = [os.path.join(trace_dir, n) for n in (base, base + ".gz")] if trace_dir else []
        hit = [p for p in hit if os.path.isfile(p)]
        if not hit:
            bad += 1
            continue
        body = read_text(hit[0])[:TRC_CAP]
        out += ["", "%s|TRACE|%s" % (mark, ref), body]
        sent += 1
    out += ["", "%s|COUNT|%s|%d|%d|%d|%d" % (mark, home, cut, sent, bad, left), "", "%s|END|1" % mark, ""]
    return "\n".join(out).encode("utf-8")


def side_entries(d):
    """parsed stream -> [(datetime, text)] of every alert entry, oldest first"""
    es = [(t, "\n".join(lines)) for a in d["alerts"] for t, lines in a["entries"]]
    return sorted(es, key=lambda e: e[0])


def redo_series(entries):
    """-> dict kind -> {thread: [(time, seq)]} for gen, recv, apply; plus MRP events [(time, state, bad)]"""
    s = {"gen": {}, "recv": {}, "apply": {}}
    mrp = []
    for t, text in entries:
        for m in GEN_RE.finditer(text):
            s["gen"].setdefault(int(m.group(1)), []).append((t, int(m.group(2))))
        for m in RECV_RE.finditer(text):
            s["recv"].setdefault(int(m.group(1)), []).append((t, int(m.group(2))))
        for m in APPLY_RE.finditer(text):
            th, sq = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
            s["apply"].setdefault(int(th), []).append((t, int(sq)))
        for m in WAIT_RE.finditer(text):             # waiting for N: N-1 is done
            s["apply"].setdefault(int(m.group(1)), []).append((t, int(m.group(2)) - 1))
        for ln in text.split("\n"):
            for rx, state, bad in MRP_RE:
                m = rx.search(ln)
                if m:
                    st = state % int(m.group(1)) if "%" in state else state
                    if not mrp or mrp[-1][1] != st:
                        mrp.append((t, st, bad))
                    break
    for k in s:                                      # keep the running maximum: a sequence never goes back
        for th, pts in s[k].items():
            best, clean = -1, []
            for t, q in sorted(pts):
                if q > best:
                    best = q
                    clean.append((t, q))
            s[k][th] = clean
    return s, mrp


def last(pts):
    return pts[-1] if pts else (None, None)


def fmt(t):
    return t.strftime("%m-%d %H:%M:%S") if t else "&ndash;"


def chart(gen, recv, apply_, mrp, t0, t1, width=1100, height=260):
    """Step lines of the log sequence over time: generated (primary), received and applied (standby)."""
    series = [("generated on primary", gen, "var(--acc)"), ("received by standby", recv, "var(--wrn)"),
              ("applied on standby", apply_, "var(--ok)")]
    qs = [q for _, pts, _ in series for _, q in pts]
    if not qs:
        return '<p class="sub">No log sequence lines in this window.</p>'
    q0, q1 = min(qs), max(qs)
    q1 = max(q1, q0 + 1)
    lw, pad = 70, 24
    secs = max(60.0, (t1 - t0).total_seconds())
    X = lambda t: lw + (width - lw - 10) * (t - t0).total_seconds() / secs
    Y = lambda q: pad + (height - 2 * pad) * (1 - (q - q0) / (q1 - q0))
    svg = ['<svg class="seq" viewBox="0 0 %d %d" width="100%%" role="img" aria-label="Log sequence over time">'
           % (width, height + 20)]
    for i in range(5):                               # y grid
        q = q0 + (q1 - q0) * i / 4
        svg.append('<line x1="%d" x2="%d" y1="%.1f" y2="%.1f" class="ax"/><text x="%d" y="%.1f" class="tick" '
                   'text-anchor="end">%d</text>' % (lw, width - 10, Y(q), Y(q), lw - 6, Y(q) + 4, round(q)))
    for i in range(9):                               # x ticks
        t = t0 + dt.timedelta(seconds=secs * i / 8)
        svg.append('<text x="%.1f" y="%d" class="tick" text-anchor="middle">%s</text>'
                   % (X(t), height + 14, t.strftime("%H:%M" if secs < 172800 else "%m-%d")))
    for t, st, bad in mrp:                           # apply stops: red marker
        if bad and t0 <= t <= t1:
            svg.append('<line x1="%.1f" x2="%.1f" y1="%d" y2="%d" class="stop"><title>%s redo apply: %s</title></line>'
                       % (X(t), X(t), pad - 6, height - pad, t.strftime("%H:%M:%S"), html.escape(st)))
    for name, pts, col in series:
        if not pts:
            continue
        wide = col == "var(--acc)"                   # generated drawn wide underneath: received usually covers it
        d = "M%.1f %.1f" % (X(pts[0][0]), Y(pts[0][1]))
        for (ta, qa), (tb, qb) in zip(pts, pts[1:]):
            d += " H%.1f V%.1f" % (X(tb), Y(qb))
        d += " H%.1f" % X(t1)
        svg.append('<path d="%s" fill="none" stroke="%s" stroke-width="%s"%s><title>%s</title></path>'
                   % (d, col, 6 if wide else 2, ' stroke-opacity=".55"' if wide else "", html.escape(name)))
    svg.append("</svg>")
    legend = " ".join('<i style="background:%s"></i>%s' % (c, html.escape(n)) for n, _, c in series)
    return '<div class="actbox">%s<div class="legend">%s <i style="background:var(--err)"></i>redo apply stopped ' \
           '&middot; y = log sequence</div></div>' % ("".join(svg), legend)


def dg_panel(pname, pd, sname, sd):
    pe, se = side_entries(pd) if pd else [], side_entries(sd) if sd else []
    ps, pm = redo_series(pe)
    ss, sm = redo_series(se)
    notes = []
    if ps["recv"] or ps["apply"] or pm:
        notes.append("%s (given as primary) shows standby activity (RFS or redo apply) in this window." % pname)
    if ss["gen"]:
        notes.append("%s (given as standby) shows log switches of its own in this window." % sname)
    threads = sorted(set(ps["gen"]) | set(ss["recv"]) | set(ss["apply"])) or [1]
    allt = [t for t, _ in pe + se]
    t0, t1 = (min(allt), max(allt)) if allt else (None, None)
    rows = []
    for th in threads:
        gt, gq = last(ps["gen"].get(th, []))
        rt, rq = last(ss["recv"].get(th, []))
        at, aq = last(ss["apply"].get(th, []))
        lag = ""
        if gq is not None and aq is not None:
            nxt = [t for t, q in ps["gen"].get(th, []) if q > aq]
            behind = gq - aq
            if behind > 1 and nxt:
                lag = "%d logs behind; oldest unapplied redo is from %s" % (behind - 1, fmt(nxt[0]))
            else:
                lag = "current" if behind <= 1 else "%d logs behind" % (behind - 1)
        rows.append("<tr><td>%d</td><td>%s</td><td class='t'>%s</td><td>%s</td><td class='t'>%s</td><td>%s</td>"
                    "<td class='t'>%s</td><td>%s</td></tr>"
                    % (th, gq if gq is not None else "&ndash;", fmt(gt), rq if rq is not None else "&ndash;", fmt(rt),
                       aq if aq is not None else "&ndash;", fmt(at), html.escape(lag)))
    st = sm[-1] if sm else None
    stalls = []                                      # applied sequence frozen >= 10 min while the primary moved on
    for th in threads:
        ap, gp = ss["apply"].get(th, []), ps["gen"].get(th, [])
        ends = [(ta, tb, qa) for (ta, qa), (tb, _) in zip(ap, ap[1:])] + ([(ap[-1][0], t1, ap[-1][1])] if ap else [])
        for ta, tb, q in ends:
            moved = [g for g in gp if ta <= g[0] <= tb and g[1] > q + 1]
            if (tb - ta).total_seconds() >= 600 and moved:
                stalls.append("thread %d: apply stood still at sequence %d from %s to %s (%d min)%s"
                              % (th, q, fmt(ta), fmt(tb), (tb - ta).total_seconds() // 60,
                                 ", still at the end of the window" if tb == t1 else ""))
    stalled = "; ".join(stalls)
    stops = [e for e in sm if e[2]]
    h = ['<h2>Data Guard: %s &rarr; %s</h2><div class="dg">' % (html.escape(pname), html.escape(sname)),
         '<div class="card %s"><b>Redo apply on %s</b><div class="n%s">%s</div><small>%s%s</small></div>'
         % ("fail" if st and st[2] else "", html.escape(sname), " bad" if st and st[2] else "",
            html.escape(st[1]) if st else "no MRP lines in window", ("since " + fmt(st[0])) if st else "",
            (" &middot; %d stop/fail events in window" % len(stops)) if stops else ""),
         '<div class="card"><b>Log sequence</b><table class="mini"><tr><th>Thread</th><th>Generated</th><th>at</th>'
         '<th>Received</th><th>at</th><th>Applied</th><th>at</th><th>Standby is</th></tr>%s</table>'
         '<small class="%s">%s</small></div></div>' % ("".join(rows), "warn" if stalled else "",
                                                       html.escape(stalled or "No apply stall of 10 minutes or more."))]
    for n in notes:
        h.append('<div class="note">Role check: %s</div>' % html.escape(n))
    for n in NOTES:
        h.append('<div class="note info">%s</div>' % html.escape(n))
    if t0:
        th = threads[0]
        h.append(chart(ps["gen"].get(th, []), ss["recv"].get(th, []), ss["apply"].get(th, []), sm, t0, t1))
    if sm:
        h.append('<details class="mrp"><summary>Redo apply state changes on %s (%d)</summary><table>'
                 '<tr><th>Time</th><th>State</th></tr>%s</table></details>'
                 % (html.escape(sname), len(sm), "".join("<tr><td class='t'>%s</td><td%s>%s</td></tr>"
                                                         % (fmt(t), ' class="warn"' if b else "", html.escape(s))
                                                         for t, s, b in sm)))
    return "".join(h)


CSS = """<style>
:root{--ok:#2e8b57}@media(prefers-color-scheme:dark){:root{--ok:#56d364}}
.dg{display:grid;grid-template-columns:minmax(240px,1fr) 3fr;gap:12px;margin-bottom:12px}
table.mini{border:0;margin-top:6px}table.mini th,table.mini td{padding:3px 8px;font-size:12.5px}
.seq .tick{font-size:11px;fill:var(--mut)}.seq .ax{stroke:var(--line)}.seq .stop{stroke:var(--err);stroke-width:1.5;stroke-dasharray:3 3}
.note{background:var(--warnbg);border-left:3px solid var(--wrn);padding:8px 12px;border-radius:6px;margin:0 0 12px}
.note.info{background:var(--chip);border-left-color:var(--acc)}
details.mrp{margin-top:10px}details.mrp summary{cursor:pointer;color:var(--mut)}
</style>"""


def main():
    ap = argparse.ArgumentParser(description="One page for a Data Guard primary + standby pair.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    for side in ("primary", "standby"):
        ap.add_argument("--%s-name" % side, required=True, help="database name shown on the page")
        ap.add_argument("--%s" % side, help="ssh destination, oracle@host (live)")
        ap.add_argument("--%s-alert" % side, help="alert_SID.log or .log.gz (offline)")
        ap.add_argument("--%s-traces" % side, help="folder with that side's trace files (offline, optional)")
    ap.add_argument("-m", "--minutes", type=int, default=60, help="how far back (live; offline without --from)")
    ap.add_argument("--from", dest="lo", help="offline window start, 'YYYY-MM-DD HH:MM' in the log's time zone")
    ap.add_argument("--to", dest="hi", help="offline window end")
    ap.add_argument("-o", "--out", default="", help="output directory (default ./out/dg_<timestamp>)")
    ap.add_argument("--ssh-opt", action="append", default=[], metavar="OPT", help="extra ssh argument, repeatable")
    ap.add_argument("--timeout", type=int, default=300, help="seconds per host (live)")
    ap.add_argument("--no-open", action="store_true")
    a = ap.parse_args()
    for side in ("primary", "standby"):
        if bool(getattr(a, side)) == bool(getattr(a, side + "_alert")):
            ap.error("give either --%s (live) or --%s-alert (offline)" % (side, side))
    if not 1 <= a.minutes <= 99999:
        ap.error("--minutes must be 1..99999")
    lo = dt.datetime.fromisoformat(a.lo) if a.lo else None
    hi = dt.datetime.fromisoformat(a.hi) if a.hi else None
    out = a.out or os.path.join("out", "dg_" + dt.datetime.now().strftime("%Y%m%d_%H%M%S"))
    os.makedirs(os.path.join(out, "raw"), exist_ok=True)

    def one(side):
        name = getattr(a, side + "_name")
        try:
            if getattr(a, side):
                raw, err = av.pull(getattr(a, side), a.minutes, a.ssh_opt, a.timeout)
            else:
                raw, err = file_stream(name, getattr(a, side + "_alert"), getattr(a, side + "_traces"),
                                       lo, hi, a.minutes), ""
            if raw:
                with open(os.path.join(out, "raw", "%s_%s.txt" % (side, av.safe_name(name))), "wb") as f:
                    f.write(raw)
            d = av.parse(raw) if raw else None
            if d:
                d["label"], d["expected_role"] = name, side   # the badge shows the role read from the log
            return "%s %s" % (side.upper(), name), d, err
        except Exception as e:                       # one side failing must not lose the other
            return "%s %s" % (side.upper(), name), None, "%s: %s" % (type(e).__name__, e)

    with cf.ThreadPoolExecutor(max_workers=2) as ex:
        results = list(ex.map(one, ("primary", "standby")))
    (pl, pd, _), (sl, sd, _) = results
    minutes = max([d["minutes"] for _, d, _ in results if d] or [a.minutes])
    detected = lambda d: {x.get("role") for x in d["alerts"]} - {None} if d else set()
    pn, sn = a.primary_name, a.standby_name
    if detected(pd) == {"standby"} and detected(sd) == {"primary"}:    # both logs say the roles are the other way
        NOTES.append("The logs show %s as primary and %s as standby at the end of the window; the redo "
                     "panel uses the roles from the logs, not the ones given." % (sn, pn))
        pn, pd, sn, sd = sn, sd, pn, pd
    extra = CSS + dg_panel(pn, pd, sn, sd)
    page = av.build(results, out, minutes, title="Data Guard %s / %s" % (a.primary_name, a.standby_name), extra=extra)
    for label, d, err in results:
        print("%-30s %s" % (label, "FAILED: " + err if d is None else "%d alert logs, %d traces%s" % (
            len(d["alerts"]), len(d["traces"]), "" if d["complete"] else " (INCOMPLETE)")))
    print("page:", os.path.abspath(page))
    if not a.no_open:
        webbrowser.open(pathlib.Path(page).resolve().as_uri())
    return 0


if __name__ == "__main__":
    sys.exit(main())
