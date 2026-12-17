# Oracle alert log collector and viewer

Pulls recent alert-log entries, and the trace files they mention, from Oracle database hosts over ssh and
builds one self-contained HTML page: errors and warnings per instance, problems by kind, errors by ORA code,
an activity strip per instance (click a bar to jump to that minute) and a merged timeline.
`dgviewer.py` does the same for a Data Guard pair and adds the redo picture.

| File | Runs on | What it does |
|---|---|---|
| `collect.sh` | the database host, piped over ssh, never installed | read-only; prints the alert text of the last N minutes (via `adrci`) and the first 2 MB of each trace it mentions |
| `collect.bat` | a Windows workstation | `collect.bat oracle@db1 120`: runs the collector on one host through the built-in ssh, saves `out.txt`, then builds the page if Python is installed. The remote command is tested; the batch file itself has not been run on Windows yet |
| `alertviewer.py` | your workstation (Python 3.8+, standard library) | runs the collector on one or more hosts in parallel and builds the page |
| `dgviewer.py` | your workstation | primary + standby on one page: log sequence generated / received / applied, apply stalls, redo apply (MRP) state; live over ssh or offline from copied `alert_SID.log[.gz]` files and trace folders |

```
python alertviewer.py -m 120 oracle@db1 oracle@db2
python alertviewer.py --from-file out/<run>/raw/01_db1.txt          # re-render, no ssh

python dgviewer.py --primary-name PROD --primary oracle@db1 --standby-name PRODSB --standby oracle@db2 -m 120
python dgviewer.py --primary-name PROD --primary-alert alert_P.log.gz --primary-traces trc_P/ \
                   --standby-name PRODSB --standby-alert alert_S.log.gz --standby-traces trc_S/ \
                   --from "2026-12-10 16:00" --to "2026-12-10 18:15"
```

The collector runs as `ssh -C oracle@dbhost 'timeout -k 10 300 bash --norc --noprofile -s -- MINUTES' < collect.sh`.

## Collector guarantees (collect.sh)

- Read-only: under strace only /dev/null is opened for writing; no create, unlink, rename, chmod, mkdir or truncate.
- Lowest CPU priority (`renice 19`) and idle I/O class (`ionice -c 3`); adrci calls are killed after 120 s.
- Limits, each reported in the stream when it cuts something (`|COUNT|` line per ADR home): newest 5 MB of
  alert text per home, first 2 MB per trace, 100 trace files sent per home (at most 1000 names checked),
  200 MB per host. Every home that is not read gets a `|SKIP|where|why` line.
- Commented-out `/etc/oratab` lines are ignored. If such a home has an `adrci` and no active line names it, it gets
  a `|SKIP|` line. `adrci` lists every database under its ADR base, so a database that shares a base with an
  active home is still read.
- A trace is read only if `readlink -f` puts it inside the ADR home that mentioned it.
- The body is inside `main()`, called on the last line, so a transfer cut off half way runs nothing.
- Section markers carry a random number per run, so log text cannot fake a section.
- On 19c a failed `adrci set home` prints DIA-48447 and then the alerts of every home; output with a second
  `ADR Home =` header is rejected instead of being filed under the wrong home.
- Only anchored `[[ ]]` tests touch the alert text: `${TEXT#literal}` that does not match is quadratic in bash
  (seconds on 200 KB, hours on 5 MB).

## Severity (alertviewer.py, `RULES`)

Each alert entry becomes error, warning or event, with a kind (Block corruption, Lost write, Instance
terminated, Incident, Recovery failed, Deadlock, Space, Redo transport, Network (TNS), Slow redo write, ...).
Oracle often writes the error number alone ("terminated with error 448", "PARSE ERROR: ... error=942");
in error lines those count as ORA codes, and ORA-600/7445 keep their first argument (`ORA-00600 [3020]`).
Known noise is a warning, not an error: ORA-235 "can be ignored", TNS connect blocks, ORA-3297 refused
resize, ORA-48913 trace size limit, ORA-19815 percent used. The rules were checked against two real 19c
alert logs of a Data Guard pair (about 1.1 million entries) and every unclassified line that looked like a
problem was reviewed.

The role of each database (primary or standby) is read from its own log: the newest line that only one role
writes (a log switch; redo apply or RFS) decides. dgviewer shows a red badge when the role given on the
command line disagrees with the log.

Tested on Oracle 19c (19.19 lab, 19.30 logs), Linux with GNU tools. Feedback welcome in the discussion.
