#!/bin/bash
# alertviewer collector. READ-ONLY: prints recent alert-log entries and the first 2 MB of
# every trace file they mention to stdout. Creates, changes and deletes nothing.
# usage:  ssh -C oracle@dbhost 'timeout -k 10 300 bash --norc --noprofile -s -- MINUTES' < collect.sh > out.txt
# stream: MARK|HOST|host|minutes, then per ADR home MARK|ALERT|home + text and MARK|TRACE|path + text,
# MARK|COUNT|home|alert_cut|traces_sent|traces_unreadable|trace_refs_not_followed, MARK|SKIP|where|why, MARK|END|homes_read
main() {
  set -ufo pipefail                 # -u unset variable is an error, -f no * expansion, pipefail: a failed adrci fails its pipe
  PATH=/usr/bin:/bin
  export LC_ALL=C                   # also makes ${#TEXT} count bytes
  MIN=${1:-}
  [[ $MIN =~ ^[0-9]{1,5}$ ]] || { echo "usage: bash -s -- MINUTES" >&2; return 2; }
  MARK="@@ALERTVIEWER@@$RANDOM$RANDOM"          # random, so log text cannot fake a section header
  SAFE='^/[A-Za-z0-9_./+-]+$'                   # an absolute path with no space, quote or semicolon
  ALERT_CAP=5000000 TRACE_CAP=2000000 TRACE_MAX=100 CHECK_MAX=1000   # bytes, bytes, traces sent, names checked
  SEEN=' '                                      # Oracle homes and ADR homes already handled
  READ=0
  renice -n 19 $$ >/dev/null 2>&1               # lowest CPU priority for this shell and its children
  ionice -c 3 -p $$ >/dev/null 2>&1             # idle I/O class: trace reads wait for the database's own I/O
  adr() { ORACLE_HOME=$OH LD_LIBRARY_PATH=$OH/lib timeout -s KILL 120 "$OH/bin/adrci" exec="$1" </dev/null; }
  skip() { echo; echo "$MARK|SKIP|$1|$2"; }
  {
    echo "$MARK|HOST|$HOSTNAME|$MIN"
    [[ -r /etc/oratab ]] || skip /etc/oratab "not readable"
    for OH in $(grep -v '^[[:space:]]*#' /etc/oratab 2>/dev/null | cut -s -d: -f2); do
      [[ $OH =~ $SAFE && $SEEN != *" $OH "* ]] || continue     # not a path, or the same home again
      SEEN="$SEEN$OH "
      [[ -x $OH/bin/adrci ]] || { skip "$OH" "no adrci in this Oracle home"; continue; }
      HOMES=$(adr "show base; show homes")      # ADR base is "/u01/app/oracle" + one home per line
      BASE=${HOMES#*\"}                         # drop everything up to the first double quote
      BASE=${BASE%%\"*}                         # drop everything from the next double quote
      [[ $BASE =~ $SAFE && -d $BASE ]] || { skip "$OH" "adrci gave no usable ADR base"; continue; }
      FOUND=0
      for HOME_REL in $HOMES; do                # other words and crs, listener, client homes do not match
        [[ $HOME_REL =~ ^diag/(rdbms|asm)/[A-Za-z0-9_+.-]+/[A-Za-z0-9_+.-]+$ ]] || continue
        FOUND=1
        H=$BASE/$HOME_REL
        [[ $SEEN != *" $H "* ]] || continue
        [[ $H != *..* ]] || { skip "$H" "path contains .."; continue; }
        TEXT=$(adr "set home $HOME_REL; show alert -p \\\"originating_timestamp > systimestamp-$MIN/1440\\\" -term" \
               | tail -c $((ALERT_CAP + 1)) && echo x) || TEXT=''        # x keeps trailing newlines countable
        [[ -n $TEXT ]] || { skip "$H" "adrci failed or timed out"; continue; }          # no x: the pipe failed
        TEXT=${TEXT%x}
        [[ -n $TEXT ]] || { skip "$H" "adrci exited 0 but printed nothing"; continue; }  # 19c prints a header
        [[ $TEXT != DIA-* ]] || { skip "$H" "adrci error"; continue; }
        # A failed "set home" lists every home, each under "ADR Home = ...:". Ours is first, at byte 1.
        # Only [[ ]] tests on TEXT: ${TEXT#literal} that does not match is quadratic in bash (hours on 5 MB).
        [[ $TEXT != ?*$'\n'"ADR Home = "* ]] || { skip "$H" "adrci returned other homes"; continue; }
        CUT=0
        if (( ${#TEXT} > ALERT_CAP )); then     # cut: drop the partial first line, if it ends in the first 4 KB
          CUT=1; [[ ${TEXT:0:4096} != *$'\n'* ]] || TEXT=${TEXT#*$'\n'}
        fi
        SEEN="$SEEN$H "
        READ=$((READ + 1))
        echo
        echo "$MARK|ALERT|$H"
        printf '%s' "$TEXT"
        [[ $TEXT == *$'\n' ]] || echo
        REAL_H=$(readlink -f "$H")              # the ADR home with symbolic links resolved
        TRIED=' '                               # trace names already looked at in this home
        CHECKED=0 SENT=0 BAD=0 LEFT=0
        for T in $(printf '%s\n' "$TEXT" | grep -oE '/[A-Za-z0-9_./+-]+\.trc'); do
          (( SENT < TRACE_MAX && CHECKED < CHECK_MAX )) || { LEFT=$((LEFT + 1)); continue; }
          [[ $TRIED != *" $T "* ]] || continue
          TRIED="$TRIED$T "
          CHECKED=$((CHECKED + 1))
          REAL_T=$(readlink -f "$T")            # where the trace really is
          [[ -n $REAL_H && $REAL_T == "$REAL_H/"* && -f $REAL_T ]] || { BAD=$((BAD + 1)); continue; }
          SENT=$((SENT + 1))
          echo
          echo "$MARK|TRACE|$T"
          head -c $TRACE_CAP "$REAL_T"
        done
        echo
        echo "$MARK|COUNT|$H|$CUT|$SENT|$BAD|$LEFT"
      done
      (( FOUND )) || skip "$OH" "adrci listed no database or ASM home"
    done
    # A home that only a commented-out line names is not used, but it is reported.
    for OH in $(grep '^[[:space:]]*#' /etc/oratab 2>/dev/null | cut -s -d: -f2); do
      [[ $OH =~ $SAFE && $SEEN != *" $OH "* && -x $OH/bin/adrci ]] || continue
      SEEN="$SEEN$OH "
      skip "$OH" "commented out in /etc/oratab, its adrci was not run"
    done
    echo
    echo "$MARK|END|$READ"
  } | head -c 200000000
}
main "$@"
