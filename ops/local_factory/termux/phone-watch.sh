#!/usr/bin/env bash
# Phone watcher for Termux (Android). Checks the public health address of the live site every 15 minutes.
#   (nothing)  shows what would change          status  shows when it ran
#   install    installs or updates it           undo    removes it
# It changes no other job, file or crontab line, holds no key and never publishes.
set -euo pipefail
SHA=92eddae5d2e9814eb3c73f7dfdd5ed997d60500a
DIR="$HOME/.cdb-phone-watch"
JOB=471100
MARK='# cdb-phone-watch'
FILES="
phone_watch.py=e3725df67154e05f09f0ecc9a69f5b3adcbe4118
factory_watch.py=e986e29c8e502f9c05852a2a2dee9dd0e14b9096
alerts.py=3acc5951ebca2d4467c3ccd364f77f9f83cc5fc3
health.py=169102a68316e4595bb257fd8093c9e4a1189ed9
locking.py=4d88a4e3a83f62bd2a97c34f496cb373740465d9
procs.py=447c03ded4d4a6e91846eb6e3bae9203d330eaeb
redact.py=ca8e80e5936b07378c6ae1524558147fa203db07
store.py=8aae4fce0acee4dce648393866a20f73f0532fec
winsched.py=ff2f558ba45d2c3cbe30cf426e11eedf0f607449
"
BASE="${CDB_SOURCE:-https://raw.githubusercontent.com/cdbsentinelapex/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM/$SHA/ops/local_factory/}"
APP="$DIR/local_factory/phone_watch.py"

cron_without() { crontab -l 2>/dev/null | grep -vF "$MARK" || true; }
has_cron() { crontab -l 2>/dev/null | grep -qF "$MARK"; }
has_job() { timeout 20 termux-job-scheduler --pending </dev/null 2>/dev/null | grep -qw "$JOB"; }

case "${1:-plan}" in
plan)
    echo "Folder:    $DIR ($([ -d "$DIR" ] && echo 'exists, is updated' || echo new))"
    echo "Check:     the live site and the feed age, every 15 minutes"
    echo "Scheduler: job $JOB ($(has_job && echo 'exists, is updated' || echo new)); if Android refuses it, one extra crontab line"
    echo "Crontab:   $(cron_without | grep -vc '^#' || true) lines of yours, they stay as they are"
    echo "PLAN ONLY. Nothing was changed."
    ;;
install)
    for tool in python termux-notification termux-job-scheduler; do command -v "$tool" >/dev/null || { echo "NOTHING CHANGED: $tool is missing"; exit 1; }; done
    new="$(mktemp -d)"
    trap 'rm -rf "$new"' EXIT
    # shellcheck disable=SC2086
    python -I - "$BASE" "$new" $FILES <<'PY' || { echo "NOTHING CHANGED: the files could not be downloaded or are not the reviewed ones"; exit 1; }
import hashlib, pathlib, sys, urllib.request
base, out = sys.argv[1], pathlib.Path(sys.argv[2])
for name, want in (a.split("=") for a in sys.argv[3:]):
    body = urllib.request.urlopen(urllib.request.Request(base + name, headers={"User-Agent": "cdb-phone-watch/1"}), timeout=60).read()
    if hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest() != want:
        sys.exit("not the reviewed file: " + name)
    compile(body, name, "exec")
    (out / name).write_bytes(body)
PY
    mkdir -p "$DIR/local_factory"
    chmod 700 "$DIR"
    cp "$new"/*.py "$DIR/local_factory/"
    echo '{"token": "phone", "chat": "phone"}' > "$DIR/phone.json"   # no secret: tells the notifier that a channel exists
    printf '#!%s\nexport PATH="%s:$PATH"\nexec python -I -B "%s" tick --home "%s" > "%s/last.txt" 2>&1\n' "$(command -v bash)" "$(dirname "$(command -v python)")" "$APP" "$DIR" "$DIR" > "$DIR/run.sh"
    chmod 700 "$DIR/run.sh"
    termux-notification --id cdb-watch -t 'CDB: phone watcher' -c 'Installed. This is how an alert looks.' </dev/null || termux-notification -t 'CDB: phone watcher' -c 'Installed. This is how an alert looks.' </dev/null
    "$DIR/run.sh" || { cat "$DIR/last.txt"; echo "NOT INSTALLED: the first check failed. Nothing was scheduled"; exit 1; }
    cat "$DIR/last.txt"
    timeout 20 termux-job-scheduler --job-id "$JOB" --script "$DIR/run.sh" --period-ms 900000 --network any --battery-not-low false --persisted true </dev/null || true
    if has_job; then
        if has_cron; then cron_without | crontab -; fi
        echo "Scheduler: Android starts it every 15 minutes, also after a restart"
    elif command -v crontab >/dev/null; then
        { cron_without; echo "*/15 * * * * $DIR/run.sh $MARK"; } | crontab -
        echo "Scheduler: one crontab line was added, because Android did not confirm the job"
        pgrep -x crond >/dev/null || echo "WARNING: crond is not running. Start it with: crond"
    else
        echo "NOT SCHEDULED: Android refused the job and there is no crontab"; exit 1
    fi
    echo "INSTALLED. Look at it any time with: bash $DIR/phone-watch.sh status"
    cp "$0" "$DIR/phone-watch.sh"
    ;;
status)
    has_job && echo "Scheduled by Android" || { has_cron && echo "Scheduled by crontab" || echo "NOT SCHEDULED"; }
    python -I -B "$APP" status --home "$DIR"
    ;;
undo)
    timeout 20 termux-job-scheduler --cancel --job-id "$JOB" </dev/null || true
    if has_job; then echo "NOT REMOVED: Android still lists the job"; exit 1; fi
    if has_cron; then cron_without | crontab -; fi
    [ ! -d "$DIR" ] || rm -rf "$DIR"
    echo "REMOVED"
    ;;
*) echo "Use: plan, install, status or undo"; exit 2 ;;
esac
