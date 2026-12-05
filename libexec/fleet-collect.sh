#!/usr/bin/env bash
###############################################################################
# PQC readiness - run the on-host collector across servers over SSH
#
# Packs pqc_audit into a single zipapp, copies it to each host, runs
# `collect` (with sudo when possible), pulls the JSON back, and cleans up.
# Nothing is installed on the servers; only python3 (>= 3.8) and openssl
# are required there.
#
# Internal helper: run it through the toolkit entry point,
#   ./pqc-audit fleet-collect [-o results_dir] [-f hosts.txt] [host ...]
# (also called by `./pqc-audit assess` for inventory/hosts.txt).
#
# Sudo handling per host:
#   1. passwordless sudo  -> full collection
#   2. sudo needs a password and this is an interactive terminal
#                         -> you are prompted on that host (ssh -t)
#   3. otherwise          -> unprivileged collection (gaps are listed in the JSON)
###############################################################################
set -euo pipefail

TOOLKIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="results/$(date +%Y%m%d)"
HOSTS=()

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log()  { echo -e "${GREEN}[$(date '+%H:%M:%S')] $1${NC}"; }
warn() { echo -e "${YELLOW}[$(date '+%H:%M:%S')] WARNING: $1${NC}" >&2; }
fail() { echo -e "${RED}[$(date '+%H:%M:%S')] FAILED: $1${NC}" >&2; }

usage() { awk 'NR > 2 && /^#####/ { exit } NR > 2 { sub(/^# ?/, ""); print }' "$0"; exit "${1:-0}"; }

while getopts ":o:f:h" opt; do
    case "$opt" in
        o) OUT_DIR="$OPTARG" ;;
        f) while IFS= read -r line || [[ -n "$line" ]]; do
               line="${line%%#*}"
               line="${line#"${line%%[![:space:]]*}"}"   # trim leading whitespace
               line="${line%%[[:space:]]*}"              # first field only
               [[ -n "$line" ]] && HOSTS+=("$line")
           done < "$OPTARG" ;;
        h) usage 0 ;;
        *) usage 1 ;;
    esac
done
shift $((OPTIND - 1))
HOSTS+=("$@")
[[ ${#HOSTS[@]} -gt 0 ]] || { fail "no hosts given"; usage 1; }

for h in "${HOSTS[@]}"; do
    [[ "$h" =~ ^[A-Za-z0-9._@:][A-Za-z0-9._@:-]*$ ]] || { fail "refusing suspicious host name: $h"; exit 1; }
done

mkdir -p "$OUT_DIR"
WORK="$(mktemp -d)"
CTL_DIR="$(mktemp -d /tmp/pqcssh.XXXXXX)"  # short: ControlPath max is 104 bytes
trap 'rm -rf "$WORK" "$CTL_DIR"' EXIT

# --- build the zipapp ---------------------------------------------------------
mkdir -p "$WORK/app"
cp -R "$TOOLKIT_DIR/pqc_audit" "$WORK/app/"
find "$WORK/app" -name '__pycache__' -type d -prune -exec rm -rf {} +
python3 -m zipapp "$WORK/app" -m "pqc_audit.cli:main" -o "$WORK/pqc-audit.pyz"
log "built collector ($(wc -c < "$WORK/pqc-audit.pyz" | xargs) bytes)"

SSH_OPTS=(-o ControlMaster=auto -o "ControlPath=$CTL_DIR/%C" -o ControlPersist=120 -o ConnectTimeout=10)

collect_one() {
    local host="$1"
    local out="$OUT_DIR/collect-${host//[^A-Za-z0-9._-]/_}.json"
    local remote

    if ! remote="$(ssh "${SSH_OPTS[@]}" -o BatchMode=yes -- "$host" \
            'd=$(mktemp -d /tmp/pqc-audit.XXXXXX) && cat > "$d/pqc-audit.pyz" && echo "$d"' \
            < "$WORK/pqc-audit.pyz")"; then
        fail "$host: cannot connect / copy collector"
        return 1
    fi
    if [[ ! "$remote" =~ ^/tmp/pqc-audit\.[A-Za-z0-9]+$ ]]; then
        fail "$host: unexpected remote temp dir '$remote'"
        return 1
    fi
    # Root writes JSON to stdout; the login user's shell does the redirect, so root
    # never opens a path inside the user-writable temp dir (no symlink games, no chown).
    local run="python3 $remote/pqc-audit.pyz collect --hostname '$host' -q -o -"

    if ssh "${SSH_OPTS[@]}" -o BatchMode=yes -- "$host" 'sudo -n true' 2>/dev/null; then
        ssh "${SSH_OPTS[@]}" -- "$host" "sudo -n $run > $remote/result.json"
    elif [[ -t 0 ]]; then
        warn "$host: sudo needs a password - you will be prompted on the remote host"
        ssh "${SSH_OPTS[@]}" -t -- "$host" "sudo $run > $remote/result.json"
    else
        warn "$host: no passwordless sudo and no terminal; collecting unprivileged" \
             "(re-run interactively for full coverage)"
        ssh "${SSH_OPTS[@]}" -- "$host" "$run > $remote/result.json"
    fi

    if ssh "${SSH_OPTS[@]}" -- "$host" "cat $remote/result.json" > "$out.tmp" && [[ -s "$out.tmp" ]]; then
        mv "$out.tmp" "$out"
        log "$host: wrote $out"
    else
        rm -f "$out.tmp"
        fail "$host: collector produced no output"
    fi
    ssh "${SSH_OPTS[@]}" -- "$host" "rm -rf '$remote'" || warn "$host: could not remove $remote"
}

FAILED=0
for host in "${HOSTS[@]}"; do
    log "collecting from $host"
    collect_one "$host" || FAILED=$((FAILED + 1))
done

log "done: $(( ${#HOSTS[@]} - FAILED ))/${#HOSTS[@]} hosts collected into $OUT_DIR"
[[ $FAILED -eq 0 ]]
