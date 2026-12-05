#!/usr/bin/env bash
# =============================================================================
# AutoPentest one-shot runner
# -----------------------------------------------------------------------------
# Starts Metasploit's RPC daemon (if not already running), waits for it to
# accept connections, then runs the AutoPentest framework against a target.
#
# Usage:
#   ./start.sh <target> [autopentest args...]
#
# Examples:
#   ./start.sh 10.0.0.5                            # full assessment (asks to confirm)
#   ./start.sh 10.0.0.5 --yes                       # skip the confirmation prompt
#   ./start.sh scanme.example.org --no-exploits     # recon + report only
#   MSF_PASS=s3cr3t ./start.sh 10.0.0.5 --yes       # custom RPC password
#
# Configuration (env vars, all optional):
#   MSF_HOST   RPC bind/connect host   (default 127.0.0.1)
#   MSF_PORT   RPC port                (default 55553)
#   MSF_USER   RPC username            (default msf)
#   MSF_PASS   RPC password            (default msf)
#   RPC_WAIT   max seconds to wait for the listener (default 90)
#   MSF_SSL=1  use TLS for RPC (default: disabled, matching config/default.json)
# =============================================================================
set -euo pipefail

cd "$(dirname "$0")"

MSF_HOST="${MSF_HOST:-127.0.0.1}"
MSF_PORT="${MSF_PORT:-55553}"
MSF_USER="${MSF_USER:-msf}"
MSF_PASS="${MSF_PASS:-}"
RPC_WAIT="${RPC_WAIT:-90}"
PYTHON="${PYTHON:-.venv/bin/python}"

usage() {
    cat <<EOF
Usage: $0 <target> [autopentest args...]

Examples:
  $0 10.0.0.5 --yes
  $0 scanme.example.org --no-exploits

Env: MSF_HOST, MSF_PORT, MSF_USER, MSF_PASS, RPC_WAIT, MSF_SSL=1
EOF
}

if [[ $# -lt 1 ]]; then
    usage
    exit 1
fi

if [[ -z "$MSF_PASS" ]]; then
    echo "error: set MSF_PASS to a non-empty Metasploit RPC password." >&2
    exit 1
fi

TARGET="$1"
shift

if ! command -v msfrpcd >/dev/null 2>&1; then
    echo "error: 'msfrpcd' not found on PATH. Is Metasploit installed?" >&2
    exit 1
fi
if [[ ! -x "$PYTHON" ]]; then
    echo "error: $PYTHON not found. Set up the environment with:" >&2
    echo "  python3 -m venv .venv && .venv/bin/pip install -r requirements.txt" >&2
    exit 1
fi

# --- 1. make sure the RPC daemon is up --------------------------------------
listener() {
    nc -z -G 2 "$MSF_HOST" "$MSF_PORT" >/dev/null 2>&1
}

if listener; then
    echo "[start.sh] RPC daemon already listening on $MSF_HOST:$MSF_PORT (reusing it)"
else
    ssl_flags=(-S)
    if [[ "${MSF_SSL:-0}" == "1" ]]; then
        ssl_flags=()
    fi
    echo "[start.sh] starting msfrpcd on $MSF_HOST:$MSF_PORT (user $MSF_USER)..."
    mkdir -p logs
    nohup msfrpcd -P "$MSF_PASS" -U "$MSF_USER" -a "$MSF_HOST" -p "$MSF_PORT" "${ssl_flags[@]}" \
        >> logs/msfrpcd.log 2>&1 &

    waited=0
    while (( waited < RPC_WAIT )); do
        if listener; then
            break
        fi
        sleep 3
        waited=$((waited + 3))
    done
    if ! listener; then
        echo "error: RPC listener did not come up within ${RPC_WAIT}s." >&2
        echo "       Check logs/msfrpcd.log for errors." >&2
        exit 1
    fi
    echo "[start.sh] RPC daemon is up (see logs/msfrpcd.log; stop with 'pkill -f msfrpcd')"
fi

# --- 2. build CLI args --------------------------------------------------------
args=()
if [[ " $* " != *" --msf-pass "* ]]; then
    args+=(--msf-pass "$MSF_PASS")
fi
if [[ "${MSF_SSL:-0}" == "1" && " $* " != *" --msf-ssl "* ]]; then
    args+=(--msf-ssl)
fi

# --- 3. run the assessment -----------------------------------------------------
echo "[start.sh] running AutoPentest against '$TARGET'..."
"$PYTHON" -m pentest_framework "$TARGET" "${args[@]}" "$@"
