#!/usr/bin/env bash
# Automated proof: client SIGTERM cleans sock; helper --replace reclaims; cleanup script.
# Mock path only — no sudo / dodo-server required for core asserts.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

STATE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/dodo-verify.XXXXXX")"
export DODO_STATE_DIR="${STATE_DIR}"

CLIENT_SOCK="${STATE_DIR}/client.sock"
HELPER_SOCK="${STATE_DIR}/helper.sock"
DECOY_SOCK="/tmp/dodo-plus-client-decoy-${STATE_DIR##*.}.sock"
CLIENT_LOG="${STATE_DIR}/client.log"
HELPER_A_LOG="${STATE_DIR}/helper-a.log"
HELPER_B_LOG="${STATE_DIR}/helper-b.log"
CLEANUP_LOG="${STATE_DIR}/cleanup.log"

CLIENT_BIN="${ROOT}/target/debug/dodo-client"
HELPER_BIN="${ROOT}/target/debug/dodo-helper"

# Track verify-owned pids for EXIT trap (not user's other socks).
VERIFY_PIDS=()

die() { echo "error: $*" >&2; exit 1; }

wait_sock() {
  local sock=$1
  local n=${2:-40}
  for _ in $(seq 1 "$n"); do
    [[ -S "$sock" ]] && return 0
    sleep 0.1
  done
  return 1
}

wait_pid_dead() {
  local pid=$1
  local n=${2:-50}
  for _ in $(seq 1 "$n"); do
    if ! kill -0 "$pid" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

assert_artifacts_gone() {
  local sock=$1
  local label=$2
  if [[ -e "$sock" ]]; then
    die "${label}: sock still present: $sock"
  fi
  if [[ -e "${sock}.lock" ]]; then
    die "${label}: lock still present: ${sock}.lock"
  fi
  if [[ -e "${sock}.pid" ]]; then
    die "${label}: pidfile still present: ${sock}.pid"
  fi
}

procs_for_sock() {
  local sock=$1
  # Match argv that references this exact sock path.
  pgrep -f "$sock" 2>/dev/null || true
}

cleanup_verify() {
  local pid
  for pid in "${VERIFY_PIDS[@]:-}"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
    fi
  done
  sleep 0.3
  for pid in "${VERIFY_PIDS[@]:-}"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid" 2>/dev/null || true
    fi
  done
  # Only our verify socks — never broad /tmp/dodo-plus-*.sock
  rm -f \
    "${CLIENT_SOCK}" "${CLIENT_SOCK}.lock" "${CLIENT_SOCK}.pid" \
    "${HELPER_SOCK}" "${HELPER_SOCK}.lock" "${HELPER_SOCK}.pid" \
    2>/dev/null || true
  rm -f "$DECOY_SOCK" "$DECOY_SOCK.lock" "$DECOY_SOCK.pid"
  rm -rf "${STATE_DIR}"
}
trap cleanup_verify EXIT

echo "==> build dodo-helper + dodo-client"
cargo build -q -p dodo-helper -p dodo-client

rm -f \
  "${CLIENT_SOCK}" "${CLIENT_SOCK}.lock" "${CLIENT_SOCK}.pid" \
  "${HELPER_SOCK}" "${HELPER_SOCK}.lock" "${HELPER_SOCK}.pid"

# ---------------------------------------------------------------------------
# (a) Client SIGTERM cleans sock/lock/pid (--no-helper; no server needed)
# ---------------------------------------------------------------------------
echo "==> (a) client SIGTERM cleans control sock artifacts"
"${CLIENT_BIN}" \
  --control-sock "${CLIENT_SOCK}" \
  --no-helper \
  --replace \
  >"${CLIENT_LOG}" 2>&1 &
CLIENT_PID=$!
VERIFY_PIDS+=("${CLIENT_PID}")

wait_sock "${CLIENT_SOCK}" || {
  cat "${CLIENT_LOG}" >&2 || true
  die "(a) client control sock did not appear"
}
[[ -f "${CLIENT_SOCK}.pid" ]] || die "(a) missing client pidfile"
[[ -f "${CLIENT_SOCK}.lock" ]] || die "(a) missing client lock"
pf_pid=$(tr -d '[:space:]' <"${CLIENT_SOCK}.pid")
[[ "${pf_pid}" == "${CLIENT_PID}" ]] || die "(a) pidfile=${pf_pid} != client pid=${CLIENT_PID}"

kill -TERM "${CLIENT_PID}"
wait_pid_dead "${CLIENT_PID}" || die "(a) client pid ${CLIENT_PID} still alive after SIGTERM"
wait "${CLIENT_PID}" 2>/dev/null || true
# Drop from track list (already dead)
VERIFY_PIDS=("${VERIFY_PIDS[@]/${CLIENT_PID}/}")

# Brief settle for Drop (SockGuard + InstanceLock)
sleep 0.2
assert_artifacts_gone "${CLIENT_SOCK}" "(a)"
echo "    (a) ok — client dead, sock/lock/pid gone"

# ---------------------------------------------------------------------------
# (b) Helper --replace reclaims: A dies, pidfile is B
# ---------------------------------------------------------------------------
echo "==> (b) helper --replace reclaims previous instance"
"${HELPER_BIN}" \
  --sock "${HELPER_SOCK}" \
  --mock-tun \
  --replace \
  >"${HELPER_A_LOG}" 2>&1 &
HELPER_A_PID=$!
VERIFY_PIDS+=("${HELPER_A_PID}")

wait_sock "${HELPER_SOCK}" || {
  cat "${HELPER_A_LOG}" >&2 || true
  die "(b) helper A sock did not appear"
}
a_pf=$(tr -d '[:space:]' <"${HELPER_SOCK}.pid")
[[ "${a_pf}" == "${HELPER_A_PID}" ]] || die "(b) helper A pidfile=${a_pf} != ${HELPER_A_PID}"

"${HELPER_BIN}" \
  --sock "${HELPER_SOCK}" \
  --mock-tun \
  --replace \
  >"${HELPER_B_LOG}" 2>&1 &
HELPER_B_PID=$!
VERIFY_PIDS+=("${HELPER_B_PID}")

wait_sock "${HELPER_SOCK}" || {
  cat "${HELPER_B_LOG}" >&2 || true
  die "(b) helper B sock did not appear"
}
wait_pid_dead "${HELPER_A_PID}" || die "(b) helper A pid ${HELPER_A_PID} still alive after --replace"
wait "${HELPER_A_PID}" 2>/dev/null || true

# Settle for B to rewrite pidfile
for _ in $(seq 1 30); do
  if [[ -f "${HELPER_SOCK}.pid" ]]; then
    b_pf=$(tr -d '[:space:]' <"${HELPER_SOCK}.pid")
    if [[ "${b_pf}" == "${HELPER_B_PID}" ]]; then
      break
    fi
  fi
  sleep 0.1
done
b_pf=$(tr -d '[:space:]' <"${HELPER_SOCK}.pid" 2>/dev/null || true)
[[ "${b_pf}" == "${HELPER_B_PID}" ]] || die "(b) pidfile=${b_pf} expected helper B ${HELPER_B_PID}"
kill -0 "${HELPER_B_PID}" 2>/dev/null || die "(b) helper B ${HELPER_B_PID} not running"
echo "    (b) ok — A dead, pidfile is B (${HELPER_B_PID})"

# ---------------------------------------------------------------------------
# (c) cleanup-dodo-plus.sh with env globs = exact verify socks
# ---------------------------------------------------------------------------
echo "==> (c) cleanup-dodo-plus.sh scoped to verify socks"
# Leave helper B running; also start a client on verify sock.
"${CLIENT_BIN}" \
  --control-sock "${CLIENT_SOCK}" \
  --helper-sock "${HELPER_SOCK}" \
  --no-helper \
  --replace \
  >"${CLIENT_LOG}" 2>&1 &
CLIENT_PID=$!
VERIFY_PIDS+=("${CLIENT_PID}")
wait_sock "${CLIENT_SOCK}" || {
  cat "${CLIENT_LOG}" >&2 || true
  die "(c) client sock did not appear"
}

# Exact paths (not wildcards) so cleanup only targets verify artifacts in its loops.
"$CLIENT_BIN" --control-sock "$DECOY_SOCK" --no-helper >"$STATE_DIR/decoy.log" 2>&1 &
DECOY_PID=$!
VERIFY_PIDS+=("$DECOY_PID")
wait_sock "$DECOY_SOCK" || die "(c) decoy did not start"
decoy_inode=$(ls -i "$DECOY_SOCK" | awk '{print $1}')

DODO_CLIENT_SOCK="${CLIENT_SOCK}" \
DODO_HELPER_SOCK="${HELPER_SOCK}" \
DODO_CLEANUP_GRACE_SEC=0.3 \
  "${ROOT}/scripts/cleanup-dodo-plus.sh" >"${CLEANUP_LOG}" 2>&1 || { cat "$CLEANUP_LOG"; die "(c) cleanup failed"; }

sleep 0.4

leftover_client=$(procs_for_sock "${CLIENT_SOCK}")
leftover_helper=$(procs_for_sock "${HELPER_SOCK}")
# Filter out this verify script itself / cleanup if they appear in pgrep (unlikely).
if [[ -n "${leftover_client}" ]]; then
  echo "leftover client procs: ${leftover_client}" >&2
  ps -p ${leftover_client} -o pid,args >&2 || true
  die "(c) leftover procs matching client sock"
fi
if [[ -n "${leftover_helper}" ]]; then
  echo "leftover helper procs: ${leftover_helper}" >&2
  ps -p ${leftover_helper} -o pid,args >&2 || true
  die "(c) leftover procs matching helper sock"
fi

assert_artifacts_gone "$CLIENT_SOCK" "(c)"
assert_artifacts_gone "$HELPER_SOCK" "(c)"
kill -0 "$DECOY_PID" && [[ -S "$DECOY_SOCK" ]] || die "(c) decoy lost"
[[ $(ls -i "$DECOY_SOCK" | awk '{print $1}') == "$decoy_inode" ]] || die "(c) decoy socket replaced"
VERIFY_PIDS=("$DECOY_PID")
echo "    (c) ok — scoped artifacts gone, decoy process and socket intact"
echo "OK cleanup residuals"
