#!/usr/bin/env bash
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_TRIPLE="x86_64-unknown-linux-musl"
BIN_PATH="${SCRIPT_DIR}/target/${TARGET_TRIPLE}/release/k8s-agent"
UNIT_PATH="${SCRIPT_DIR}/deploy/systemd/k8s-agent.service"
BUILDER="${BUILDER:-zigbuild}"
STAGE_BIN="/tmp/k8s-agent.new.$$"
STAGE_UNIT="/tmp/k8s-agent.service.new.$$"

BUILD_ONLY=0
LOCAL_MODE=0
ACTIVE_TARGET=""
LOCAL_SHA=""

die() {
  echo "ERROR: $*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Usage: ./deploy-agent.sh [--help] [--build-only] [<user>@<host> ...]

Canonical Phase 1 static musl rollout for k8s-agent:
  --build-only          Cross-compile and verify static linkage + SHA-256 only
  (no targets)          Build and install locally on the current Linux host
  <user>@<host> ...     Build once and roll out sequentially to remote Linux nodes

Environment:
  BUILDER=zigbuild|cross  Compiler frontend (default: zigbuild)
EOF
}

cleanup() {
  if [[ "$LOCAL_MODE" -eq 1 ]]; then
    rm -f /tmp/k8s-agent.new.* /tmp/k8s-agent.service.new.* 2>/dev/null || true
  elif [[ -n "$ACTIVE_TARGET" ]]; then
    ssh -o ConnectTimeout=5 -o BatchMode=yes -- "$ACTIVE_TARGET" \
      'rm -f /tmp/k8s-agent.new.* /tmp/k8s-agent.service.new.*' 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

validate_target() {
  local target="$1"
  [[ "$target" != -* ]] || die "Invalid target '$target': option injection rejected"
  if [[ ! "$target" =~ ^[a-z_][a-z0-9_.-]{0,31}@[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$ ]]; then
    die "Invalid target '$target': expected <user>@<host> without shell metacharacters"
  fi
}

compute_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    die "Required checksum tool missing (sha256sum or shasum)"
  fi
}

build_and_verify() {
  cd "$SCRIPT_DIR"
  case "$BUILDER" in
    zigbuild) cargo zigbuild --release --target "$TARGET_TRIPLE" --bin k8s-agent ;;
    cross)    cross build --release --target "$TARGET_TRIPLE" --bin k8s-agent ;;
    *)        die "Unsupported BUILDER='$BUILDER' (expected 'zigbuild' or 'cross')" ;;
  esac

  [[ -s "$BIN_PATH" ]] || die "Compiled binary missing or empty at $BIN_PATH"
  LOCAL_SHA="$(compute_sha256 "$BIN_PATH")"
  [[ "$LOCAL_SHA" =~ ^[0-9a-f]{64}$ ]] || die "Invalid SHA-256 digest '$LOCAL_SHA'"

  local static_ok=0
  if command -v file >/dev/null 2>&1; then
    local file_out
    file_out="$(file "$BIN_PATH")"
    echo "file: $file_out"
    if echo "$file_out" | grep -Eqi '(dynamically linked|interpreter /lib|libc\.so)'; then
      die "Refusing dynamically linked binary: $file_out"
    fi
    echo "$file_out" | grep -Eqi '(statically linked|static-pie linked)' && static_ok=1
  fi
  if command -v ldd >/dev/null 2>&1; then
    local ldd_out
    ldd_out="$(ldd "$BIN_PATH" 2>&1 || true)"
    echo "ldd: $ldd_out"
    if echo "$ldd_out" | grep -Eqi '(libc\.so|ld-linux|=> /)'; then
      die "Refusing dynamically linked glibc binary ($ldd_out)"
    fi
    echo "$ldd_out" | grep -Eqi '(not a dynamic executable|statically linked|static-pie linked|not a valid dynamic program)' && static_ok=1
  fi

  [[ "$static_ok" -eq 1 ]] || die "Could not verify static musl linkage via 'file' or 'ldd'"
  echo "Verified static binary ($LOCAL_SHA): $BIN_PATH"
}

IFS= read -r -d '' REMOTE_SCRIPT <<'REMOTE_EOF' || true
set -euo pipefail
umask 077

expected_sha="$1"
stage_bin="$2"
stage_unit="$3"
SUDO=""; [[ "$(id -u)" -ne 0 ]] && SUDO="sudo"

remote_cleanup() {
  rm -f /tmp/k8s-agent.new.* /tmp/k8s-agent.service.new.* 2>/dev/null || true
  $SUDO rm -f /usr/local/bin/.k8s-agent.new.* 2>/dev/null || true
}
trap remote_cleanup EXIT INT TERM

remote_sha="$(sha256sum "$stage_bin" | awk '{print $1}')"
[[ "$remote_sha" == "$expected_sha" ]] || {
  echo "ERROR: SHA-256 mismatch on staged binary ($remote_sha != $expected_sha)" >&2
  exit 1
}

$SUDO install -d -m 0750 /etc/k8s-agent
if $SUDO test -L /etc/k8s-agent/secrets.env; then
  echo "ERROR: /etc/k8s-agent/secrets.env must not be a symlink" >&2
  exit 1
elif $SUDO test -f /etc/k8s-agent/secrets.env; then
  $SUDO chmod 0600 /etc/k8s-agent/secrets.env
else
  echo "ERROR: /etc/k8s-agent/secrets.env missing. Provision per docs/DEPLOYMENT.md Step 5 before restarting." >&2
  exit 1
fi

if ! $SUDO test -f /etc/systemd/system/k8s-agent.service || ! $SUDO cmp -s "$stage_unit" /etc/systemd/system/k8s-agent.service; then
  $SUDO install -o root -g root -m 0644 "$stage_unit" /etc/systemd/system/k8s-agent.service
fi

bin_stage_target="/usr/local/bin/.k8s-agent.new.$$"
$SUDO install -o root -g root -m 0755 "$stage_bin" "$bin_stage_target"
$SUDO mv -f "$bin_stage_target" /usr/local/bin/k8s-agent

$SUDO systemctl daemon-reload
$SUDO systemctl enable k8s-agent
$SUDO systemctl restart k8s-agent

ready=0
for _ in $(seq 1 20); do
  if curl -fsS --max-time 2 http://127.0.0.1:9100/healthz >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.5
done
if [[ "$ready" -ne 1 ]]; then
  echo "ERROR: k8s-agent failed http://127.0.0.1:9100/healthz within 10s" >&2
  $SUDO systemctl status k8s-agent --no-pager >&2 || true
  exit 1
fi

sockets="$($SUDO ss -tulpn | grep -F '"k8s-agent"' || true)"
[[ -n "$sockets" ]] || { echo "ERROR: k8s-agent socket missing from ss -tulpn" >&2; exit 1; }
local_addrs="$(echo "$sockets" | awk '{print $5}')"
if echo "$local_addrs" | grep -Eq '(0\.0\.0\.0:|\*:|\[::\]:)' || echo "$local_addrs" | grep -qv '^127\.0\.0\.1:9100$'; then
  echo "ERROR: k8s-agent must listen ONLY on 127.0.0.1:9100:" >&2
  echo "$sockets" >&2
  exit 1
fi

rss_kib="$(ps -C k8s-agent -o rss= | awk '{sum += $1} END {print sum+0}')"
if [[ "$rss_kib" -le 0 || "$rss_kib" -ge 20480 ]]; then
  echo "ERROR: k8s-agent RSS ${rss_kib} KiB violates < 20480 KiB (20 MiB) budget" >&2
  exit 1
fi
echo "OK: k8s-agent healthy (/healthz=200, listen=127.0.0.1:9100, rss=${rss_kib}KiB)"
REMOTE_EOF

deploy_local() {
  [[ "$(uname -s)" == "Linux" ]] || die "Local rollout requires Linux (use --build-only or specify <user>@<host>)"
  LOCAL_MODE=1
  rm -f /tmp/k8s-agent.new.* /tmp/k8s-agent.service.new.*
  cp -f -- "$BIN_PATH" "$STAGE_BIN"
  cp -f -- "$UNIT_PATH" "$STAGE_UNIT"
  bash -s -- "$LOCAL_SHA" "$STAGE_BIN" "$STAGE_UNIT" <<<"$REMOTE_SCRIPT"
  LOCAL_MODE=0
}

deploy_remote() {
  local target="$1"
  echo "==> Deploying k8s-agent to $target"
  ACTIVE_TARGET="$target"
  ssh -- "$target" 'rm -f /tmp/k8s-agent.new.* /tmp/k8s-agent.service.new.*'
  scp -p -- "$BIN_PATH" "${target}:${STAGE_BIN}"
  scp -p -- "$UNIT_PATH" "${target}:${STAGE_UNIT}"
  ssh -- "$target" "bash -s -- $(printf '%q %q %q' "$LOCAL_SHA" "$STAGE_BIN" "$STAGE_UNIT")" <<<"$REMOTE_SCRIPT"
  ACTIVE_TARGET=""
}

TARGETS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)    usage; exit 0 ;;
    --build-only) BUILD_ONLY=1; shift ;;
    --)           shift; while [[ $# -gt 0 ]]; do TARGETS+=("$1"); shift; done ;;
    -*)           die "Unknown option '$1' (use --help for usage)" ;;
    *)            TARGETS+=("$1"); shift ;;
  esac
done

[[ "$BUILD_ONLY" -eq 1 && "${#TARGETS[@]}" -gt 0 ]] && die "--build-only cannot be combined with targets"
for t in "${TARGETS[@]}"; do validate_target "$t"; done

build_and_verify
[[ "$BUILD_ONLY" -eq 1 ]] && exit 0
[[ -f "$UNIT_PATH" ]] || die "Missing systemd unit file at $UNIT_PATH"

if [[ "${#TARGETS[@]}" -eq 0 ]]; then
  deploy_local
else
  for t in "${TARGETS[@]}"; do deploy_remote "$t"; done
fi
