#!/usr/bin/env bash
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_TRIPLE="${TARGET_TRIPLE:-x86_64-unknown-linux-musl}"
BIN_PATH=""
UNIT_PATH="${SCRIPT_DIR}/deploy/systemd/k8s-agent.service"
# BUILDER: zigbuild (default), cross, or musl (native Ubuntu musl-tools / musl-gcc)
BUILDER="${BUILDER:-zigbuild}"
STAGE_REGEX='^/tmp/k8s-agent-deploy\.[A-Za-z0-9_-]+$'

BUILD_ONLY=0
LOCAL_MODE=0
STAGE_DIR=""
ACTIVE_TARGET=""
REMOTE_STAGE_DIR=""
LOCAL_SHA=""
UNIT_SHA=""

die() {
  echo "ERROR: $*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Usage: ./deploy-agent.sh [--help] [--build-only] [--target <triple>] [<user>@<host> ...]

Canonical Phase 1 static musl rollout for k8s-agent:
  --build-only          Cross-compile and verify static linkage + SHA-256 only
  --target <triple>     x86_64-unknown-linux-musl (default) or aarch64-unknown-linux-musl
  (no targets)          Build and install locally on the current Linux host
  <user>@<host> ...     Build once and roll out sequentially to remote Linux nodes

Environment:
  BUILDER=zigbuild|cross|musl          Compiler frontend (default: zigbuild)
  TARGET_TRIPLE=x86_64|aarch64-...     Target triple override (musl: x86_64-unknown-linux-musl)
  AGENT_ENROLL_TOKEN                   Optional bootstrap enrollment token in /etc/k8s-agent/secrets.env
  AGENT_COMMAND_VERIFY_PUBKEY          Optional 64-hex Ed25519 control-plane command verify key in secrets.env
EOF
}

cleanup() {
  if [[ "$LOCAL_MODE" -eq 1 && -n "$STAGE_DIR" && "$STAGE_DIR" =~ $STAGE_REGEX ]]; then
    rm -rf -- "$STAGE_DIR" 2>/dev/null || true
  elif [[ -n "$ACTIVE_TARGET" && -n "$REMOTE_STAGE_DIR" && "$REMOTE_STAGE_DIR" =~ $STAGE_REGEX ]]; then
    ssh -o ConnectTimeout=5 -o BatchMode=yes -- "$ACTIVE_TARGET" \
      "rm -rf -- $(printf '%q' "$REMOTE_STAGE_DIR")" 2>/dev/null || true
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
    zigbuild) cargo zigbuild --locked --release --target "$TARGET_TRIPLE" --bin k8s-agent ;;
    cross)    cross build --locked --release --target "$TARGET_TRIPLE" --bin k8s-agent ;;
    musl)
      [[ "$TARGET_TRIPLE" == "x86_64-unknown-linux-musl" ]] || die "BUILDER=musl only supports TARGET_TRIPLE=x86_64-unknown-linux-musl (got '$TARGET_TRIPLE'; use BUILDER=zigbuild or cross)"
      command -v musl-gcc >/dev/null 2>&1 || die "BUILDER=musl requires musl-gcc (install with: sudo apt-get install -y musl-tools)"
      CC_x86_64_unknown_linux_musl=musl-gcc CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc cargo build --locked --release --target "$TARGET_TRIPLE" --bin k8s-agent
      ;;
    *)        die "Unsupported BUILDER='$BUILDER' (expected 'zigbuild', 'cross', or 'musl')" ;;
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

expected_bin_sha="$1"
expected_unit_sha="$2"
stage_dir="$3"
stage_bin="${stage_dir}/k8s-agent"
stage_unit="${stage_dir}/k8s-agent.service"
SUDO=""; [[ "$(id -u)" -ne 0 ]] && SUDO="sudo"

remote_cleanup() {
  if [[ -n "$stage_dir" && "$stage_dir" =~ ^/tmp/k8s-agent-deploy\.[A-Za-z0-9_-]+$ ]]; then
    rm -rf -- "$stage_dir" 2>/dev/null || true
  fi
  $SUDO rm -f /usr/local/bin/.k8s-agent.new.* /etc/systemd/system/.k8s-agent.service.new.* 2>/dev/null || true
}
trap remote_cleanup EXIT INT TERM

[[ "$stage_dir" =~ ^/tmp/k8s-agent-deploy\.[A-Za-z0-9_-]+$ ]] || { echo "ERROR: invalid stage_dir" >&2; exit 1; }
[[ -d "$stage_dir" && ! -L "$stage_dir" ]] || { echo "ERROR: staging dir missing or symlink: $stage_dir" >&2; exit 1; }
[[ -f "$stage_bin" && ! -L "$stage_bin" ]] || { echo "ERROR: staged binary missing or symlink: $stage_bin" >&2; exit 1; }
[[ -f "$stage_unit" && ! -L "$stage_unit" ]] || { echo "ERROR: staged unit missing or symlink: $stage_unit" >&2; exit 1; }

remote_bin_sha="$(sha256sum "$stage_bin" | awk '{print $1}')"
[[ "$remote_bin_sha" == "$expected_bin_sha" ]] || {
  echo "ERROR: SHA-256 mismatch on staged binary ($remote_bin_sha != $expected_bin_sha)" >&2
  exit 1
}
remote_unit_sha="$(sha256sum "$stage_unit" | awk '{print $1}')"
[[ "$remote_unit_sha" == "$expected_unit_sha" ]] || {
  echo "ERROR: SHA-256 mismatch on staged unit ($remote_unit_sha != $expected_unit_sha)" >&2
  exit 1
}

$SUDO install -d -m 0750 /etc/k8s-agent
if $SUDO test -L /etc/k8s-agent/secrets.env; then
  echo "ERROR: /etc/k8s-agent/secrets.env must not be a symlink" >&2
  exit 1
elif $SUDO test -f /etc/k8s-agent/secrets.env; then
  $SUDO chown root:root /etc/k8s-agent/secrets.env
  $SUDO chmod 0600 /etc/k8s-agent/secrets.env
else
  echo "ERROR: /etc/k8s-agent/secrets.env missing. Provision per docs/DEPLOYMENT.md Step 5 before restarting." >&2
  exit 1
fi

read_secret_env_var() {
  local key="$1"
  $SUDO awk -v target="$key" '
    /^[[:space:]]*(#|$)/ { next }
    {
      line = $0
      sub(/^[[:space:]]+/, "", line)
      idx = index(line, "=")
      if (idx <= 1) next
      k = substr(line, 1, idx - 1)
      gsub(/[[:space:]]+$/, "", k)
      if (k != target) next
      v = substr(line, idx + 1)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
      if ((substr(v, 1, 1) == "\"" && substr(v, length(v), 1) == "\"") ||
          (substr(v, 1, 1) == "\047" && substr(v, length(v), 1) == "\047")) {
        if (length(v) >= 2) v = substr(v, 2, length(v) - 2)
      }
      val = v
    }
    END { printf "%s", val }
  ' /etc/k8s-agent/secrets.env
}

cfg_cp_url="$(read_secret_env_var CONTROL_PLANE_URL)"
url_regex='^wss?://[^/[:space:]<>]+(/.*)?$'
ws_loopback_regex='^ws://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/|$)'
if [[ -z "$cfg_cp_url" || "$cfg_cp_url" == *"<"* || "$cfg_cp_url" == *">"* || ! "$cfg_cp_url" =~ $url_regex ]]; then
  echo "ERROR: CONTROL_PLANE_URL in /etc/k8s-agent/secrets.env must be a valid ws:// or wss:// URL without placeholders" >&2
  exit 1
fi
if [[ "$cfg_cp_url" == ws://* && ! "$cfg_cp_url" =~ $ws_loopback_regex ]]; then
  echo "ERROR: CONTROL_PLANE_URL must use wss:// for non-loopback hosts (ws:// is restricted to loopback)" >&2
  exit 1
fi

for var_name in \
  AGENT_CA_CERT_PATH \
  AGENT_MTLS_CERT_DIR \
  AGENT_STATE_DIR \
  AGENT_COMMAND_VERIFY_PUBKEY \
  AGENT_ALLOWED_VOLUME_ROOTS \
  AGENT_ALLOWED_LOCAL_NFS_ROOTS \
  AGENT_ALLOWED_SYSTEMD_UNITS; do
  var_val="$(read_secret_env_var "$var_name")"
  if [[ "$var_val" == *"<"* || "$var_val" == *">"* ]]; then
    echo "ERROR: $var_name in /etc/k8s-agent/secrets.env contains placeholder characters (< or >)" >&2
    exit 1
  fi
done

cfg_cmd_verify_pubkey="$(read_secret_env_var AGENT_COMMAND_VERIFY_PUBKEY)"
if [[ -n "$cfg_cmd_verify_pubkey" ]]; then
  if [[ ! "$cfg_cmd_verify_pubkey" =~ ^[0-9a-f]{64}$ ]]; then
    echo "ERROR: AGENT_COMMAND_VERIFY_PUBKEY in /etc/k8s-agent/secrets.env must be 64 lowercase hex characters" >&2
    exit 1
  fi
fi

cfg_state_dir="$(read_secret_env_var AGENT_STATE_DIR)"
cfg_state_dir="${cfg_state_dir:-/var/lib/k8s-agent}"
if [[ "$cfg_state_dir" != /* ]]; then
  echo "ERROR: AGENT_STATE_DIR '$cfg_state_dir' must be an absolute path" >&2
  exit 1
fi
if $SUDO test -L "$cfg_state_dir"; then
  echo "ERROR: AGENT_STATE_DIR '$cfg_state_dir' must not be a symlink" >&2
  exit 1
fi
if ! $SUDO test -d "$cfg_state_dir"; then
  $SUDO install -d -o root -g root -m 0700 "$cfg_state_dir"
else
  $SUDO chown root:root "$cfg_state_dir"
  $SUDO chmod 0700 "$cfg_state_dir"
fi

cfg_ca_cert_path="$(read_secret_env_var AGENT_CA_CERT_PATH)"
if [[ -n "$cfg_ca_cert_path" ]]; then
  if $SUDO test -L "$cfg_ca_cert_path" || ! $SUDO test -f "$cfg_ca_cert_path"; then
    echo "ERROR: AGENT_CA_CERT_PATH '$cfg_ca_cert_path' must be an existing regular non-symlink file" >&2
    exit 1
  fi
fi

cfg_host_shell="$(read_secret_env_var AGENT_ENABLE_HOST_SHELL)"
if [[ -n "$cfg_host_shell" ]]; then
  case "$(printf '%s' "$cfg_host_shell" | tr '[:upper:]' '[:lower:]')" in
    true|false|1|0) ;;
    *)
      echo "ERROR: AGENT_ENABLE_HOST_SHELL in /etc/k8s-agent/secrets.env must be true, false, 1, or 0" >&2
      exit 1
      ;;
  esac
fi

if $SUDO test -L /var/lib/k8s-agent; then
  echo "ERROR: /var/lib/k8s-agent must not be a symlink" >&2
  exit 1
fi

cfg_mtls_dir="$(read_secret_env_var AGENT_MTLS_CERT_DIR)"
cfg_mtls_dir="${cfg_mtls_dir:-/var/lib/k8s-agent/certs}"
if [[ "$cfg_mtls_dir" != /* ]]; then
  echo "ERROR: AGENT_MTLS_CERT_DIR '$cfg_mtls_dir' must be an absolute path" >&2
  exit 1
fi
if $SUDO test -L "$cfg_mtls_dir"; then
  echo "ERROR: AGENT_MTLS_CERT_DIR '$cfg_mtls_dir' must not be a symlink" >&2
  exit 1
fi
if [[ "$cfg_mtls_dir" == /var/lib/k8s-agent/* ]]; then
  if ! $SUDO test -d /var/lib/k8s-agent; then
    $SUDO install -d -o root -g root -m 0700 /var/lib/k8s-agent
  else
    $SUDO chown root:root /var/lib/k8s-agent
    $SUDO chmod 0700 /var/lib/k8s-agent
  fi
fi
if ! $SUDO test -d "$cfg_mtls_dir"; then
  $SUDO install -d -o root -g root -m 0700 "$cfg_mtls_dir"
else
  $SUDO chown root:root "$cfg_mtls_dir"
  $SUDO chmod 0700 "$cfg_mtls_dir"
fi

cfg_auth_tok="$(read_secret_env_var AGENT_AUTH_TOKEN)"
cfg_enroll_tok="$(read_secret_env_var AGENT_ENROLL_TOKEN)"
token_regex='^k8sa_[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}_[^[:space:]<>]+$'
enroll_regex='^k8se_[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}_[0-9a-fA-F]{64}$'
auth_ok=0
enroll_ok=0
if [[ -n "$cfg_auth_tok" ]]; then
  if [[ ! "$cfg_auth_tok" =~ $token_regex ]]; then
    echo "ERROR: AGENT_AUTH_TOKEN in /etc/k8s-agent/secrets.env must match k8sa_<workspace_uuid>_<secret>" >&2
    exit 1
  fi
  auth_ok=1
fi
if [[ -n "$cfg_enroll_tok" ]]; then
  if [[ ! "$cfg_enroll_tok" =~ $enroll_regex ]]; then
    echo "ERROR: AGENT_ENROLL_TOKEN in /etc/k8s-agent/secrets.env must match k8se_<workspace_uuid>_<64_hex_secret>" >&2
    exit 1
  fi
  enroll_ok=1
fi
if [[ "$auth_ok" -eq 0 && "$enroll_ok" -eq 0 ]]; then
  client_crt="${cfg_mtls_dir}/client.crt"
  client_key="${cfg_mtls_dir}/client.key"
  if ! $SUDO test -f "$client_crt" || $SUDO test -L "$client_crt"; then
    echo "ERROR: require AGENT_AUTH_TOKEN, AGENT_ENROLL_TOKEN, or regular non-symlink ${client_crt}" >&2
    exit 1
  fi
  if ! $SUDO test -f "$client_key" || $SUDO test -L "$client_key"; then
    echo "ERROR: require AGENT_AUTH_TOKEN, AGENT_ENROLL_TOKEN, or regular non-symlink ${client_key}" >&2
    exit 1
  fi
  key_owner="$($SUDO stat -c '%u:%g' "$client_key")"
  if [[ "$key_owner" != "0:0" ]]; then
    echo "ERROR: persisted client key ${client_key} must be owned by root:root (0:0, got ${key_owner})" >&2
    exit 1
  fi
  key_mode="$($SUDO stat -c '%a' "$client_key")"
  if [[ "$key_mode" != "600" && "$key_mode" != "400" ]]; then
    echo "ERROR: persisted client key ${client_key} must have owner-only mode 0600 or 0400 (got ${key_mode})" >&2
    exit 1
  fi
fi

cfg_health_bind="$(read_secret_env_var AGENT_HEALTH_BIND)"
if [[ -n "$cfg_health_bind" && "$cfg_health_bind" != "127.0.0.1:9100" ]]; then
  echo "ERROR: AGENT_HEALTH_BIND in /etc/k8s-agent/secrets.env must be 127.0.0.1:9100 (or omitted for default)" >&2
  exit 1
fi

cfg_aws_id="$(read_secret_env_var AWS_ACCESS_KEY_ID)"
cfg_aws_secret="$(read_secret_env_var AWS_SECRET_ACCESS_KEY)"
cfg_aws_region="$(read_secret_env_var AWS_REGION)"
if [[ -n "$cfg_aws_id" || -n "$cfg_aws_secret" ]]; then
  if [[ -z "$cfg_aws_id" || -z "$cfg_aws_secret" || "$cfg_aws_id" == *"<"* || "$cfg_aws_secret" == *"<"* ]]; then
    echo "ERROR: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY in /etc/k8s-agent/secrets.env must both be valid when S3 backup is enabled" >&2
    exit 1
  fi
  if [[ -z "$cfg_aws_region" || "$cfg_aws_region" == *"<"* || "$cfg_aws_region" == *">"* ]]; then
    echo "ERROR: AWS_REGION in /etc/k8s-agent/secrets.env is mandatory when AWS backup keys are set" >&2
    exit 1
  fi
fi

if ! $SUDO test -f /etc/systemd/system/k8s-agent.service || ! $SUDO cmp -s "$stage_unit" /etc/systemd/system/k8s-agent.service; then
  unit_stage_target="/etc/systemd/system/.k8s-agent.service.new.$$"
  $SUDO install -o root -g root -m 0644 "$stage_unit" "$unit_stage_target"
  $SUDO mv -f "$unit_stage_target" /etc/systemd/system/k8s-agent.service
fi

# Remove legacy Stage 5 manual override drop-in superseded by Stage 10 signed capability leases & hardened unit.
legacy_stage5_dropin="/etc/systemd/system/k8s-agent.service.d/stage5-ops.conf"
if $SUDO test -f "$legacy_stage5_dropin" || $SUDO test -L "$legacy_stage5_dropin"; then
  $SUDO rm -f "$legacy_stage5_dropin"
  $SUDO rmdir /etc/systemd/system/k8s-agent.service.d 2>/dev/null || true
fi

# Pre-create /etc/systemd/system/docker.service.d when Docker is installed so ReadWritePaths=-/... mounts RW.
if command -v docker >/dev/null 2>&1 || $SUDO test -f /usr/lib/systemd/system/docker.service || $SUDO test -f /lib/systemd/system/docker.service; then
  docker_dropin_dir="/etc/systemd/system/docker.service.d"
  if $SUDO test -L "$docker_dropin_dir"; then
    echo "ERROR: ${docker_dropin_dir} must not be a symlink" >&2
    exit 1
  fi
  if ! $SUDO test -d "$docker_dropin_dir"; then
    $SUDO install -d -o root -g root -m 0755 "$docker_dropin_dir"
  fi
fi

bin_stage_target="/usr/local/bin/.k8s-agent.new.$$"
$SUDO install -o root -g root -m 0755 "$stage_bin" "$bin_stage_target"
$SUDO mv -f "$bin_stage_target" /usr/local/bin/k8s-agent

$SUDO systemctl daemon-reload
$SUDO systemctl enable k8s-agent
$SUDO systemctl restart k8s-agent

if command -v curl >/dev/null 2>&1; then
  health_cmd=(curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:9100/healthz)
else
  health_cmd=(/usr/local/bin/k8s-agent --healthcheck)
fi
ready=0
for _ in $(seq 1 20); do
  if "${health_cmd[@]}" >/dev/null 2>&1; then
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

main_pid="$($SUDO systemctl show -p MainPID --value k8s-agent)"
if [[ ! "$main_pid" =~ ^[0-9]+$ || "$main_pid" -le 0 ]]; then
  echo "ERROR: could not resolve MainPID for k8s-agent (got '$main_pid')" >&2
  exit 1
fi
rss_kib="$(ps -p "$main_pid" -o rss= | awk '{sum += $1} END {print sum+0}')"
if [[ "$rss_kib" -le 0 || "$rss_kib" -ge 20480 ]]; then
  echo "ERROR: k8s-agent MainPID=${main_pid} RSS ${rss_kib} KiB violates < 20480 KiB (20 MiB) budget" >&2
  exit 1
fi
echo "OK: k8s-agent healthy (/healthz=200, listen=127.0.0.1:9100, pid=${main_pid}, rss=${rss_kib}KiB)"
REMOTE_EOF

deploy_local() {
  [[ "$(uname -s)" == "Linux" ]] || die "Local rollout requires Linux (use --build-only or specify <user>@<host>)"
  find /tmp -maxdepth 1 -mindepth 1 -user "$(id -u)" -type d -name 'k8s-agent-deploy.*' -mmin +60 -exec rm -rf -- {} + 2>/dev/null || true
  LOCAL_MODE=1
  STAGE_DIR="$(umask 077 && mktemp -d /tmp/k8s-agent-deploy.XXXXXX)"
  [[ "$STAGE_DIR" =~ $STAGE_REGEX && -d "$STAGE_DIR" && ! -L "$STAGE_DIR" ]] || die "Invalid local staging dir '$STAGE_DIR'"
  cp -f -- "$BIN_PATH" "${STAGE_DIR}/k8s-agent"
  cp -f -- "$UNIT_PATH" "${STAGE_DIR}/k8s-agent.service"
  bash -s -- "$LOCAL_SHA" "$UNIT_SHA" "$STAGE_DIR" <<<"$REMOTE_SCRIPT"
  STAGE_DIR=""
  LOCAL_MODE=0
}

deploy_remote() {
  local target="$1"
  echo "==> Deploying k8s-agent to $target"
  ACTIVE_TARGET="$target"
  REMOTE_STAGE_DIR="$(ssh -- "$target" 'find /tmp -maxdepth 1 -mindepth 1 -user "$(id -u)" -type d -name "k8s-agent-deploy.*" -mmin +60 -exec rm -rf -- {} + 2>/dev/null || true; umask 077 && mktemp -d /tmp/k8s-agent-deploy.XXXXXX')"
  [[ "$REMOTE_STAGE_DIR" =~ $STAGE_REGEX ]] || die "Invalid remote staging dir '$REMOTE_STAGE_DIR' on $target"
  scp -p -- "$BIN_PATH" "${target}:${REMOTE_STAGE_DIR}/k8s-agent"
  scp -p -- "$UNIT_PATH" "${target}:${REMOTE_STAGE_DIR}/k8s-agent.service"
  ssh -- "$target" "bash -s -- $(printf '%q %q %q' "$LOCAL_SHA" "$UNIT_SHA" "$REMOTE_STAGE_DIR")" <<<"$REMOTE_SCRIPT"
  REMOTE_STAGE_DIR=""
  ACTIVE_TARGET=""
}

TARGETS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)    usage; exit 0 ;;
    --build-only) BUILD_ONLY=1; shift ;;
    --target)
      [[ $# -ge 2 ]] || die "--target requires an argument"
      TARGET_TRIPLE="$2"
      shift 2
      ;;
    --target=*)
      TARGET_TRIPLE="${1#*=}"
      shift
      ;;
    --)           shift; while [[ $# -gt 0 ]]; do TARGETS+=("$1"); shift; done ;;
    -*)           die "Unknown option '$1' (use --help for usage)" ;;
    *)            TARGETS+=("$1"); shift ;;
  esac
done

case "$TARGET_TRIPLE" in
  x86_64-unknown-linux-musl|aarch64-unknown-linux-musl) ;;
  *) die "Unsupported TARGET_TRIPLE='$TARGET_TRIPLE' (expected x86_64-unknown-linux-musl or aarch64-unknown-linux-musl)" ;;
esac
BIN_PATH="${SCRIPT_DIR}/target/${TARGET_TRIPLE}/release/k8s-agent"

[[ "$BUILD_ONLY" -eq 1 && "${#TARGETS[@]}" -gt 0 ]] && die "--build-only cannot be combined with targets"
for t in "${TARGETS[@]}"; do validate_target "$t"; done

build_and_verify
[[ "$BUILD_ONLY" -eq 1 ]] && exit 0
[[ -f "$UNIT_PATH" && ! -L "$UNIT_PATH" ]] || die "Missing or symlinked systemd unit file at $UNIT_PATH"
UNIT_SHA="$(compute_sha256 "$UNIT_PATH")"
[[ "$UNIT_SHA" =~ ^[0-9a-f]{64}$ ]] || die "Invalid unit SHA-256 digest '$UNIT_SHA'"

if [[ "${#TARGETS[@]}" -eq 0 ]]; then
  deploy_local
else
  for t in "${TARGETS[@]}"; do deploy_remote "$t"; done
fi
