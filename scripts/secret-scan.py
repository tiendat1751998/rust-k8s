#!/usr/bin/env python3
"""Zero-dependency portable secret scanner for git hooks, PreToolUse, and CI."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
import re
import subprocess
import sys

GIT_TIMEOUT_SECS = 30
ALLOW_SYNTHETIC_MARKER = "secret-scan: allow-synthetic"

SCAN_MODE_STAGED = "staged"
SCAN_MODE_HEAD = "head"
SCAN_MODE_PUSH = "push"
SCAN_MODE_RANGE = "range"
SCAN_MODE_ALL = "all"

BLOCKED_FILENAME_RE = re.compile(
    r"(?i)(?:^|[/\\])(?:\.env(?:\.(?!(?:example|sample|template)$)[^/\\]+)?|"
    r"secrets\.env|id_rsa|id_ed25519|kubeconfig|"
    r"[^/\\]*\.(?:pem|key|p12|pfx|jks|tfvars))$"
)
EXCLUDED_PATH_RE = re.compile(
    r"(?i)^(?:\.agents?/epistemic-guard\.json|\.gitleaks\.toml|\.gitguardian\.yaml)$"
)
TEST_FILE_RE = re.compile(
    r"(?i)^(?:crates/[^/]+/tests/|frontend-vue/src/(?:.*/)?__tests__/)|(?:\.spec\.|\.test\.|_test\.)"
)
PLACEHOLDER_VALUE_RE = re.compile(
    r"^(?:\$\{[^}]+\}|\$\([^()\r\n]+\)|\{\{[^}]+\}\}|<[A-Z0-9_.-]{3,}>|(?:CHANGE_ME|YOUR_)[A-Z0-9_.-]*|"
    r"env:[A-Z0-9_]+|\[?REDACTED\]?|\*{3,})$"
)

GUARDED_EXTENSIONS = frozenset(
    {
        ".rs", ".go", ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
        ".vue", ".svelte", ".java", ".kt", ".cs", ".cpp", ".c", ".h",
        ".yml", ".yaml", ".toml", ".json", ".sh", ".bash", ".zsh", ".ps1",
        ".cmd", ".bat", ".rb", ".php", ".tf", ".tfvars", ".hcl", ".sql",
        ".md", ".txt", ".env", ".ini", ".conf", ".cfg", ".properties", ".xml",
    }
)
GUARDED_FILENAMES = frozenset(
    {
        "dockerfile", "containerfile", "makefile", "justfile",
        "pre-commit", "pre-push",
        ".env.example", ".env.sample", ".env.template",
    }
)

UNQUOTED_EXTENSIONS = frozenset(
    {".yml", ".yaml", ".env", ".sh", ".bash", ".zsh", ".ps1", ".cmd", ".bat", ".ini", ".conf", ".cfg", ".properties", ".md", ".txt"}
)
UNQUOTED_FILENAMES = frozenset(
    {"dockerfile", "containerfile", "makefile", "justfile", "pre-commit", "pre-push", ".env.example", ".env.sample", ".env.template"}
)

PEM_CONTAINS_MARKER_RE = re.compile(
    r'^(?:if\s+)?[A-Za-z_][A-Za-z0-9_.()\s]*\.contains\(\s*'
    r'"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"'
    r'\s*\)\s*\{?$'
)
PEM_BEGIN_ARG_RE = re.compile(
    r'^"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"\s*,?$'
)
PEM_END_ARG_RE = re.compile(
    r'^"-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"\s*,?$'
)
CFG_TEST_ATTR_RE = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]")
HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

HIGH_CONFIDENCE_RULES = frozenset(
    {
        "SECRET_PRIVATE_KEY_LITERAL",
        "SECRET_AWS_ACCESS_KEY",
        "SECRET_GITHUB_TOKEN",
        "SECRET_PROVIDER_API_KEY",
        "SECRET_PROJECT_AGENT_TOKEN",
    }
)


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    regex: re.Pattern[str]
    remediation: str
    only_unquoted_files: bool = False
    check_placeholder_on_capture: bool = False


@dataclass(frozen=True)
class Finding:
    rule_id: str
    path: str
    line: int
    remediation: str


RULES: tuple[SecretRule, ...] = (
    SecretRule(
        "SECRET_PRIVATE_KEY_LITERAL",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
        "Remove raw PEM/SSH private key literal; generate ephemeral test keys or assemble fixtures via concat!().",
    ),
    SecretRule(
        "SECRET_AWS_ACCESS_KEY",
        re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),
        "Remove AWS access key literal; use IAM/OIDC/STS runtime credentials or dynamic test concatenation.",
    ),
    SecretRule(
        "SECRET_GITHUB_TOKEN",
        re.compile(r"(?<![A-Za-z0-9_])(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
        "Remove GitHub token literal; inject via secret store or dynamic test concatenation.",
    ),
    SecretRule(
        "SECRET_PROVIDER_API_KEY",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:sk-ant-[A-Za-z0-9\-_]{20,}|sk-proj-[A-Za-z0-9\-_]{20,}|"
            r"xox[baprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z\-_]{35}|(?:sk|rk)_live_[A-Za-z0-9]{16,})"
        ),
        "Remove provider API key literal; load from Vault/KMS/Secrets Manager or assemble synthetically in tests.",
    ),
    SecretRule(
        "SECRET_PROJECT_AGENT_TOKEN",
        re.compile(r"(?<![A-Za-z0-9_])k8s[ae]_[A-Za-z0-9_\-]{20,}"),
        "Remove k8s-agent token literal (k8sa_/k8se_); read from AGENT_AUTH_TOKEN/AGENT_TOKEN_FILE or construct dynamically.",
    ),
    SecretRule(
        "SECRET_DSN_INLINE_PASSWORD",
        re.compile(r"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://[^/\s\"'<>:@]+:(?P<secret>[^/\s\"'<>@${}]{3,})@"),
        "Remove inline DSN password; use env:<KEY>, ${VAR}, or <PASS> placeholder.",
        check_placeholder_on_capture=True,
    ),
    SecretRule(
        "SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:POSTGRES_PASSWORD|PGPASSWORD|MIGRATOR_PASSWORD|APP_USER_PASSWORD|"
            r"DB_PASSWORD|DATABASE_PASSWORD|ADMIN_PASSWORD|BOOTSTRAP_ADMIN_PASSWORD|JWT_SECRET|"
            r"MASTER_ENCRYPTION_KEY|WEBHOOK_SECRET|API_SECRET|CLIENT_SECRET|AWS_SECRET_ACCESS_KEY|"
            r"SIGNING_KEY|dbPassword)(?![A-Za-z0-9_])[\"']?(?:[ \t]*:[ \t]*&?(?:'static\s+)?"
            r"[A-Za-z_][A-Za-z0-9_<>:]*[ \t]*)?[ \t]*[:=][ \t]*([\"'])(?P<secret>(?:\$\{[^}\r\n]+\}|"
            r"\{\{[^}\r\n]+\}\}|<[A-Z0-9_.-]{3,}>|(?!(?:true|false|null|none|undefined)\1)[^\r\n\"'`{}]{6,}))\1"
        ),
        "Remove hardcoded credential assignment; inject via env/secret store or ephemeral runtime generation.",
        check_placeholder_on_capture=True,
    ),
    SecretRule(
        "SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:POSTGRES_PASSWORD|PGPASSWORD|MIGRATOR_PASSWORD|APP_USER_PASSWORD|"
            r"DB_PASSWORD|DATABASE_PASSWORD|ADMIN_PASSWORD|BOOTSTRAP_ADMIN_PASSWORD|JWT_SECRET|"
            r"MASTER_ENCRYPTION_KEY|WEBHOOK_SECRET|API_SECRET|CLIENT_SECRET|AWS_SECRET_ACCESS_KEY|"
            r"SIGNING_KEY|dbPassword)(?![A-Za-z0-9_])[ \t]*[:=][ \t]*(?P<secret>(?![$<{*#\"'])"
            r"(?!(?:true|false|null|none|None|undefined|string|String|SecretString|boolean|number|any|unknown|object)\b)"
            r"(?![A-Za-z_][A-Za-z0-9_]*\.[A-Za-z0-9_.]+)[^\s\"'$<{}`#]{6,})"
        ),
        "Remove unquoted credential literal; use ${VAR}, <PLACEHOLDER>, env:<KEY>, or ephemeral runtime generation.",
        only_unquoted_files=True,
        check_placeholder_on_capture=True,
    ),
)

# Narrow legacy baseline allowlist applied STRICTLY in --all mode (NEVER in --staged/--head/--push/--range).
LEGACY_TEST_ALLOWLIST: dict[str, frozenset[str]] = {
    "crates/common/tests/contracts.rs": frozenset({"SECRET_AWS_ACCESS_KEY", "SECRET_DSN_INLINE_PASSWORD", "SECRET_PRIVATE_KEY_LITERAL", "SECRET_PROJECT_AGENT_TOKEN"}),
    "crates/common/tests/redactor_hardening.rs": frozenset({"SECRET_AWS_ACCESS_KEY"}),
    "crates/common/tests/ssrf_s3_contracts.rs": frozenset({"SECRET_AWS_ACCESS_KEY"}),
    "crates/control-plane/tests/alerts_notifiers.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/tests/alerts_pg_flows.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/tests/automation_pg_flows.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/tests/automation_settings_audit.rs": frozenset({"SECRET_PRIVATE_KEY_LITERAL"}),
    "crates/control-plane/tests/aws_clients.rs": frozenset({"SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT"}),
    "crates/control-plane/tests/backups_e2e_support/mod.rs": frozenset({"SECRET_AWS_ACCESS_KEY"}),
    "crates/control-plane/tests/backups_pg_flows.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/tests/backups_pg_tunnel_e2e.rs": frozenset({"SECRET_AWS_ACCESS_KEY"}),
    "crates/control-plane/tests/backups_rbac_policy.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD", "SECRET_PRIVATE_KEY_LITERAL"}),
    "crates/control-plane/tests/backups_s3_mock.rs": frozenset({"SECRET_AWS_ACCESS_KEY"}),
    "crates/control-plane/tests/backups_t020_flows.rs": frozenset({"SECRET_AWS_ACCESS_KEY", "SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/tests/backups_tunnel_e2e.rs": frozenset({"SECRET_AWS_ACCESS_KEY"}),
    "crates/control-plane/tests/backups_x25519.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/tests/host_docker_helpers/mod.rs": frozenset({"SECRET_PROJECT_AGENT_TOKEN"}),
    "crates/control-plane/tests/k8s_test_helpers/mock_server.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD", "SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT"}),
    "crates/control-plane/tests/stage3_m3_pg_and_k8s_flows.rs": frozenset({"SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT"}),
    "crates/control-plane/tests/stage3_m4_pg_logs_and_traces.rs": frozenset({"SECRET_AWS_ACCESS_KEY", "SECRET_DSN_INLINE_PASSWORD", "SECRET_PRIVATE_KEY_LITERAL"}),
    "crates/control-plane/tests/stage3_m6_pg_ha_and_rca_flows.rs": frozenset({"SECRET_AWS_ACCESS_KEY", "SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/tests/tunnel_lifecycle_and_rbac.rs": frozenset({"SECRET_PROJECT_AGENT_TOKEN"}),
    "crates/control-plane/tests/tunnel_pg_flows.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/tests/wave13a_auth_and_oidc.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/tests/wave13a_crypto_and_proxy.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/tests/wave13a_jsonb_secrets.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/tests/wave13a_lockout_and_gc.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/tests/wave13a_oidc_sso.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/tests/wave13b_audit_and_http.rs": frozenset({"SECRET_AWS_ACCESS_KEY"}),
    "crates/control-plane/tests/wave13b_helpers/mod.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/tests/wave13b_remediation_pg.rs": frozenset({"SECRET_AWS_ACCESS_KEY"}),
    "crates/control-plane/tests/wave14b_hardening_pg.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/k8s-agent/tests/backup_drivers.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD", "SECRET_PROJECT_AGENT_TOKEN"}),
    "crates/k8s-agent/tests/exec_transport_and_storage_guard.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/k8s-agent/tests/host_and_docker_ops.rs": frozenset({"SECRET_AWS_ACCESS_KEY", "SECRET_DSN_INLINE_PASSWORD", "SECRET_PROJECT_AGENT_TOKEN"}),
    "crates/k8s-agent/tests/stage3_m2_docker_stacks.rs": frozenset({"SECRET_PROJECT_AGENT_TOKEN"}),
    "crates/k8s-agent/tests/stage3_m3_k8s_relay.rs": frozenset({"SECRET_PRIVATE_KEY_LITERAL", "SECRET_PROJECT_AGENT_TOKEN"}),
    "crates/k8s-agent/tests/stage3_m4_logs_seek_and_archive.rs": frozenset({"SECRET_PRIVATE_KEY_LITERAL", "SECRET_PROJECT_AGENT_TOKEN"}),
    "crates/k8s-agent/tests/stage3_m5_baseline_and_rotation.rs": frozenset({"SECRET_PROJECT_AGENT_TOKEN"}),
    "frontend-vue/src/__tests__/stage3M5DevSecOps.spec.ts": frozenset({"SECRET_PROJECT_AGENT_TOKEN"}),
    "frontend-vue/src/components/__tests__/stage3M1Backups.spec.ts": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "frontend-vue/src/views/__tests__/governanceViews.spec.ts": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
}

# Strict #[cfg(test)]-only legacy allowlist for --all (lines above/outside #[cfg(test)] always fail closed).
LEGACY_CFG_TEST_ALLOWLIST: dict[str, frozenset[str]] = {
    "crates/control-plane/src/alerts/rca.rs": frozenset({"SECRET_AWS_ACCESS_KEY", "SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/src/auth/refresh.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/src/backups/policies.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/src/backups/runs.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/src/config/migrator_cli.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/src/config/mod.rs": frozenset({"SECRET_AWS_ACCESS_KEY", "SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/src/config/ops.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/src/http/probes.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/control-plane/src/inventory/tokens.rs": frozenset({"SECRET_PROJECT_AGENT_TOKEN"}),
    "crates/k8s-agent/src/backup/pg_driver.rs": frozenset({"SECRET_DSN_INLINE_PASSWORD"}),
    "crates/k8s-agent/src/config/k8s.rs": frozenset({"SECRET_PROJECT_AGENT_TOKEN"}),
    "crates/k8s-agent/src/config/logs.rs": frozenset({"SECRET_PROJECT_AGENT_TOKEN"}),
    "crates/k8s-agent/src/config/mod.rs": frozenset({"SECRET_AWS_ACCESS_KEY", "SECRET_PROJECT_AGENT_TOKEN"}),
    "crates/k8s-agent/src/dispatcher.rs": frozenset({"SECRET_PROJECT_AGENT_TOKEN"}),
    "crates/k8s-agent/src/logs_query.rs": frozenset({"SECRET_PRIVATE_KEY_LITERAL"}),
}


class ScannerError(RuntimeError):
    """Fail-closed internal or git invocation error (exit code 2)."""


def norm_rel(path: str) -> str:
    p = path.replace("\\", "/").strip()
    if p.startswith("./"):
        p = p[2:]
    return p


def unquote_git_path(raw: str) -> str:
    s = raw.strip()
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        inner = s[1:-1]
        buf = bytearray()
        i = 0
        esc_map = {
            "\\": ord("\\"),
            '"': ord('"'),
            "a": 7,
            "b": 8,
            "f": 12,
            "n": 10,
            "r": 13,
            "t": 9,
            "v": 11,
        }
        while i < len(inner):
            ch = inner[i]
            if ch == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                if nxt in esc_map:
                    buf.append(esc_map[nxt])
                    i += 2
                    continue
                if i + 3 < len(inner) and all(c in "01234567" for c in inner[i + 1 : i + 4]):
                    buf.append(int(inner[i + 1 : i + 4], 8))
                    i += 4
                    continue
            buf.extend(ch.encode("utf-8"))
            i += 1
        s = buf.decode("utf-8", errors="replace")
    if s.startswith(("b/", "a/")):
        s = s[2:]
    return norm_rel(s)


def split_lines_exact(text: str) -> list[str]:
    return [ln[:-1] if ln.endswith("\r") else ln for ln in text.split("\n")]


def is_guarded_file(rel_path: str) -> bool:
    p = Path(rel_path)
    return p.suffix.lower() in GUARDED_EXTENSIONS or p.name.lower() in GUARDED_FILENAMES


def run_git(
    repo_root: Path,
    args: list[str],
    *,
    stdin_bytes: bytes | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    try:
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_root),
                "-c",
                "core.quotepath=false",
                "-c",
                "diff.noprefix=false",
                "-c",
                "diff.mnemonicPrefix=false",
                *args,
            ],
            input=stdin_bytes,
            capture_output=True,
            timeout=GIT_TIMEOUT_SECS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ScannerError(f"git command failed ({' '.join(args)}): {exc}") from exc
    if check and proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ScannerError(f"git {' '.join(args)} failed (exit {proc.returncode}): {err}")
    return proc


def resolve_repo_root(explicit_root: str | None) -> Path:
    base = Path(explicit_root).resolve() if explicit_root else Path.cwd()
    proc = run_git(base, ["rev-parse", "--show-toplevel"])
    top = proc.stdout.decode("utf-8", errors="replace").strip()
    if not top:
        raise ScannerError("unable to determine git repository root")
    return Path(top).resolve()


def _match_rust_raw_string_start(text: str, i: int) -> int | None:
    n = len(text)
    j = i
    if j < n and text[j] == "b":
        j += 1
    if j >= n or text[j] != "r":
        return None
    j += 1
    hashes = 0
    while j < n and text[j] == "#":
        hashes += 1
        j += 1
    if j < n and text[j] == '"':
        return hashes
    return None


def rust_cfg_test_lines(lines: list[str]) -> set[int]:
    """Return 1-based line numbers enclosed within brace-balanced #[cfg(test)] items."""
    text = "\n".join(lines)
    n = len(text)
    i = 0
    lineno = 1
    block_comment_depth = 0
    in_line_comment = False
    in_string = False
    raw_hashes: int | None = None

    brace_depth = 0
    paren_depth = 0
    bracket_depth = 0
    pending: tuple[int, int, int, int] | None = None
    in_cfg_block = False
    cfg_start = 0
    cfg_depth = 0
    cfg_lines: set[int] = set()

    while i < n:
        ch = text[i]
        if ch == "\n":
            lineno += 1
            in_line_comment = False
            i += 1
            continue

        if in_line_comment:
            i += 1
            continue

        if block_comment_depth > 0:
            if text.startswith("/*", i):
                block_comment_depth += 1
                i += 2
            elif text.startswith("*/", i):
                block_comment_depth -= 1
                i += 2
            else:
                i += 1
            continue

        if raw_hashes is not None:
            if ch == '"':
                end_end = i + 1 + raw_hashes
                if end_end <= n and text[i + 1 : end_end] == "#" * raw_hashes:
                    raw_hashes = None
                    i = end_end
                    continue
            i += 1
            continue

        if in_string:
            if ch == "\\" and i + 1 < n:
                if text[i + 1] == "\n":
                    lineno += 1
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        if text.startswith("//", i):
            in_line_comment = True
            i += 2
            continue
        if text.startswith("/*", i):
            block_comment_depth = 1
            i += 2
            continue

        rh = _match_rust_raw_string_start(text, i)
        if rh is not None:
            raw_hashes = rh
            prefix = (2 if text[i] == "b" else 1) + rh + 1
            i += prefix
            continue

        if text.startswith('b"', i):
            in_string = True
            i += 2
            continue
        if ch == '"':
            in_string = True
            i += 1
            continue

        if text.startswith("b'", i) and i + 2 < n:
            if text[i + 2] == "\\" and i + 4 < n and text[i + 4] == "'":
                i += 5
                continue
            if text[i + 2] != "\\" and i + 3 < n and text[i + 3] == "'":
                i += 4
                continue
        if ch == "'" and i + 1 < n:
            if text[i + 1] == "\\" and i + 3 < n and text[i + 3] == "'":
                i += 4
                continue
            if text[i + 1] not in ("'", "\\", "\n") and i + 2 < n and text[i + 2] == "'":
                i += 3
                continue

        if not in_cfg_block and text.startswith("#", i):
            m = CFG_TEST_ATTR_RE.match(text, i)
            if m:
                if pending is None:
                    pending = (lineno, brace_depth, paren_depth, bracket_depth)
                i = m.end()
                continue

        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
            if pending is not None and not in_cfg_block and paren_depth < pending[2]:
                pending = None
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
            if pending is not None and not in_cfg_block and bracket_depth < pending[3]:
                pending = None
        elif ch == "{":
            if in_cfg_block:
                cfg_depth += 1
            elif pending is not None and (brace_depth, paren_depth, bracket_depth) == pending[1:]:
                in_cfg_block = True
                cfg_start = pending[0]
                cfg_depth = 1
                pending = None
            brace_depth += 1
        elif ch == "}":
            brace_depth = max(0, brace_depth - 1)
            if in_cfg_block:
                cfg_depth -= 1
                if cfg_depth == 0:
                    cfg_lines.update(range(cfg_start, lineno + 1))
                    in_cfg_block = False
            elif pending is not None and brace_depth < pending[1]:
                pending = None
        elif ch in (",", ";", "=") and pending is not None and not in_cfg_block:
            if (brace_depth, paren_depth, bracket_depth) == pending[1:]:
                pending = None

        i += 1

    return cfg_lines


def is_pem_parser_boundary(
    file_lines: list[str] | None,
    idx0: int,
    rel_path: str,
    rule_id: str,
) -> bool:
    if rule_id != "SECRET_PRIVATE_KEY_LITERAL" or not rel_path.endswith(".rs"):
        return False
    if file_lines is None or idx0 < 0 or idx0 >= len(file_lines):
        return False
    s = file_lines[idx0].strip()
    if PEM_CONTAINS_MARKER_RE.fullmatch(s):
        return True
    if PEM_BEGIN_ARG_RE.fullmatch(s):
        lookback = "\n".join(file_lines[max(0, idx0 - 3) : idx0 + 1])
        has_extract = "extract_pem_body(" in lookback
        has_end = (idx0 + 1 < len(file_lines)) and bool(PEM_END_ARG_RE.fullmatch(file_lines[idx0 + 1].strip()))
        return has_extract and has_end
    return False


def is_legacy_allowlisted(
    rel_path: str,
    rule_id: str,
    line_num: int,
    cfg_test_lines: set[int] | None,
    mode: str,
) -> bool:
    if mode != SCAN_MODE_ALL:
        return False
    if rel_path in LEGACY_TEST_ALLOWLIST:
        return rule_id in LEGACY_TEST_ALLOWLIST[rel_path]
    if rel_path in LEGACY_CFG_TEST_ALLOWLIST:
        if cfg_test_lines is None or line_num not in cfg_test_lines:
            return False
        return rule_id in LEGACY_CFG_TEST_ALLOWLIST[rel_path]
    return False


def is_test_context(rel_path: str, line_num: int, cfg_test_lines: set[int] | None) -> bool:
    if TEST_FILE_RE.search(rel_path):
        return True
    if rel_path.endswith(".rs") and cfg_test_lines is not None:
        return line_num in cfg_test_lines
    return False


def active_rules_for(rel_path: str) -> list[SecretRule]:
    p = Path(rel_path)
    ext = p.suffix.lower()
    fn = p.name.lower()
    is_unquoted = (ext in UNQUOTED_EXTENSIONS) or (fn in UNQUOTED_FILENAMES)
    return [r for r in RULES if (not r.only_unquoted_files) or is_unquoted]


def scan_line(
    *,
    rel_path: str,
    line_num: int,
    line: str,
    file_lines: list[str] | None,
    idx0: int,
    cfg_test_lines: set[int] | None,
    mode: str,
    rules: list[SecretRule],
) -> Finding | None:
    if not line.strip():
        return None
    if ALLOW_SYNTHETIC_MARKER in line and is_test_context(rel_path, line_num, cfg_test_lines):
        return None

    for rule in rules:
        for m in rule.regex.finditer(line):
            if rule.only_unquoted_files and m.start() >= 2 and line[m.start() - 2 : m.start()] == "${":
                if ":?" in line[m.start() : m.start("secret") + 1]:
                    continue
            if rule.rule_id not in HIGH_CONFIDENCE_RULES and rule.check_placeholder_on_capture:
                secret_val = m.group("secret")
                if secret_val and PLACEHOLDER_VALUE_RE.search(secret_val):
                    continue
            if is_pem_parser_boundary(file_lines, idx0, rel_path, rule.rule_id):
                continue
            if is_legacy_allowlisted(rel_path, rule.rule_id, line_num, cfg_test_lines, mode):
                continue
            return Finding(rule.rule_id, rel_path, line_num, rule.remediation)
    return None


def read_context_lines(
    repo_root: Path,
    source_kind: str,
    source_ref: str,
    rel_path: str,
) -> list[str] | None:
    """Read Rust context lines from exact target source (never disk for index/commit modes)."""
    if source_kind == "staged":
        proc = run_git(repo_root, ["show", f":0:{rel_path}"], check=False)
        if proc.returncode != 0:
            return None
        return split_lines_exact(proc.stdout.decode("utf-8", errors="replace"))
    if source_kind == "commit":
        proc = run_git(repo_root, ["show", f"{source_ref}:{rel_path}"], check=False)
        if proc.returncode != 0:
            return None
        return split_lines_exact(proc.stdout.decode("utf-8", errors="replace"))
    if source_kind == "worktree":
        fs_path = repo_root / rel_path
        if not fs_path.is_file():
            return None
        return split_lines_exact(fs_path.read_text(encoding="utf-8", errors="replace"))
    raise ScannerError(f"invalid context source_kind: {source_kind}")


def check_name_status_blocked(ns_bytes: bytes) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    tokens = [t.decode("utf-8", errors="replace") for t in ns_bytes.split(b"\0") if t]
    ti = 0
    while ti < len(tokens):
        status = tokens[ti]
        if status.startswith(("R", "C")):
            if ti + 2 >= len(tokens):
                raise ScannerError("malformed git --name-status -z rename/copy record")
            dest_path = norm_rel(tokens[ti + 2])
            ti += 3
        else:
            if ti + 1 >= len(tokens):
                raise ScannerError("malformed git --name-status -z path record")
            dest_path = norm_rel(tokens[ti + 1])
            ti += 2
        if EXCLUDED_PATH_RE.search(dest_path):
            continue
        if BLOCKED_FILENAME_RE.search(dest_path) and dest_path not in seen:
            seen.add(dest_path)
            findings.append(
                Finding(
                    "SECRET_LEAK_BLOCKED_FILE",
                    dest_path,
                    1,
                    "Do not commit credential/key files; keep outside git and use .env.example / *.tfvars.example.",
                )
            )
    return findings


def scan_diff_patch(
    *,
    repo_root: Path,
    diff_text: str,
    source_kind: str,
    source_ref: str,
    mode: str,
) -> list[Finding]:
    findings: list[Finding] = []
    if not diff_text.strip():
        return findings

    rust_context_cache: dict[str, tuple[list[str] | None, set[int] | None]] = {}

    def get_rust_context(rel_path: str) -> tuple[list[str] | None, set[int] | None]:
        if rel_path not in rust_context_cache:
            flines = read_context_lines(repo_root, source_kind, source_ref, rel_path)
            cfg = rust_cfg_test_lines(flines) if flines is not None else None
            rust_context_cache[rel_path] = (flines, cfg)
        return rust_context_cache[rel_path]

    curr_file: str | None = None
    is_deleted = False
    guarded = False
    rules_cache: list[SecretRule] = []
    in_hunk = False
    hunk_old_rem = 0
    hunk_new_rem = 0
    new_line_no = 0

    for raw in split_lines_exact(diff_text):
        if in_hunk:
            if raw.startswith("+") and hunk_new_rem > 0:
                if curr_file and not is_deleted and guarded:
                    flines: list[str] | None = None
                    cfg_lines: set[int] | None = None
                    if curr_file.endswith(".rs"):
                        flines, cfg_lines = get_rust_context(curr_file)
                    hit = scan_line(
                        rel_path=curr_file,
                        line_num=new_line_no,
                        line=raw[1:],
                        file_lines=flines,
                        idx0=new_line_no - 1,
                        cfg_test_lines=cfg_lines,
                        mode=mode,
                        rules=rules_cache,
                    )
                    if hit is not None:
                        findings.append(hit)
                new_line_no += 1
                hunk_new_rem -= 1
                if hunk_old_rem <= 0 and hunk_new_rem <= 0:
                    in_hunk = False
                continue
            if raw.startswith("-") and hunk_old_rem > 0:
                hunk_old_rem -= 1
                if hunk_old_rem <= 0 and hunk_new_rem <= 0:
                    in_hunk = False
                continue
            if raw.startswith(" "):
                if hunk_old_rem > 0:
                    hunk_old_rem -= 1
                if hunk_new_rem > 0:
                    hunk_new_rem -= 1
                    new_line_no += 1
                if hunk_old_rem <= 0 and hunk_new_rem <= 0:
                    in_hunk = False
                continue
            if raw == r"\ No newline at end of file":
                continue
            in_hunk = False

        if raw.startswith("diff --git "):
            curr_file = None
            is_deleted = False
            guarded = False
            rules_cache = []
            new_line_no = 0
            in_hunk = False
            m_dg = re.match(r'^diff --git (?:"a/(?:[^"\\]|\\.)+"|a/\S+) (?:"(b/(?:[^"\\]|\\.)+)"|(b/.+))$', raw)
            if m_dg:
                tok = m_dg.group(1) or m_dg.group(2)
                if m_dg.group(1):
                    tok = f'"{tok}"'
                curr_file = unquote_git_path(tok)
        elif raw.startswith("deleted file mode ") or raw == "+++ /dev/null":
            is_deleted = True
        elif raw.startswith("+++ "):
            curr_file = unquote_git_path(raw[4:])
            is_deleted = False
            guarded = (not EXCLUDED_PATH_RE.search(curr_file)) and is_guarded_file(curr_file)
            rules_cache = active_rules_for(curr_file) if guarded else []
        elif raw.startswith("@@ "):
            m_h = HUNK_HEADER_RE.match(raw)
            if m_h:
                hunk_old_rem = int(m_h.group(2)) if m_h.group(2) is not None else 1
                new_line_no = int(m_h.group(3))
                hunk_new_rem = int(m_h.group(4)) if m_h.group(4) is not None else 1
                in_hunk = (hunk_old_rem > 0) or (hunk_new_rem > 0)

    return findings


def scan_working_diff(repo_root: Path, diff_args: list[str], source_kind: str, mode: str) -> list[Finding]:
    ns_proc = run_git(repo_root, ["diff", *diff_args, "--name-status", "-z", "--diff-filter=ACMRT"])
    findings = check_name_status_blocked(ns_proc.stdout)
    diff_proc = run_git(repo_root, ["diff", *diff_args, "--unified=0", "--no-color"])
    diff_text = diff_proc.stdout.decode("utf-8", errors="replace")
    findings.extend(
        scan_diff_patch(
            repo_root=repo_root,
            diff_text=diff_text,
            source_kind=source_kind,
            source_ref="",
            mode=mode,
        )
    )
    return findings


def scan_commit(repo_root: Path, commit_sha: str, mode: str) -> list[Finding]:
    ns_proc = run_git(
        repo_root,
        ["diff-tree", "--root", "-r", "--no-commit-id", "--name-status", "-z", "--diff-filter=ACMRT", commit_sha],
    )
    findings = check_name_status_blocked(ns_proc.stdout)
    diff_proc = run_git(
        repo_root,
        ["diff-tree", "--root", "-p", "-U0", "--no-commit-id", commit_sha],
    )
    diff_text = diff_proc.stdout.decode("utf-8", errors="replace")
    findings.extend(
        scan_diff_patch(
            repo_root=repo_root,
            diff_text=diff_text,
            source_kind="commit",
            source_ref=commit_sha,
            mode=mode,
        )
    )
    return findings


def rev_list_commits(repo_root: Path, rev_args: list[str]) -> list[str]:
    proc = run_git(repo_root, ["rev-list", "--reverse", *rev_args])
    return [line.strip() for line in proc.stdout.decode("utf-8", errors="replace").splitlines() if line.strip()]


def has_any_remote_refs(repo_root: Path) -> bool:
    proc = run_git(repo_root, ["for-each-ref", "--count=1", "--format=%(refname)", "refs/remotes"])
    return bool(proc.stdout.decode("utf-8", errors="replace").strip())


def resolve_push_commits(repo_root: Path, target_ref: str | None) -> list[str]:
    if target_ref:
        ref = target_ref.replace("\r", "").strip()
        run_git(repo_root, ["rev-parse", "--verify", f"{ref}^{{commit}}"])
        if has_any_remote_refs(repo_root):
            return rev_list_commits(repo_root, [ref, "--not", "--remotes"])
        return rev_list_commits(repo_root, [ref])

    head_chk = run_git(repo_root, ["rev-parse", "--verify", "HEAD"], check=False)
    if head_chk.returncode != 0:
        return []

    up_proc = run_git(repo_root, ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"], check=False)
    upstream = up_proc.stdout.decode("utf-8", errors="replace").strip()
    if up_proc.returncode == 0 and upstream:
        return rev_list_commits(repo_root, [f"{upstream}..HEAD"])

    for base_ref in ("refs/remotes/origin/main", "refs/remotes/origin/master"):
        ref_chk = run_git(repo_root, ["rev-parse", "--verify", base_ref], check=False)
        if ref_chk.returncode == 0:
            return rev_list_commits(repo_root, [f"{base_ref}..HEAD"])

    if has_any_remote_refs(repo_root):
        return rev_list_commits(repo_root, ["HEAD", "--not", "--remotes"])
    return rev_list_commits(repo_root, ["HEAD"])


def resolve_range_commits(repo_root: Path, raw_spec: str) -> list[str]:
    spec = raw_spec.replace("\r", "").strip()
    if not spec:
        raise ScannerError("empty --range specification")
    if "..." in spec:
        left, right = spec.split("...", 1)
        left = left or "HEAD"
        right = right or "HEAD"
        run_git(repo_root, ["rev-parse", "--verify", f"{left}^{{commit}}"])
        run_git(repo_root, ["rev-parse", "--verify", f"{right}^{{commit}}"])
        return rev_list_commits(repo_root, [right, "--not", left])
    if ".." in spec:
        left, right = spec.split("..", 1)
        left = left or "HEAD"
        right = right or "HEAD"
        return rev_list_commits(repo_root, [f"{left}..{right}"])
    sha = run_git(repo_root, ["rev-parse", "--verify", f"{spec}^{{commit}}"]).stdout.decode("utf-8", errors="replace").strip()
    return [sha]


def scan_all_tracked(repo_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    ls_proc = run_git(repo_root, ["ls-files", "-z"])
    paths = [norm_rel(t.decode("utf-8", errors="replace")) for t in ls_proc.stdout.split(b"\0") if t]

    for rel_path in sorted(paths):
        if EXCLUDED_PATH_RE.search(rel_path):
            continue
        if BLOCKED_FILENAME_RE.search(rel_path):
            findings.append(
                Finding(
                    "SECRET_LEAK_BLOCKED_FILE",
                    rel_path,
                    1,
                    "Do not track credential/key files in git; use .env.example / *.tfvars.example.",
                )
            )
            continue
        if not is_guarded_file(rel_path):
            continue
        full_path = repo_root / rel_path
        if not full_path.is_file():
            continue
        raw_bytes = full_path.read_bytes()
        if b"\0" in raw_bytes:
            continue
        file_lines = split_lines_exact(raw_bytes.decode("utf-8", errors="replace"))
        cfg_lines = rust_cfg_test_lines(file_lines) if rel_path.endswith(".rs") else None
        rules = active_rules_for(rel_path)

        for idx0, line in enumerate(file_lines):
            hit = scan_line(
                rel_path=rel_path,
                line_num=idx0 + 1,
                line=line,
                file_lines=file_lines,
                idx0=idx0,
                cfg_test_lines=cfg_lines,
                mode=SCAN_MODE_ALL,
                rules=rules,
            )
            if hit is not None:
                findings.append(hit)

    return findings


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(description="Portable zero-dependency secret scanner.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--staged", action="store_true", help="Scan staged git diff.")
    group.add_argument("--head", action="store_true", help="Scan HEAD vs working tree + index (git commit -a).")
    group.add_argument("--push", action="store_true", help="Scan unpushed commits against upstream or base branch.")
    group.add_argument("--range", metavar="SPEC", help="Scan explicit git commit range (A..B or A...B).")
    group.add_argument("--all", action="store_true", help="Scan all tracked repository files.")
    parser.add_argument("--target-ref", help="Target commit/ref for --push on brand-new remote branches.")
    parser.add_argument("--repo-root", help="Optional repository path override.")
    args = parser.parse_args(argv)

    if args.target_ref and not args.push:
        parser.error("--target-ref may only be used with --push")

    try:
        repo_root = resolve_repo_root(args.repo_root)
        if args.staged:
            findings = scan_working_diff(repo_root, ["--cached"], "staged", SCAN_MODE_STAGED)
        elif args.head:
            run_git(repo_root, ["rev-parse", "--verify", "HEAD"])
            findings = scan_working_diff(repo_root, ["HEAD"], "worktree", SCAN_MODE_HEAD)
        elif args.push:
            findings = []
            for sha in resolve_push_commits(repo_root, args.target_ref):
                findings.extend(scan_commit(repo_root, sha, SCAN_MODE_PUSH))
        elif args.range:
            findings = []
            for sha in resolve_range_commits(repo_root, args.range):
                findings.extend(scan_commit(repo_root, sha, SCAN_MODE_RANGE))
        else:
            findings = scan_all_tracked(repo_root)
    except ScannerError as exc:
        print(f"[SECRET_SCAN_ERROR] {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"[SECRET_SCAN_ERROR] unexpected failure: {exc}", file=sys.stderr)
        return 2

    if findings:
        for f in findings:
            print(f"[SECRET_SCAN_BLOCK] {f.rule_id} {f.path}:{f.line} — {f.remediation}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
