#!/usr/bin/env python3
"""Zero-dependency diff-only hardcode guard for git hooks, PreToolUse, and CI."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
import re
import subprocess
import sys

GIT_TIMEOUT_SECS = 30
ALLOW_MARKER_RE = re.compile(r"hardcode-allow:\s*\S.{11,}")

TEST_FILE_RE = re.compile(
    r"(?i)^(?:crates/[^/]+/tests/|frontend-vue/src/(?:.*/)?__tests__/)|(?:\.spec\.|\.test\.|_test\.)"
)
CONFIG_PATH_RE = re.compile(r"(?i)(?:^|/)(?:config|settings|env)(?:/|\.)")
CONSTANTS_PATH_RE = re.compile(r"(?i)(?:^|/)(?:config|constants|defaults|settings)(?:/|\.)")
IP_EXEMPT_PATH_RE = re.compile(
    r"(?i)(?:(?:^|/)(?:config|settings|env)(?:/|\.)|(?:ssrf|cidr|net_?guard|ip_?filter))"
)
UI_TOKEN_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:tokens|theme|variables)\.(?:css|scss)$|tailwind\.config\."
)

CFG_TEST_ATTR_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

CODE_EXTENSIONS = frozenset(
    {
        ".rs", ".go", ".py", ".ts", ".tsx", ".js", ".jsx",
        ".mjs", ".cjs", ".java", ".kt", ".cs",
    }
)
CODE_AND_TEMPLATE_EXTENSIONS = CODE_EXTENSIONS | frozenset({".vue", ".svelte"})
UI_STYLE_EXTENSIONS = frozenset({".vue", ".css", ".scss", ".svelte"})
GUARDED_EXTENSIONS = CODE_AND_TEMPLATE_EXTENSIONS | UI_STYLE_EXTENSIONS
RUST_ONLY_EXTENSIONS = frozenset({".rs"})


@dataclass(frozen=True)
class HardcodeRule:
    rule_id: str
    applies_to_extensions: frozenset[str]
    exempt_path_re: re.Pattern[str] | None
    allow_escape: bool
    regex: re.Pattern[str]
    remediation: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    path: str
    line: int
    remediation: str


RULES: tuple[HardcodeRule, ...] = (
    HardcodeRule(
        "HARDCODE_SCATTERED_ENV_READ",
        CODE_EXTENSIONS,
        CONFIG_PATH_RE,
        False,
        re.compile(
            r"(?:\b(?:std::env::"
            + r"var(?:_os)?|env::"
            + r"var(?:_os)?|os\."
            + r"Getenv|os\."
            + r"LookupEnv|os\."
            + r"getenv|System\."
            + r"getenv|Environment\."
            + r"GetEnvironmentVariable)\b|\bprocess\.env\."
            + r"[A-Za-z_][A-Za-z0-9_]*\b|\bos\."
            + r"environ(?:\[|\.get\())"
        ),
        "Move env reads into a typed config/ module (e.g. AppConfig/AgentConfig) with fail-fast startup validation.",
    ),
    HardcodeRule(
        "HARDCODE_PROD_URL_OR_ENDPOINT",
        CODE_AND_TEMPLATE_EXTENSIONS,
        CONFIG_PATH_RE,
        True,
        re.compile(
            r"""["'`](?:https?|wss?)://(?!(?:www\.w3\.org|json-schema\.org|schemas\.xmlsoap\.org|schema\.org|example\.com|example\.org)(?:/|["'`]|$))[a-zA-Z0-9._-]+(?::\d+)?(?:/[^"'`\s]*)?["'`]"""
        ),
        "Externalize endpoints to .env via config/ (or add '// hardcode-allow: <reason>' >=12 chars for fixed spec URIs).",
    ),
    HardcodeRule(
        "HARDCODE_PROD_IP_LITERAL",
        CODE_AND_TEMPLATE_EXTENSIONS,
        IP_EXEMPT_PATH_RE,
        True,
        re.compile(
            r"""["'`](?:(?:127\.0\.0\.1|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d+)?|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+)["'`]"""
        ),
        "Externalize host/bind IP literals to .env via config/ (exempt in ssrf/cidr/net_guard/ip_filter).",
    ),
    HardcodeRule(
        "HARDCODE_LITERAL_UUID",
        CODE_AND_TEMPLATE_EXTENSIONS,
        None,
        False,
        re.compile(
            r"""["'`][0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}["'`]"""
        ),
        "Hardcoded UUID literal in production code is forbidden (LES-007); derive IDs from auth context, DB, or config.",
    ),
    HardcodeRule(
        "HARDCODE_MAGIC_DURATION_OR_TIMEOUT",
        CODE_AND_TEMPLATE_EXTENSIONS,
        CONSTANTS_PATH_RE,
        True,
        re.compile(
            r"(?:Duration::from_(?:secs|millis|mins)\(\s*(?!0\b|1\b)\d+(?:_\d+)*\s*\)|"
            r"time\.(?:Sleep|After|NewTimer|NewTicker)\(\s*(?!0\b|1\b)\d+(?:_\d+)*\s*\*\s*time\.|"
            r"(?:setTimeout|setInterval)\([^,\r\n]+,\s*(?!0\b)\d{3,}\s*\)|"
            r"asyncio\.sleep\(\s*(?!0\b|1\b)\d+(?:_\d+)*\s*\)|"
            r"Thread\.sleep\(\s*(?!0\b)\d{3,}\s*\))"
        ),
        "Externalize magic durations/timeouts to .env via config/ or named Tier-1 constants in constants/config.",
    ),
    HardcodeRule(
        "HARDCODE_STRINGLY_TYPED_DISCRIMINATOR",
        CODE_AND_TEMPLATE_EXTENSIONS,
        None,
        True,
        re.compile(
            r"""\b(?:status|state|role|kind|severity|phase|mode|action|event_type|provider|tier|env|environment|connection_mode|approval_status|backup_status|node_status|driver|plan)\s*(?:===?|!==?)\s*["'][a-z][a-z0-9_.:-]{1,}["']"""
        ),
        "Model domain states/roles/kinds as a typed enum (Rust enum / TS as const) instead of stringly-typed == comparisons.",
    ),
    HardcodeRule(
        "HARDCODE_RAW_COLOR_IN_UI",
        UI_STYLE_EXTENSIONS,
        UI_TOKEN_PATH_RE,
        True,
        re.compile(
            r"(?<![A-Za-z0-9_&#])#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})(?![0-9a-fA-F_-])|"
            r"rgba\(\s*15\s*,\s*23\s*,\s*42\s*,"
        ),
        "Reference semantic CSS design tokens from tokens.css (var(--...)) instead of raw hex or slate rgba values.",
    ),
    HardcodeRule(
        "HARDCODE_ORPHANED_DEFAULT_CONFIG",
        RUST_ONLY_EXTENSIONS,
        None,
        False,
        re.compile(r"\b(?:AppConfig|AgentConfig|MigratorCliConfig)::default\(\)"),
        "Orphaned AppConfig/AgentConfig/MigratorCliConfig::default() wiring is forbidden (LES-007); thread validated config from startup.",
    ),
)


class GuardError(RuntimeError):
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
    if TEST_FILE_RE.search(rel_path):
        return False
    return Path(rel_path).suffix.lower() in GUARDED_EXTENSIONS


def active_rules_for(rel_path: str) -> list[HardcodeRule]:
    if TEST_FILE_RE.search(rel_path):
        return []
    ext = Path(rel_path).suffix.lower()
    if ext not in GUARDED_EXTENSIONS:
        return []
    return [
        rule
        for rule in RULES
        if ext in rule.applies_to_extensions
        and (rule.exempt_path_re is None or not rule.exempt_path_re.search(rel_path))
    ]


def run_git(
    repo_root: Path,
    args: list[str],
    *,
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
            capture_output=True,
            timeout=GIT_TIMEOUT_SECS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GuardError(f"git command failed ({' '.join(args)}): {exc}") from exc
    if check and proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise GuardError(f"git {' '.join(args)} failed (exit {proc.returncode}): {err}")
    return proc


def resolve_repo_root(explicit_root: str | None) -> Path:
    base = Path(explicit_root).resolve() if explicit_root else Path.cwd()
    proc = run_git(base, ["rev-parse", "--show-toplevel"])
    top = proc.stdout.decode("utf-8", errors="replace").strip()
    if not top:
        raise GuardError("unable to determine git repository root")
    return Path(top).resolve()


def _rust_raw_string_start(line: str, i: int) -> tuple[int, int] | None:
    n = len(line)
    if i > 0 and (line[i - 1].isalnum() or line[i - 1] == "_"):
        return None
    p = i
    if p + 1 < n and line[p] in ("b", "c") and line[p + 1] == "r":
        p += 1
    if p >= n or line[p] != "r":
        return None
    p += 1
    hashes = 0
    while p < n and line[p] == "#":
        hashes += 1
        p += 1
    if p < n and line[p] == '"':
        return (p, hashes)
    return None


def _rust_char_literal_end(line: str, i: int) -> int:
    n = len(line)
    if i + 1 < n and line[i + 1] == "\\":
        if i + 3 < n and line[i + 3] == "'" and line[i + 2] not in ("x", "u"):
            return i + 3
        if i + 5 < n and line[i + 2] == "x" and line[i + 5] == "'":
            if all(c in "0123456789abcdefABCDEF" for c in line[i + 3 : i + 5]):
                return i + 5
        if i + 4 < n and line[i + 2] == "u" and line[i + 3] == "{":
            close_brace = line.find("}", i + 4)
            if close_brace > i + 4 and (close_brace - i) <= 11 and close_brace + 1 < n and line[close_brace + 1] == "'":
                hex_part = line[i + 4 : close_brace]
                if 1 <= len(hex_part) <= 6 and all(c in "0123456789abcdefABCDEF_" for c in hex_part):
                    return close_brace + 1
        if i + 3 < n and line[i + 2] in ("'", '"', "\\", "n", "r", "t", "0") and line[i + 3] == "'":
            return i + 3
        return -1
    if i + 2 < n and line[i + 1] not in ("'", "\\") and line[i + 2] == "'":
        return i + 2
    return -1


def rust_cfg_test_lines(lines: list[str]) -> set[int]:
    """Return 1-based line numbers enclosed within brace-balanced #[cfg(test)] items."""
    brace_depth = 0
    paren_depth = 0
    bracket_depth = 0
    block_comment_depth = 0
    in_string = False
    string_escape = False
    in_raw_string = False
    raw_hashes = 0
    pending: tuple[int, int, int] | None = None
    in_cfg_block = False
    cfg_brace_depth = 0
    cfg_lines: set[int] = set()

    for ln, line in enumerate(lines, start=1):
        code_buf: list[str] = []
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if block_comment_depth > 0:
                if line.startswith("/*", i):
                    block_comment_depth += 1
                    i += 2
                    continue
                if line.startswith("*/", i):
                    block_comment_depth -= 1
                    code_buf.append(" ")
                    i += 2
                    continue
                i += 1
                continue
            if in_raw_string:
                if ch == '"' and i + raw_hashes < n and line[i + 1 : i + 1 + raw_hashes] == "#" * raw_hashes:
                    in_raw_string = False
                    i += 1 + raw_hashes
                    continue
                i += 1
                continue
            if in_string:
                if string_escape:
                    string_escape = False
                    i += 1
                    continue
                if ch == "\\":
                    string_escape = True
                    i += 1
                    continue
                if ch == '"':
                    in_string = False
                i += 1
                continue
            if line.startswith("//", i):
                break
            if line.startswith("/*", i):
                block_comment_depth = 1
                code_buf.append(" ")
                i += 2
                continue
            raw_info = _rust_raw_string_start(line, i)
            if raw_info is not None:
                quote_idx, raw_hashes = raw_info
                in_raw_string = True
                code_buf.append(" ")
                i = quote_idx + 1
                continue
            if i + 1 < n and ch in ("b", "c") and line[i + 1] == '"' and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")):
                in_string = True
                string_escape = False
                code_buf.append(" ")
                i += 2
                continue
            if ch == '"':
                in_string = True
                string_escape = False
                code_buf.append(" ")
                i += 1
                continue
            if ch == "'":
                c_end = _rust_char_literal_end(line, i)
                if c_end >= 0:
                    code_buf.append(" ")
                    i = c_end + 1
                    continue
            code_buf.append(ch)
            i += 1
        string_escape = False

        code_line = "".join(code_buf)
        c_len = len(code_line)
        saw_test_state = in_cfg_block or (pending is not None)
        saw_non_test_code = False
        j = 0
        while j < c_len:
            c = code_line[j]
            if c.isspace():
                j += 1
                continue
            if c == "#" and not in_cfg_block:
                m = CFG_TEST_ATTR_RE.match(code_line, j)
                if m:
                    pending = (brace_depth, paren_depth, bracket_depth)
                    saw_test_state = True
                    j = m.end()
                    continue
            if c == "{":
                if not in_cfg_block and pending is not None:
                    in_cfg_block = True
                    cfg_brace_depth = brace_depth
                    pending = None
                    saw_test_state = True
                elif not in_cfg_block:
                    saw_non_test_code = True
                brace_depth += 1
            elif c == "}":
                brace_depth = max(0, brace_depth - 1)
                if in_cfg_block and brace_depth == cfg_brace_depth:
                    in_cfg_block = False
                elif not in_cfg_block:
                    if pending is not None and brace_depth < pending[0]:
                        pending = None
                    else:
                        saw_non_test_code = True
            elif c == "(":
                if not in_cfg_block and pending is None:
                    saw_non_test_code = True
                paren_depth += 1
            elif c == ")":
                paren_depth = max(0, paren_depth - 1)
                if not in_cfg_block:
                    if pending is not None and paren_depth < pending[1]:
                        pending = None
                    elif pending is None:
                        saw_non_test_code = True
            elif c == "[":
                if not in_cfg_block and pending is None:
                    saw_non_test_code = True
                bracket_depth += 1
            elif c == "]":
                bracket_depth = max(0, bracket_depth - 1)
                if not in_cfg_block:
                    if pending is not None and bracket_depth < pending[2]:
                        pending = None
                    elif pending is None:
                        saw_non_test_code = True
            else:
                if not in_cfg_block:
                    if pending is not None and c in (",", ";", "=") and (brace_depth, paren_depth, bracket_depth) == pending:
                        pending = None
                    elif pending is None:
                        saw_non_test_code = True
            j += 1

        if saw_test_state and not saw_non_test_code:
            cfg_lines.add(ln)

    return cfg_lines


def strip_comments_per_line(lines: list[str], ext: str) -> list[str]:
    """Strip comments while preserving string literals, raw strings, char literals, and backticks."""
    if not lines:
        return []
    ext_l = ext.lower()
    is_rust = ext_l == ".rs"
    allow_slash_slash = ext_l in {
        ".rs", ".go", ".ts", ".tsx", ".js", ".jsx",
        ".mjs", ".cjs", ".vue", ".svelte", ".java", ".kt", ".cs", ".scss",
    }
    allow_c_block = ext_l in {
        ".rs", ".go", ".ts", ".tsx", ".js", ".jsx",
        ".mjs", ".cjs", ".vue", ".svelte", ".java", ".kt", ".cs", ".css", ".scss",
    }
    allow_html_block = ext_l in {".vue", ".svelte"}
    allow_hash = ext_l == ".py"
    allow_dash_dash = ext_l == ".sql"
    allow_backtick = ext_l in {".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte"}
    allow_char_literal = ext_l in {".rs", ".go", ".java", ".kt", ".cs"}
    allow_single_quote_str = (not is_rust) and (
        ext_l in {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".css", ".scss", ".sql"}
    )

    c_block_depth = 0
    in_html_block = False
    in_double = False
    dbl_escape = False
    in_single = False
    sgl_escape = False
    in_backtick = False
    bt_escape = False
    in_raw_rust = False
    raw_rust_hashes = 0
    out: list[str] = []

    for line in lines:
        buf: list[str] = []
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if c_block_depth > 0:
                if is_rust and line.startswith("/*", i):
                    c_block_depth += 1
                    i += 2
                    continue
                if line.startswith("*/", i):
                    c_block_depth -= 1
                    buf.append(" ")
                    i += 2
                    continue
                i += 1
                continue
            if in_html_block:
                if line.startswith("-->", i):
                    in_html_block = False
                    buf.append(" ")
                    i += 3
                    continue
                i += 1
                continue
            if in_raw_rust:
                buf.append(ch)
                if ch == '"' and i + raw_rust_hashes < n and line[i + 1 : i + 1 + raw_rust_hashes] == "#" * raw_rust_hashes:
                    buf.append("#" * raw_rust_hashes)
                    in_raw_rust = False
                    i += 1 + raw_rust_hashes
                    continue
                i += 1
                continue
            if in_double:
                buf.append(ch)
                if dbl_escape:
                    dbl_escape = False
                    i += 1
                    continue
                if ch == "\\" and ext_l != ".sql":
                    dbl_escape = True
                    i += 1
                    continue
                if ch == '"':
                    in_double = False
                i += 1
                continue
            if in_single:
                buf.append(ch)
                if sgl_escape:
                    sgl_escape = False
                    i += 1
                    continue
                if ch == "\\" and ext_l != ".sql":
                    sgl_escape = True
                    i += 1
                    continue
                if ch == "'":
                    in_single = False
                i += 1
                continue
            if in_backtick:
                buf.append(ch)
                if bt_escape:
                    bt_escape = False
                    i += 1
                    continue
                if ch == "\\" and ext_l != ".go":
                    bt_escape = True
                    i += 1
                    continue
                if ch == "`":
                    in_backtick = False
                i += 1
                continue

            if allow_html_block and line.startswith("<!--", i):
                in_html_block = True
                buf.append(" ")
                i += 4
                continue
            if allow_slash_slash and line.startswith("//", i):
                break
            if allow_c_block and line.startswith("/*", i):
                c_block_depth = 1
                buf.append(" ")
                i += 2
                continue
            if allow_hash and ch == "#":
                break
            if allow_dash_dash and line.startswith("--", i):
                break

            if is_rust:
                raw_info = _rust_raw_string_start(line, i)
                if raw_info is not None:
                    q_idx, raw_rust_hashes = raw_info
                    buf.append(line[i : q_idx + 1])
                    in_raw_rust = True
                    i = q_idx + 1
                    continue
            if ch == '"':
                in_double = True
                dbl_escape = False
                buf.append(ch)
                i += 1
                continue
            if allow_backtick and ch == "`":
                in_backtick = True
                bt_escape = False
                buf.append(ch)
                i += 1
                continue
            if ch == "'":
                if allow_char_literal:
                    c_end = _rust_char_literal_end(line, i)
                    if c_end >= 0:
                        buf.append(line[i : c_end + 1])
                        i = c_end + 1
                        continue
                if allow_single_quote_str:
                    in_single = True
                    sgl_escape = False
                    buf.append(ch)
                    i += 1
                    continue
            buf.append(ch)
            i += 1

        dbl_escape = False
        sgl_escape = False
        bt_escape = False
        if not is_rust:
            in_double = False
            in_single = False
        out.append("".join(buf))

    return out


def read_context_lines(
    repo_root: Path,
    source_kind: str,
    source_ref: str,
    rel_path: str,
) -> list[str] | None:
    """Read full file context lines from exact target source (never disk for index/commit modes)."""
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
    raise GuardError(f"invalid context source_kind: {source_kind}")


def scan_line(
    *,
    rel_path: str,
    line_num: int,
    raw_line: str,
    stripped_lines: list[str] | None,
    cfg_test_lines: set[int] | None,
    rules: list[HardcodeRule],
) -> Finding | None:
    if not raw_line.strip() or not rules:
        return None
    ext = Path(rel_path).suffix.lower()
    if ext == ".rs" and cfg_test_lines is not None and line_num in cfg_test_lines:
        return None

    if stripped_lines is not None and 1 <= line_num <= len(stripped_lines):
        code_line = stripped_lines[line_num - 1]
    else:
        code_line = strip_comments_per_line([raw_line], ext)[0]
    if not code_line.strip():
        return None

    has_allow = bool(ALLOW_MARKER_RE.search(raw_line.rstrip()))
    for rule in rules:
        if rule.regex.search(code_line):
            if rule.allow_escape and has_allow:
                continue
            return Finding(rule.rule_id, rel_path, line_num, rule.remediation)
    return None


def scan_diff_patch(
    *,
    repo_root: Path,
    diff_text: str,
    source_kind: str,
    source_ref: str,
) -> list[Finding]:
    findings: list[Finding] = []
    if not diff_text.strip():
        return findings

    file_context_cache: dict[str, tuple[set[int] | None, list[str] | None]] = {}

    def get_file_context(rel_path: str) -> tuple[set[int] | None, list[str] | None]:
        if rel_path not in file_context_cache:
            flines = read_context_lines(repo_root, source_kind, source_ref, rel_path)
            if flines is None:
                file_context_cache[rel_path] = (None, None)
            else:
                ext = Path(rel_path).suffix.lower()
                cfg = rust_cfg_test_lines(flines) if ext == ".rs" else None
                stripped = strip_comments_per_line(flines, ext)
                file_context_cache[rel_path] = (cfg, stripped)
        return file_context_cache[rel_path]

    curr_file: str | None = None
    is_deleted = False
    guarded = False
    rules_cache: list[HardcodeRule] = []
    in_hunk = False
    hunk_old_rem = 0
    hunk_new_rem = 0
    new_line_no = 0

    for raw in split_lines_exact(diff_text):
        if in_hunk:
            if raw.startswith("+") and hunk_new_rem > 0:
                if curr_file and not is_deleted and guarded and rules_cache:
                    cfg_lines, stripped_lines = get_file_context(curr_file)
                    hit = scan_line(
                        rel_path=curr_file,
                        line_num=new_line_no,
                        raw_line=raw[1:],
                        stripped_lines=stripped_lines,
                        cfg_test_lines=cfg_lines,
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
            guarded = is_guarded_file(curr_file)
            rules_cache = active_rules_for(curr_file) if guarded else []
        elif raw.startswith("@@ "):
            m_h = HUNK_HEADER_RE.match(raw)
            if m_h:
                hunk_old_rem = int(m_h.group(2)) if m_h.group(2) is not None else 1
                new_line_no = int(m_h.group(3))
                hunk_new_rem = int(m_h.group(4)) if m_h.group(4) is not None else 1
                in_hunk = (hunk_old_rem > 0) or (hunk_new_rem > 0)

    return findings


def scan_working_diff(repo_root: Path, diff_args: list[str], source_kind: str) -> list[Finding]:
    diff_proc = run_git(repo_root, ["diff", *diff_args, "--unified=0", "--no-color"])
    diff_text = diff_proc.stdout.decode("utf-8", errors="replace")
    return scan_diff_patch(
        repo_root=repo_root,
        diff_text=diff_text,
        source_kind=source_kind,
        source_ref="",
    )


def scan_commit(repo_root: Path, commit_sha: str) -> list[Finding]:
    diff_proc = run_git(
        repo_root,
        ["diff-tree", "--root", "-r", "-p", "-U0", "--no-commit-id", commit_sha],
    )
    diff_text = diff_proc.stdout.decode("utf-8", errors="replace")
    return scan_diff_patch(
        repo_root=repo_root,
        diff_text=diff_text,
        source_kind="commit",
        source_ref=commit_sha,
    )


def rev_list_commits(repo_root: Path, rev_args: list[str]) -> list[str]:
    proc = run_git(repo_root, ["rev-list", "--reverse", *rev_args])
    return [line.strip() for line in proc.stdout.decode("utf-8", errors="replace").splitlines() if line.strip()]


def _verify_commit(repo_root: Path, ref: str) -> str:
    if not ref or ref.startswith("-"):
        raise GuardError(f"invalid git revision: {ref!r}")
    proc = run_git(repo_root, ["rev-parse", "--verify", f"{ref}^{{commit}}"])
    sha = proc.stdout.decode("utf-8", errors="replace").strip()
    if not sha:
        raise GuardError(f"unable to resolve git revision: {ref!r}")
    return sha


def has_any_remote_refs(repo_root: Path) -> bool:
    proc = run_git(repo_root, ["for-each-ref", "--count=1", "--format=%(refname)", "refs/remotes"])
    return bool(proc.stdout.decode("utf-8", errors="replace").strip())


def resolve_push_commits(repo_root: Path, target_ref: str | None) -> list[str]:
    if target_ref:
        ref = target_ref.replace("\r", "").strip()
        ref_sha = _verify_commit(repo_root, ref)
        if has_any_remote_refs(repo_root):
            return rev_list_commits(repo_root, [ref_sha, "--not", "--remotes"])
        return rev_list_commits(repo_root, [ref_sha])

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
        raise GuardError("empty --range specification")
    if "..." in spec:
        left, right = spec.split("...", 1)
        left_sha = _verify_commit(repo_root, left or "HEAD")
        right_sha = _verify_commit(repo_root, right or "HEAD")
        return rev_list_commits(repo_root, [right_sha, "--not", left_sha])
    if ".." in spec:
        left, right = spec.split("..", 1)
        left_sha = _verify_commit(repo_root, left or "HEAD")
        right_sha = _verify_commit(repo_root, right or "HEAD")
        return rev_list_commits(repo_root, [f"{left_sha}..{right_sha}"])
    return [_verify_commit(repo_root, spec)]


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(description="Portable zero-dependency diff-only hardcode guard.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--staged", action="store_true", help="Scan staged git diff.")
    group.add_argument("--head", action="store_true", help="Scan HEAD vs working tree + index.")
    group.add_argument("--push", action="store_true", help="Scan unpushed commits against upstream or base branch.")
    group.add_argument("--range", metavar="SPEC", help="Scan explicit git commit range (A..B or A...B).")
    parser.add_argument("--target-ref", help="Target commit/ref for --push on brand-new remote branches.")
    parser.add_argument("--repo-root", help="Optional repository path override.")
    args = parser.parse_args(argv)

    if args.target_ref and not args.push:
        parser.error("--target-ref may only be used with --push")

    try:
        repo_root = resolve_repo_root(args.repo_root)
        if args.staged:
            findings = scan_working_diff(repo_root, ["--cached"], "staged")
        elif args.head:
            run_git(repo_root, ["rev-parse", "--verify", "HEAD"])
            findings = scan_working_diff(repo_root, ["HEAD"], "worktree")
        elif args.push:
            findings = []
            for sha in resolve_push_commits(repo_root, args.target_ref):
                findings.extend(scan_commit(repo_root, sha))
        else:
            findings = []
            for sha in resolve_range_commits(repo_root, args.range):
                findings.extend(scan_commit(repo_root, sha))
    except GuardError as exc:
        print(f"[NO_HARDCODE_ERROR] {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"[NO_HARDCODE_ERROR] unexpected failure: {exc}", file=sys.stderr)
        return 2

    if findings:
        for f in findings:
            print(f"[NO_HARDCODE_BLOCK] {f.rule_id} {f.path}:{f.line} \u2014 {f.remediation}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
