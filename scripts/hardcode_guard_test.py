#!/usr/bin/env python3
"""Unit and real-git boundary test suite for scripts/hardcode-guard.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
GUARD_PATH = REPO_ROOT / "scripts" / "hardcode-guard.py"


def run_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"git {' '.join(args)} failed ({proc.returncode}): "
            f"{proc.stderr.decode('utf-8', errors='replace')}"
        )
    return proc


def run_guard(cwd: Path, *args: str) -> tuple[int, str, str]:
    proc = subprocess.run(
        [sys.executable, str(GUARD_PATH), *args],
        cwd=str(cwd),
        capture_output=True,
        timeout=30,
        check=False,
    )
    return (
        proc.returncode,
        proc.stdout.decode("utf-8", errors="replace"),
        proc.stderr.decode("utf-8", errors="replace"),
    )


def init_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    run_git(path, "init")
    run_git(path, "config", "user.name", "Test User")
    run_git(path, "config", "user.email", "test@example.com")


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


class HardcodeGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hardcode_guard_test_"))
        self.repo = self.tmp / "repo"
        init_repo(self.repo)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _stage(self, rel: str, content: str) -> None:
        write_text(self.repo / rel, content)
        run_git(self.repo, "add", rel)

    def _unstage_and_remove(self, rel: str) -> None:
        run_git(self.repo, "reset", "HEAD", "--", rel)
        target = self.repo / rel
        if target.exists():
            target.unlink()

    def test_all_eight_hardcode_rules_denied_in_staged_diff(self) -> None:
        sample_uuid = "12345678-1234-5678-9abc-def012345678"
        deny_matrix = [
            ("src/db.rs", 'let port = std::env::var("PORT")?;\n', "HARDCODE_SCATTERED_ENV_READ"),
            ("src/client.ts", "const ep = process.env.API_ENDPOINT;\n", "HARDCODE_SCATTERED_ENV_READ"),
            ("src/server.go", 'port := os.Getenv("PORT")\n', "HARDCODE_SCATTERED_ENV_READ"),
            ("src/fetch.py", 'u = os.environ.get("BASE_URL")\n', "HARDCODE_SCATTERED_ENV_READ"),
            ("src/relay.rs", 'let ep = "https://api.internal.corp:8443/v1/nodes";\n', "HARDCODE_PROD_URL_OR_ENDPOINT"),
            ("src/ws.ts", 'const ws = "wss://tunnel.prod.corp/ws";\n', "HARDCODE_PROD_URL_OR_ENDPOINT"),
            ("src/lookahead_bypass.ts", 'const u = "https://example.com.evil.org/v1";\n', "HARDCODE_PROD_URL_OR_ENDPOINT"),
            ("src/net.rs", 'let addr = "10.24.8.15:8080";\n', "HARDCODE_PROD_IP_LITERAL"),
            ("src/bind.rs", 'let bind = "0.0.0.0:9100";\n', "HARDCODE_PROD_IP_LITERAL"),
            ("src/auth.rs", f'let ws_id = "{sample_uuid}";\n', "HARDCODE_LITERAL_UUID"),
            ("src/config/fallback.rs", f'let ws_id = "{sample_uuid}";\n', "HARDCODE_LITERAL_UUID"),
            ("src/worker.rs", "tokio::time::sleep(Duration::from_secs(30)).await;\n", "HARDCODE_MAGIC_DURATION_OR_TIMEOUT"),
            ("src/retry.go", "time.Sleep(15 * time.Second)\n", "HARDCODE_MAGIC_DURATION_OR_TIMEOUT"),
            ("src/poll.ts", "setTimeout(pollFn, 5000);\n", "HARDCODE_MAGIC_DURATION_OR_TIMEOUT"),
            ("src/task.py", "await asyncio.sleep(10)\n", "HARDCODE_MAGIC_DURATION_OR_TIMEOUT"),
            ("src/Sleep.java", "Thread.sleep(500);\n", "HARDCODE_MAGIC_DURATION_OR_TIMEOUT"),
            ("src/node.rs", 'if node.status == "online" { ok(); }\n', "HARDCODE_STRINGLY_TYPED_DISCRIMINATOR"),
            ("src/rbac.ts", "if (role === 'admin') { allow(); }\n", "HARDCODE_STRINGLY_TYPED_DISCRIMINATOR"),
            ("src/hook.py", 'if event_type == "backup_completed":\n    pass\n', "HARDCODE_STRINGLY_TYPED_DISCRIMINATOR"),
            ("src/styles/card.css", ".card { background: #1e293b; }\n", "HARDCODE_RAW_COLOR_IN_UI"),
            ("src/components/Badge.vue", "<style scoped>.badge { background: rgba(15, 23, 42, 0.8); }</style>\n", "HARDCODE_RAW_COLOR_IN_UI"),
            ("crates/control-plane/src/main.rs", "let cfg = AppConfig::default();\n", "HARDCODE_ORPHANED_DEFAULT_CONFIG"),
            ("crates/k8s-agent/src/main.rs", "let cfg = AgentConfig::default();\n", "HARDCODE_ORPHANED_DEFAULT_CONFIG"),
            ("crates/control-plane/src/config/bad.rs", "let cli = MigratorCliConfig::default();\n", "HARDCODE_ORPHANED_DEFAULT_CONFIG"),
        ]

        for rel, content, expected_rule in deny_matrix:
            with self.subTest(rel=rel, expected_rule=expected_rule):
                self._stage(rel, content)
                code, out, err = run_guard(self.repo, "--staged")
                self.assertEqual(code, 1, f"expected block for {rel}, got {code}: {err}")
                self.assertEqual(out, "")
                self.assertIn(f"[NO_HARDCODE_BLOCK] {expected_rule} {rel}:1 — ", err)
                self._unstage_and_remove(rel)

    def test_escape_markers_and_cfg_test_boundaries_enforced(self) -> None:
        sample_uuid = "12345678-1234-5678-9abc-def012345678"
        rejected = [
            (
                "src/env_escape.rs",
                'let dsn = std::env::var("PORT")?; // hardcode-allow: legacy caller needs direct env lookup\n',
                "HARDCODE_SCATTERED_ENV_READ",
            ),
            (
                "src/uuid_escape.rs",
                f'let id = "{sample_uuid}"; // hardcode-allow: default system tenant workspace id\n',
                "HARDCODE_LITERAL_UUID",
            ),
            (
                "crates/control-plane/src/boot.rs",
                "let cfg = AppConfig::default(); // hardcode-allow: temporary fallback until startup wired\n",
                "HARDCODE_ORPHANED_DEFAULT_CONFIG",
            ),
            (
                "src/short_escape.rs",
                "let d = Duration::from_secs(30); // hardcode-allow: temp\n",
                "HARDCODE_MAGIC_DURATION_OR_TIMEOUT",
            ),
            (
                "src/padded_escape.rs",
                "let d = Duration::from_secs(30); // hardcode-allow: x           \n",
                "HARDCODE_MAGIC_DURATION_OR_TIMEOUT",
            ),
            (
                "src/url_with_uuid_escape.rs",
                f'let x = ("https://api.prod.corp/v1", "{sample_uuid}"); // hardcode-allow: valid 12 char URL justification\n',
                "HARDCODE_LITERAL_UUID",
            ),
            (
                "deploy/test/run.ts",
                'const ep = "https://api.prod.corp/run";\n',
                "HARDCODE_PROD_URL_OR_ENDPOINT",
            ),
            (
                "crates/common/src/struct_latch.rs",
                (
                    "struct Cfg {\n"
                    "    #[cfg(test)]\n"
                    "    b: bool,\n"
                    "}\n"
                    "pub fn prod() {\n"
                    '    let ep = "https://api.prod.corp/v1";\n'
                    "}\n"
                ),
                "HARDCODE_PROD_URL_OR_ENDPOINT",
            ),
            (
                "crates/common/src/after_cfg_fn.rs",
                (
                    "#[cfg(test)]\n"
                    "fn helper() {}\n"
                    'pub fn prod() { if node.status == "online" {} }\n'
                ),
                "HARDCODE_STRINGLY_TYPED_DISCRIMINATOR",
            ),
            (
                "crates/common/src/enum_cfg_latch.rs",
                (
                    "enum Mode { #[cfg(test)] Dev }\n"
                    'pub fn prod() { let ep = "https://evil.internal/v1"; }\n'
                ),
                "HARDCODE_PROD_URL_OR_ENDPOINT",
            ),
            (
                "crates/common/src/param_cfg_latch.rs",
                (
                    "fn f(#[cfg(test)] dbg: bool) {\n"
                    '    let ep = "https://evil.internal/v1";\n'
                    "}\n"
                ),
                "HARDCODE_PROD_URL_OR_ENDPOINT",
            ),
            (
                "crates/common/src/rawstr_cfg_latch.rs",
                (
                    'let s = r#"\n#[cfg(test)]\n"#;\n'
                    'pub fn prod() { let ep = "https://evil.internal/v1"; }\n'
                ),
                "HARDCODE_PROD_URL_OR_ENDPOINT",
            ),
            (
                "crates/common/src/nested_cmt_cfg_latch.rs",
                (
                    "/* outer /* #[cfg(test)] mod t { */ inner */\n"
                    'pub fn prod() { let ep = "https://evil.internal/v1"; }\n'
                ),
                "HARDCODE_PROD_URL_OR_ENDPOINT",
            ),
            (
                "crates/control-plane/src/inline_blk_cmt.rs",
                "/* ok */ let cfg = AppConfig::default();\n",
                "HARDCODE_ORPHANED_DEFAULT_CONFIG",
            ),
            (
                "crates/common/src/deref_star.rs",
                '*ptr = "https://evil.internal/v1";\n',
                "HARDCODE_PROD_URL_OR_ENDPOINT",
            ),
            (
                "frontend-vue/src/dec_dashdash.ts",
                '--i; let ep = "https://evil.internal/v1";\n',
                "HARDCODE_PROD_URL_OR_ENDPOINT",
            ),
            (
                "crates/common/src/char_quote_rust.rs",
                "let q = '\"'; let ep = \"https://evil.internal/v1\";\n",
                "HARDCODE_PROD_URL_OR_ENDPOINT",
            ),
            (
                "frontend-vue/src/VueHtmlBypass.vue",
                '<!-- ok --><script setup>const ep = "https://evil.internal/v1";</script>\n',
                "HARDCODE_PROD_URL_OR_ENDPOINT",
            ),
        ]

        for rel, content, expected_rule in rejected:
            with self.subTest(rel=rel, expected_rule=expected_rule):
                self._stage(rel, content)
                code, _, err = run_guard(self.repo, "--staged")
                self.assertEqual(code, 1, f"expected {rel} to block, got {code}: {err}")
                self.assertIn(f"[NO_HARDCODE_BLOCK] {expected_rule} {rel}:", err)
                self._unstage_and_remove(rel)

    def test_clean_patterns_exemptions_comments_enums_and_legacy_context_allowed(self) -> None:
        sample_uuid = "12345678-1234-5678-9abc-def012345678"
        clean_files = {
            "crates/control-plane/src/config/mod.rs": (
                'let port = std::env::var("PORT")?;\n'
                'let ep = "http://127.0.0.1:8080";\n'
                "let t = Duration::from_secs(30);\n"
            ),
            "crates/k8s-agent/src/settings/env.rs": 'let region = env::var("AWS_REGION")?;\n',
            "crates/common/src/constants/timeouts.rs": "pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);\n",
            "crates/common/src/ssrf.rs": 'const PRIVATE_NETS: &[&str] = &["10.0.0.0", "192.168.1.1", "172.16.0.1"];\n',
            "frontend-vue/src/styles/tokens.css": ":root { --bg: #09090b; --glass: rgba(15, 23, 42, 0.72); }\n",
            "frontend-vue/src/components/NodeRow.vue": "<style scoped>.row { background: var(--surface-1); }</style>\n",
            "crates/control-plane/src/node.rs": (
                "if node.status == NodeStatus::Online {\n"
                '    match raw_status {\n        "online" => ok(),\n        _ => {}\n    }\n'
                "}\n"
                "/// Example: https://api.prod.corp/v1 and std::env::var(\"IGNORED\")\n"
                "let z = Duration::from_secs(0);\n"
                "let one = Duration::from_millis(1);\n"
                "let frame = Duration::from_secs(15); // hardcode-allow: RFC 8878 zstd framing timeout\n"
            ),
            "crates/control-plane/src/db_sql.rs": 'let sql = "SELECT * FROM nodes WHERE status = \'online\'";\n',
            "frontend-vue/src/svg.ts": (
                'const ns = "http://www.w3.org/2000/svg";\n'
                'const sch = "https://json-schema.org/draft/2020-12/schema";\n'
                'const ex = "https://example.com/webhook";\n'
                "setTimeout(renderFrame, 16);\n"
            ),
            "scripts/clean_comment.py": '# comment: os.getenv("FOO") "https://api.prod.corp"\n',
            "crates/common/src/multiline_comment.rs": (
                "/*\n"
                ' * see "https://evil.internal/v1"\n'
                " * https://evil.internal/v1\n"
                " */\n"
                "pub fn ok<'a>(s: &'a str) -> &'a str { s }\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                '    fn u() { let ep = "https://127.0.0.1:8080"; }\n'
                "}\n"
            ),
            "frontend-vue/src/components/MultilineHtml.vue": (
                "<!--\n"
                '  endpoint: "https://evil.internal/v1"\n'
                "  color: #1e293b\n"
                "-->\n"
                "<template><div class=\"ok\" /></template>\n"
            ),
            "crates/common/src/parser.rs": (
                "pub fn parse(s: &str) -> bool { !s.is_empty() }\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                '    const URL: &str = "https://127.0.0.1:9000/api";\n'
                f'    const ID: &str = "{sample_uuid}";\n'
                "    fn mk() { let _ = AppConfig::default(); }\n"
                "}\n"
            ),
            "crates/control-plane/tests/x.rs": (
                'let url = "http://127.0.0.1:8080";\n'
                "let cfg = AppConfig::default();\n"
                "tokio::time::sleep(Duration::from_secs(10)).await;\n"
            ),
            "frontend-vue/src/__tests__/node.spec.ts": "const url = 'http://127.0.0.1:3000';\nsetTimeout(done, 5000);\n",
            "scripts/helper_test.py": 'u = os.getenv("TEST_VAR")\n',
        }
        for rel, content in clean_files.items():
            self._stage(rel, content)

        code, out, err = run_guard(self.repo, "--staged")
        self.assertEqual(code, 0, f"expected clean exit 0, got {code}: {out} {err}")

        # Commit a legacy file containing a pre-existing hardcode, then touch only an unrelated line.
        write_text(
            self.repo / "crates/control-plane/src/legacy.rs",
            'const LEGACY_URL: &str = "https://legacy.internal/v1";\npub fn run() -> i32 {\n    1\n}\n',
        )
        run_git(self.repo, "add", "crates/control-plane/src/legacy.rs")
        run_git(self.repo, "commit", "-m", "chore: seed legacy baseline")

        write_text(
            self.repo / "crates/control-plane/src/legacy.rs",
            'const LEGACY_URL: &str = "https://legacy.internal/v1";\npub fn run() -> i32 {\n    2\n}\n',
        )
        run_git(self.repo, "add", "crates/control-plane/src/legacy.rs")
        c_legacy, _, e_legacy = run_guard(self.repo, "--staged")
        self.assertEqual(c_legacy, 0, f"untouched legacy hardcode must not block unrelated edit: {e_legacy}")

    def test_git_hardening_noprefix_quoted_paths_hunk_spoof_and_range_history(self) -> None:
        # Unborn HEAD fails closed with exit 2 in --head mode, and bad --range fails closed with exit 2.
        c_unborn, _, _ = run_guard(self.repo, "--head")
        self.assertEqual(c_unborn, 2)
        c_bad_rng, _, _ = run_guard(self.repo, "--range", "nonexistent..HEAD")
        self.assertEqual(c_bad_rng, 2)

        bare = self.tmp / "remote.git"
        bare.mkdir(parents=True, exist_ok=True)
        run_git(bare, "init", "--bare")

        write_text(self.repo / "src/clean.rs", "pub fn ok() -> i32 { 1 }\n")
        write_text(self.repo / "src/my spaced file.rs", "pub fn q() -> i32 { 2 }\n")
        run_git(self.repo, "add", "src/clean.rs", "src/my spaced file.rs")
        run_git(self.repo, "commit", "-m", "feat: init")
        run_git(self.repo, "branch", "-M", "main")
        base_sha = run_git(self.repo, "rev-parse", "HEAD").stdout.decode().strip()

        # Enable diff.noprefix=true and diff.mnemonicPrefix=true -> guard MUST still override and parse accurately!
        run_git(self.repo, "config", "diff.noprefix", "true")
        run_git(self.repo, "config", "diff.mnemonicPrefix", "true")

        # --head catches uncommitted modification in spaced filename + hunk spoof comment/string.
        write_text(
            self.repo / "src/my spaced file.rs",
            (
                "pub fn q() -> i32 {\n"
                '    let s = "++ b/crates/control-plane/src/config/mod.rs";\n'
                '    if status == "online" { return 1; }\n'
                "    2\n"
                "}\n"
            ),
        )
        c_head, _, e_head = run_guard(self.repo, "--head")
        self.assertEqual(c_head, 1, f"--head failed with noprefix: {e_head}")
        self.assertIn("[NO_HARDCODE_BLOCK] HARDCODE_STRINGLY_TYPED_DISCRIMINATOR src/my spaced file.rs:3", e_head)
        run_git(self.repo, "checkout", "--", "src/my spaced file.rs")

        # Direct C-quoted path + hunk header spoof test via scan_diff_patch.
        spec = importlib.util.spec_from_file_location("hardcode_guard_mod", GUARD_PATH)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        sys.modules["hardcode_guard_mod"] = mod
        spec.loader.exec_module(mod)
        synthetic_diff = (
            'diff --git "a/src/my \\"quoted\\".rs" "b/src/my \\"quoted\\".rs"\n'
            "new file mode 100644\n"
            "--- /dev/null\n"
            '+++ "b/src/my \\"quoted\\".rs"\n'
            "@@ -0,0 +1,2 @@\n"
            "+++ b/fake.rs\n"
            '+let ep = "https://evil.internal/api";\n'
        )
        hits = mod.scan_diff_patch(
            repo_root=self.repo,
            diff_text=synthetic_diff,
            source_kind="staged",
            source_ref="",
        )
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].rule_id, "HARDCODE_PROD_URL_OR_ENDPOINT")
        self.assertEqual(hits[0].path, 'src/my "quoted".rs')
        self.assertEqual(hits[0].line, 2)

        # Real --staged hunk header spoof (++ b/fake.rs and ++ /dev/null inside file text).
        write_text(self.repo / "src/spoof.rs", "pub fn init() {}\n")
        run_git(self.repo, "add", "src/spoof.rs")
        run_git(self.repo, "commit", "-m", "chore: seed spoof.rs")
        write_text(
            self.repo / "src/spoof.rs",
            'pub fn init() {}\nconst S1: &str = "++ b/fake.rs";\n++ /dev/null\nlet cfg = AppConfig::default();\n',
        )
        run_git(self.repo, "add", "src/spoof.rs")
        c_sp, _, e_sp = run_guard(self.repo, "--staged")
        self.assertEqual(c_sp, 1)
        self.assertIn("[NO_HARDCODE_BLOCK] HARDCODE_ORPHANED_DEFAULT_CONFIG src/spoof.rs:4", e_sp)
        run_git(self.repo, "reset", "--hard", base_sha)

        # C1 adds a hardcode, C2 removes it -> --range A..B and A...B MUST still catch C1!
        run_git(self.repo, "checkout", "-b", "feat/transient-hardcode")
        write_text(self.repo / "crates/common/src/transient.rs", 'pub fn f() -> &\'static str { "https://evil.internal/v1" }\n')
        run_git(self.repo, "add", "crates/common/src/transient.rs")
        run_git(self.repo, "commit", "-m", "feat: c1 add hardcoded url")
        write_text(self.repo / "crates/common/src/transient.rs", "pub fn f(url: &str) -> &str { url }\n")
        run_git(self.repo, "add", "crates/common/src/transient.rs")
        run_git(self.repo, "commit", "-m", "fix: c2 remove hardcoded url")
        head_sha = run_git(self.repo, "rev-parse", "HEAD").stdout.decode().strip()

        c_rng2, _, e_rng2 = run_guard(self.repo, "--range", f"{base_sha}..{head_sha}")
        self.assertEqual(c_rng2, 1, f"expected --range A..B to catch transient C1 hardcode: {e_rng2}")
        self.assertIn("[NO_HARDCODE_BLOCK] HARDCODE_PROD_URL_OR_ENDPOINT crates/common/src/transient.rs:1", e_rng2)

        # Uncommitted working tree wrapping line 1 in #[cfg(test)] MUST NOT fool --range A...B or --staged!
        run_git(self.repo, "checkout", "main")
        run_git(self.repo, "checkout", "-b", "feat/cfg-spoof")
        write_text(self.repo / "crates/common/src/target.rs", "let d = Duration::from_secs(45);\n")
        run_git(self.repo, "add", "crates/common/src/target.rs")
        run_git(self.repo, "commit", "-m", "feat: add prod hardcode")
        # Wrap working tree copy in #[cfg(test)] without committing.
        write_text(
            self.repo / "crates/common/src/target.rs",
            "#[cfg(test)]\nmod tests {\n    let d = Duration::from_secs(45);\n}\n",
        )
        c_3dot, _, e_3dot = run_guard(self.repo, "--range", "main...HEAD")
        self.assertEqual(c_3dot, 1, f"3-dot --range was fooled by working tree disk file: {e_3dot}")
        self.assertIn("[NO_HARDCODE_BLOCK] HARDCODE_MAGIC_DURATION_OR_TIMEOUT crates/common/src/target.rs:1", e_3dot)

        # Uncommitted working tree edit wrapping staged prod code in #[cfg(test)] MUST NOT fool --staged!
        run_git(self.repo, "checkout", "--", "crates/common/src/target.rs")
        run_git(self.repo, "checkout", "main")
        write_text(self.repo / "crates/common/src/staged_cfg.rs", "let d = Duration::from_secs(45);\n")
        run_git(self.repo, "add", "crates/common/src/staged_cfg.rs")
        write_text(
            self.repo / "crates/common/src/staged_cfg.rs",
            "#[cfg(test)]\nmod tests {\n    let d = Duration::from_secs(45);\n}\n",
        )
        c_stg_cfg, _, e_stg_cfg = run_guard(self.repo, "--staged")
        self.assertEqual(c_stg_cfg, 1, f"--staged was fooled by working tree disk file: {e_stg_cfg}")
        self.assertIn("[NO_HARDCODE_BLOCK] HARDCODE_MAGIC_DURATION_OR_TIMEOUT crates/common/src/staged_cfg.rs:1", e_stg_cfg)
        self._unstage_and_remove("crates/common/src/staged_cfg.rs")

        # Clean --range branch passes exit 0.
        run_git(self.repo, "checkout", "-b", "feat/clean")
        write_text(self.repo / "crates/common/src/good.rs", "pub fn ok() -> i32 { 1 }\n")
        run_git(self.repo, "add", "crates/common/src/good.rs")
        run_git(self.repo, "commit", "-m", "feat: clean code")
        c_ok, _, e_ok = run_guard(self.repo, "--range", "main...HEAD")
        self.assertEqual(c_ok, 0, f"clean --range failed: {e_ok}")

        # Fallback comment stripping when full context is unavailable (e.g. synthetic diff) MUST fail closed on /* ok */ code & *ptr.
        fallback_diff = (
            "diff --git a/src/missing_ctx.rs b/src/missing_ctx.rs\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/src/missing_ctx.rs\n"
            "@@ -0,0 +1,4 @@\n"
            '+// "https://ignored.internal/v1"\n'
            "+/* ok */ let cfg = AppConfig::default();\n"
            '+*ptr = "https://evil.internal/v1";\n'
            '+* "https://evil.internal/v2";\n'
        )
        fb_hits = mod.scan_diff_patch(
            repo_root=self.repo,
            diff_text=fallback_diff,
            source_kind="staged",
            source_ref="",
        )
        self.assertEqual(
            [(h.rule_id, h.line) for h in fb_hits],
            [
                ("HARDCODE_ORPHANED_DEFAULT_CONFIG", 2),
                ("HARDCODE_PROD_URL_OR_ENDPOINT", 3),
                ("HARDCODE_PROD_URL_OR_ENDPOINT", 4),
            ],
        )

        # --push and --push --target-ref against bare remote (unborn, non-checked-out branch, clean branch).
        push_repo = self.tmp / "push_repo"
        init_repo(push_repo)
        c_push_unborn, _, e_push_unborn = run_guard(push_repo, "--push")
        self.assertEqual(c_push_unborn, 0, f"unborn HEAD --push failed: {e_push_unborn}")

        write_text(push_repo / "src/init.rs", "pub fn ok() -> i32 { 1 }\n")
        run_git(push_repo, "add", "src/init.rs")
        run_git(push_repo, "commit", "-m", "feat: init")
        run_git(push_repo, "branch", "-M", "main")
        run_git(push_repo, "remote", "add", "origin", str(bare))
        run_git(push_repo, "push", "-u", "origin", "main")

        run_git(push_repo, "checkout", "-b", "feat/new-branch-hardcode")
        write_text(push_repo / "src/bad.rs", 'pub fn f() -> bool { status == "online" }\n')
        run_git(push_repo, "add", "src/bad.rs")
        run_git(push_repo, "commit", "-m", "feat: add stringly status")
        bad_sha = run_git(push_repo, "rev-parse", "HEAD").stdout.decode().strip()

        run_git(push_repo, "checkout", "main")
        c_tref_blk, _, e_tref_blk = run_guard(push_repo, "--push", "--target-ref", bad_sha)
        self.assertEqual(c_tref_blk, 1, f"--push --target-ref failed to block non-checked-out branch: {e_tref_blk}")
        self.assertIn("[NO_HARDCODE_BLOCK] HARDCODE_STRINGLY_TYPED_DISCRIMINATOR src/bad.rs:1", e_tref_blk)

        run_git(push_repo, "checkout", "-b", "feat/clean-push")
        write_text(push_repo / "src/clean2.rs", "pub fn ok() -> i32 { 2 }\n")
        run_git(push_repo, "add", "src/clean2.rs")
        run_git(push_repo, "commit", "-m", "feat: clean")
        clean_sha = run_git(push_repo, "rev-parse", "HEAD").stdout.decode().strip()
        run_git(push_repo, "checkout", "main")
        c_tref_ok, _, e_tref_ok = run_guard(push_repo, "--push", "--target-ref", clean_sha)
        self.assertEqual(c_tref_ok, 0, f"clean --push --target-ref failed: {e_tref_ok}")

    def test_live_pre_push_hook_blocks_hardcode_and_allows_clean_push(self) -> None:
        bare = self.tmp / "hook_remote.git"
        bare.mkdir(parents=True, exist_ok=True)
        run_git(bare, "init", "--bare")

        write_text(self.repo / "scripts/secret-scan.py", (REPO_ROOT / "scripts/secret-scan.py").read_text(encoding="utf-8"))
        write_text(self.repo / "scripts/hardcode-guard.py", GUARD_PATH.read_text(encoding="utf-8"))
        (self.repo / ".githooks").mkdir(parents=True, exist_ok=True)
        for hook_name in ("pre-commit", "pre-push"):
            dst = self.repo / ".githooks" / hook_name
            dst.write_bytes((REPO_ROOT / ".githooks" / hook_name).read_bytes())
        run_git(self.repo, "add", "scripts/secret-scan.py", "scripts/hardcode-guard.py", ".githooks/pre-commit", ".githooks/pre-push")
        run_git(self.repo, "commit", "-m", "chore: seed hooks")
        run_git(self.repo, "branch", "-M", "main")
        run_git(self.repo, "remote", "add", "origin", str(bare))
        run_git(self.repo, "push", "-u", "origin", "main")

        # Enable hooks AFTER initial seed push so we test both new-branch and existing-branch push paths.
        run_git(self.repo, "config", "core.hooksPath", ".githooks")

        # Existing remote branch update with status == "online" -> git push MUST block via pre-push!
        write_text(self.repo / "src/bad_status.rs", 'pub fn chk(status: &str) -> bool { status == "online" }\n')
        run_git(self.repo, "add", "src/bad_status.rs")
        # Bypass pre-commit once via -n so the violation reaches pre-push boundary!
        run_git(self.repo, "commit", "-n", "-m", "test: seed unpushed hardcode for pre-push")
        push_bad = subprocess.run(
            ["git", "-C", str(self.repo), "push", "origin", "main"],
            capture_output=True,
            timeout=30,
            check=False,
        )
        push_bad_err = push_bad.stderr.decode("utf-8", errors="replace")
        self.assertNotEqual(push_bad.returncode, 0, f"expected pre-push to block hardcode: {push_bad_err}")
        self.assertIn("[NO_HARDCODE_BLOCK] HARDCODE_STRINGLY_TYPED_DISCRIMINATOR src/bad_status.rs:1", push_bad_err)

        # Clean new branch push -> git push MUST succeed!
        run_git(self.repo, "reset", "--hard", "origin/main")
        run_git(self.repo, "checkout", "-b", "feat/hook-clean")
        write_text(self.repo / "src/clean_hook.rs", "pub fn ok(s: NodeStatus) -> bool { s == NodeStatus::Online }\n")
        run_git(self.repo, "add", "src/clean_hook.rs")
        run_git(self.repo, "commit", "-m", "feat: clean enum")
        push_ok = subprocess.run(
            ["git", "-C", str(self.repo), "push", "-u", "origin", "feat/hook-clean"],
            capture_output=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(
            push_ok.returncode,
            0,
            f"expected clean pre-push to pass: {push_ok.stderr.decode('utf-8', errors='replace')}",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
