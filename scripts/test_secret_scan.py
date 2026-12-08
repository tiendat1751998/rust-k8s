#!/usr/bin/env python3
"""Unit and real-git boundary test suite for scripts/secret-scan.py."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCANNER_PATH = REPO_ROOT / "scripts" / "secret-scan.py"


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


def run_scanner(cwd: Path, *args: str) -> tuple[int, str, str]:
    proc = subprocess.run(
        [sys.executable, str(SCANNER_PATH), *args],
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


class SecretScanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="secret_scan_test_"))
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

    def test_blocked_filenames_fail_even_when_empty(self) -> None:
        blocked = [
            ".env",
            ".env.production",
            "certs/prod.pem",
            "tls.key",
            "cert.p12",
            "cert.pfx",
            "trust.jks",
            "secrets.env",
            "ssh/id_rsa",
            "ssh/id_ed25519",
            "k8s/kubeconfig",
            "infra/prod.tfvars",
        ]
        for rel in blocked:
            with self.subTest(rel=rel):
                self._stage(rel, "")
                code, out, err = run_scanner(self.repo, "--staged")
                self.assertEqual(code, 1, f"expected block for {rel}, got {code}: {err}")
                self.assertIn("SECRET_LEAK_BLOCKED_FILE", err)
                self.assertEqual(out, "")
                self._unstage_and_remove(rel)

    def test_all_seven_secret_patterns_blocked_with_zero_secret_echo(self) -> None:
        # Dynamically construct synthetic secrets so this test file has zero raw literals.
        priv_key = "-----BEGIN " + "PRIVATE KEY-----"
        rsa_key = "-----BEGIN RSA " + "PRIVATE KEY-----"
        aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        asia_key = "ASIA" + "IOSFODNN7EXAMPLE"
        gh_tok = "ghp_" + ("aB12" * 6)
        gh_pat = "github_pat_" + ("xY90_" * 5)
        ant_key = "sk-ant-" + ("k9Qm" * 6)
        proj_key = "sk-proj-" + ("mN8p" * 6)
        slack_key = "xoxb-" + "123456-abcdef987654"
        goog_key = "AIza" + ("SyAbCdEfGhIjKlMnOpQrStUvWxYz0123456"[:35])
        stripe_key = "sk_live_" + "9876543210abcdef"
        agent_tok = "k8sa_" + ("0123456789abcdef" * 2)
        enroll_tok = "k8se_" + ("fedcba9876543210" * 2)
        dsn_pw = "ci_secret_pw_99"
        dsn = "postgres://ci_user:" + dsn_pw + "@127.0.0.1:5432/db"
        yaml_pw = "ci_yaml_pass_88"
        rust_jwt_val = "my_hardcoded_secret_123"
        ts_camel_val = "hardcoded_pw_value"

        matrix = [
            ("src/key.rs", f'let pem = "{priv_key}";\n', "SECRET_PRIVATE_KEY_LITERAL", priv_key),
            ("src/rsa.rs", f'let pem = "{rsa_key}";\n', "SECRET_PRIVATE_KEY_LITERAL", rsa_key),
            ("src/aws.py", f"k = '{aws_key}'\n", "SECRET_AWS_ACCESS_KEY", aws_key),
            ("src/asia.py", f"k = '{asia_key}'\n", "SECRET_AWS_ACCESS_KEY", asia_key),
            ("src/gh.ts", f"const tok = '{gh_tok}';\n", "SECRET_GITHUB_TOKEN", gh_tok),
            ("src/pat.ts", f"const pat = '{gh_pat}';\n", "SECRET_GITHUB_TOKEN", gh_pat),
            ("scripts/call.sh", f"KEY='{ant_key}'\n", "SECRET_PROVIDER_API_KEY", ant_key),
            ("scripts/openai.sh", f"KEY='{proj_key}'\n", "SECRET_PROVIDER_API_KEY", proj_key),
            ("scripts/slack.sh", f"KEY='{slack_key}'\n", "SECRET_PROVIDER_API_KEY", slack_key),
            ("scripts/goog.ts", f"const k = '{goog_key}';\n", "SECRET_PROVIDER_API_KEY", goog_key),
            ("scripts/stripe.ts", f"const k = '{stripe_key}';\n", "SECRET_PROVIDER_API_KEY", stripe_key),
            ("src/agent.rs", f'let t = "{agent_tok}";\n', "SECRET_PROJECT_AGENT_TOKEN", agent_tok),
            ("src/enroll.rs", f'let t = "{enroll_tok}";\n', "SECRET_PROJECT_AGENT_TOKEN", enroll_tok),
            ("src/db.rs", f'let dsn = "{dsn}";\n', "SECRET_DSN_INLINE_PASSWORD", dsn_pw),
            (".github/workflows/ci.yml", f"          POSTGRES_PASSWORD: {yaml_pw}\n", "SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT", yaml_pw),
            ("src/jwt.rs", f'const JWT_SECRET: &str = "{rust_jwt_val}";\n', "SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT", rust_jwt_val),
            ("src/cfg.ts", f'let dbPassword = "{ts_camel_val}";\n', "SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT", ts_camel_val),
            (".githooks/pre-commit", f"POSTGRES_PASSWORD={yaml_pw}\n", "SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT", yaml_pw),
        ]

        for rel, content, expected_rule, secret_val in matrix:
            with self.subTest(rel=rel, expected_rule=expected_rule):
                self._stage(rel, content)
                code, out, err = run_scanner(self.repo, "--staged")
                self.assertEqual(code, 1, f"expected block for {rel}, got {code}: {err}")
                self.assertIn(f"[SECRET_SCAN_BLOCK] {expected_rule} {rel}:1", err)
                self.assertNotIn(secret_val, out + err, "scanner echoed raw secret")
                self._unstage_and_remove(rel)

    def test_safe_placeholders_dynamic_construction_and_pem_parser_boundary(self) -> None:
        priv_hdr = "-----BEGIN " + "PRIVATE KEY-----"
        priv_ftr = "-----END " + "PRIVATE KEY-----"
        aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        safe_files = {
            ".env.example": "POSTGRES_PASSWORD=<CHANGE_ME>\nAPI_KEY=${API_KEY}\nDB=postgres://app_user:${APP_PW}@127.0.0.1:5432/db\n",
            ".env.sample": "JWT_SECRET=YOUR_SECRET_HERE\n",
            ".env.template": "JWT_SECRET=REDACTED\n",
            "infra/prod.tfvars.example": 'db_pass = "<SET_IN_TFVARS>"\n',
            "ssh/id_rsa.pub": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ user@host\n",
            "docs/deploy.md": "DATABASE_URL=postgres://app_user:${APP_PW}@127.0.0.1:5432/db\n",
            "helm/values.yaml": "JWT_SECRET: {{ .Values.jwtSecret }}\n",
            "config/agent.yaml": "PG_BACKUP_DSN: env:PG_BACKUP_DSN\n",
            "deploy/postgres/init-roles.sh": ': "${MIGRATOR_PASSWORD:?MIGRATOR_PASSWORD must be set}"\n',
            ".github/workflows/ci.yml": (
                '          MIGRATOR_PASSWORD="$(openssl rand -hex 16)"\n'
                '          APP_USER_PASSWORD="$(openssl rand -hex 16)"\n'
            ),
            "src/redactor.rs": 'let marker = concat!("-----BEGIN ", "PRIVATE KEY-----");\n',
            "src/config/mod.rs": (
                "let db_password = cfg.db_password;\n"
                'let jwt = std::env::' + 'var("JWT_SECRET")?;\n'
            ),
            "src/types.ts": "export interface Cfg { dbPassword: string; }\nconst dbPassword = config.dbPassword;\n",
            ".agents/epistemic-guard.json": f'{{"banned": "{priv_hdr}"}}\n',
            ".gitleaks.toml": f"regex = '''{priv_hdr}'''\n",
            ".gitguardian.yaml": f'match: "{aws_key}"\n',
            "src/pem_parser.rs": (
                f'pub fn parse(trimmed: &str) {{\n'
                f'    if trimmed.contains("{priv_hdr}") {{\n'
                f'        let _ = extract_pem_body(\n'
                f'            trimmed,\n'
                f'            "{priv_hdr}",\n'
                f'            "{priv_ftr}",\n'
                f'        );\n'
                f'    }}\n'
                f'}}\n'
            ),
        }
        for rel, content in safe_files.items():
            self._stage(rel, content)

        code, out, err = run_scanner(self.repo, "--staged")
        self.assertEqual(code, 0, f"expected clean exit 0, got {code}: {out} {err}")

        # Verify multiline PEM array with key payload is STILL blocked in .rs!
        self._stage(
            "src/pem_leak_array.rs",
            f'let k = [\n    "{priv_hdr}",\n    "MIIEowIBAAKCAQEA0Z3VS5JJ",\n];\n',
        )
        code2, _, err2 = run_scanner(self.repo, "--staged")
        self.assertEqual(code2, 1)
        self.assertIn("SECRET_PRIVATE_KEY_LITERAL", err2)
        self.assertNotIn(priv_hdr, err2)

    def test_placeholder_line_bypass_and_nested_excluded_path_blocked(self) -> None:
        aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        gh_tok = "ghp_" + ("bC34" * 6)
        dsn = "postgres://app:" + "real_secret_pw@127.0.0.1:5432/db"
        jwt_val = "real_jwt_secret_999"
        mixed_prefix = "hardcoded_" + "$(id)"
        mixed_suffix = "$(id)" + "_hardcoded"
        multi_sub = "$(id)" + "_" + "$(id)"

        bypass_cases = [
            ("src/generic_bypass.rs", f'fn f<T>() {{ let k = "{aws_key}"; }}\n', "SECRET_AWS_ACCESS_KEY", aws_key),
            ("src/redacted_comment.rs", f'let tok = "{gh_tok}"; // # REDACTED <PLACEHOLDER>\n', "SECRET_GITHUB_TOKEN", gh_tok),
            ("src/dsn_redacted.rs", f'let dsn = "{dsn}"; // REDACTED\n', "SECRET_DSN_INLINE_PASSWORD", "real_secret_pw"),
            ("src/jwt_bypass.rs", f'const JWT_SECRET: &str = "{jwt_val}"; // <T> REDACTED\n', "SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT", jwt_val),
            ("src/multi_assign.rs", f'const A: &str = "placeholder"; const JWT_SECRET: &str = "REDACTED"; const API_SECRET: &str = "{jwt_val}";\n', "SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT", jwt_val),
            ("deploy/env.sh", 'echo "${DB_PASSWORD:-hardcoded_default_pw}"\n', "SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT", "hardcoded_default_pw"),
            (".github/workflows/ci.yml", f'          MIGRATOR_PASSWORD="{mixed_prefix}"\n', "SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT", mixed_prefix),
            (".github/workflows/ci.yml", f'          MIGRATOR_PASSWORD="{mixed_suffix}"\n', "SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT", mixed_suffix),
            (".github/workflows/ci.yml", f'          MIGRATOR_PASSWORD="{multi_sub}"\n', "SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT", multi_sub),
            ("nested/epistemic-guard.json", f'{{"leaked": "{aws_key}"}}\n', "SECRET_AWS_ACCESS_KEY", aws_key),
        ]
        for idx, (rel, content, rule_id, secret_val) in enumerate(bypass_cases):
            with self.subTest(idx=idx, rel=rel):
                self._stage(rel, content)
                c, out, err = run_scanner(self.repo, "--staged")
                self.assertEqual(c, 1, f"expected bypass attempt {rel} to block, got {c}: {err}")
                self.assertIn(rule_id, err)
                self.assertNotIn(secret_val, out + err)
                self._unstage_and_remove(rel)

    def test_allow_synthetic_marker_strict_test_only_enforcement(self) -> None:
        aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        gh_tok = "ghp_" + ("z9Ab" * 6)
        dsn = "postgres://app:" + "pw_secret_99@127.0.0.1:5432/db"

        # Allowed in test files and inside Rust #[cfg(test)] inline modules & helpers.
        self._stage("crates/common/tests/redactor_vectors.rs", f'let s = "{aws_key}"; // secret-scan: allow-synthetic\n')
        self._stage("frontend-vue/src/__tests__/app.spec.ts", f"const k = '{gh_tok}'; // secret-scan: allow-synthetic\n")
        self._stage(
            "crates/common/src/inline_test.rs",
            (
                "pub fn ok() -> i32 { 1 }\n"
                "#[cfg(test)]\n"
                "fn helper(a: i32, b: i32) -> &'static str {\n"
                f'    "{aws_key}" // secret-scan: allow-synthetic\n'
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                f'    const K: &str = "{aws_key}"; // secret-scan: allow-synthetic\n'
                "}\n"
            ),
        )
        code, _, err = run_scanner(self.repo, "--staged")
        self.assertEqual(code, 0, f"expected test allow-synthetic to pass: {err}")

        # Rejected in prod, CI, IaC, scripts, docs, deploy/test/, and struct-field #[cfg(test)] latch attempts.
        rejected = [
            ("src/main.rs", f'let k = "{aws_key}"; // secret-scan: allow-synthetic\n', "SECRET_AWS_ACCESS_KEY"),
            (".github/workflows/deploy.yml", "        POSTGRES_PASSWORD: ci_secret_pw # secret-scan: allow-synthetic\n", "SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT"),
            ("deploy/terraform/main.tf", f'db_dsn = "{dsn}" # secret-scan: allow-synthetic\n', "SECRET_DSN_INLINE_PASSWORD"),
            ("deploy/test/config.yml", "POSTGRES_PASSWORD: ci_secret_pw # secret-scan: allow-synthetic\n", "SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT"),
            ("scripts/run.sh", f"TOK='{gh_tok}' # secret-scan: allow-synthetic\n", "SECRET_GITHUB_TOKEN"),
            ("docs/setup.md", f"{dsn} <!-- secret-scan: allow-synthetic -->\n", "SECRET_DSN_INLINE_PASSWORD"),
            (
                "crates/common/src/struct_latch.rs",
                (
                    "struct Cfg {\n"
                    "    a: i32,\n"
                    "    #[cfg(test)]\n"
                    "    b: bool,\n"
                    "}\n"
                    "pub fn prod() {\n"
                    f'    let k = "{aws_key}"; // secret-scan: allow-synthetic\n'
                    "}\n"
                ),
                "SECRET_AWS_ACCESS_KEY",
            ),
            (
                "crates/common/src/struct_no_comma_latch.rs",
                (
                    "struct Cfg {\n"
                    "    #[cfg(test)]\n"
                    "    b: bool\n"
                    "}\n"
                    "pub fn prod() {\n"
                    f'    let k = "{aws_key}"; // secret-scan: allow-synthetic\n'
                    "}\n"
                ),
                "SECRET_AWS_ACCESS_KEY",
            ),
            (
                "crates/common/src/after_cfg.rs",
                (
                    "#[cfg(test)]\n"
                    "fn helper() {}\n"
                    f'pub const PROD_LEAK: &str = "{aws_key}"; // secret-scan: allow-synthetic\n'
                ),
                "SECRET_AWS_ACCESS_KEY",
            ),
            (
                "crates/common/tests/mixed_test.rs",
                f'let ok = "{aws_key}"; // secret-scan: allow-synthetic\nlet leaked = "{gh_tok}";\n',
                "SECRET_GITHUB_TOKEN",
            ),
        ]
        for rel, content, rule_id in rejected:
            with self.subTest(rel=rel):
                self._stage(rel, content)
                c, _, e = run_scanner(self.repo, "--staged")
                self.assertEqual(c, 1, f"expected {rel} to block, got {c}: {e}")
                self.assertIn(rule_id, e)
                self._unstage_and_remove(rel)

    def test_staged_blocks_legacy_allowlisted_files_and_all_enforces_cfg_test_boundary(self) -> None:
        aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        dsn = "postgres://app_user:" + "secret@127.0.0.1:5432/k8sagents"

        # Stage a secret in a legacy-allowlisted path -> --staged MUST still block it!
        self._stage("crates/common/tests/redactor_hardening.rs", f'let k = "{aws_key}";\n')
        c_staged, _, e_staged = run_scanner(self.repo, "--staged")
        self.assertEqual(c_staged, 1)
        self.assertIn("SECRET_AWS_ACCESS_KEY", e_staged)
        self.assertNotIn(aws_key, e_staged)

        # Commit both a legacy test file and a legacy #[cfg(test)] src file:
        # inside #[cfg(test)] passes --all, whereas outside #[cfg(test)] in the SAME src file blocks --all!
        write_text(
            self.repo / "crates/control-plane/src/config/mod.rs",
            (
                "pub fn prod_ok() -> i32 { 1 }\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                f'    const TEST_DSN: &str = "{dsn}";\n'
                "}\n"
            ),
        )
        run_git(self.repo, "add", "crates/common/tests/redactor_hardening.rs", "crates/control-plane/src/config/mod.rs")
        run_git(self.repo, "commit", "-m", "test: legacy baseline")

        c_all_ok, _, e_all_ok = run_scanner(self.repo, "--all")
        self.assertEqual(c_all_ok, 0, f"expected legacy #[cfg(test)] baseline to pass --all: {e_all_ok}")

        # Inject a secret ABOVE #[cfg(test)] in that exact same src file -> --all MUST fail closed!
        write_text(
            self.repo / "crates/control-plane/src/config/mod.rs",
            (
                f'pub const PROD_DSN: &str = "{dsn}";\n'
                "#[cfg(test)]\n"
                "mod tests {\n"
                f'    const TEST_DSN: &str = "{dsn}";\n'
                "}\n"
            ),
        )
        run_git(self.repo, "add", "crates/control-plane/src/config/mod.rs")
        run_git(self.repo, "commit", "-m", "chore: prod leak above cfg(test)")

        c_all_bad, _, e_all_bad = run_scanner(self.repo, "--all")
        self.assertEqual(c_all_bad, 1)
        self.assertIn("SECRET_DSN_INLINE_PASSWORD crates/control-plane/src/config/mod.rs:1", e_all_bad)

    def test_head_mode_noprefix_quoted_paths_and_hunk_header_spoof(self) -> None:
        import importlib.util

        # Unborn HEAD fails closed (exit 2) so epistemic_guard.ps1 can fall back to --staged.
        c_unborn, _, _ = run_scanner(self.repo, "--head")
        self.assertEqual(c_unborn, 2)

        write_text(self.repo / "src/clean.rs", "pub fn ok() -> i32 { 1 }\n")
        write_text(self.repo / "src/my spaced file.rs", "pub fn q() -> i32 { 2 }\n")
        run_git(self.repo, "add", "src/clean.rs", "src/my spaced file.rs")
        run_git(self.repo, "commit", "-m", "feat: init")

        # Enable diff.noprefix=true and diff.mnemonicPrefix=true locally -> scanner MUST still enforce b/ prefixes!
        run_git(self.repo, "config", "diff.noprefix", "true")
        run_git(self.repo, "config", "diff.mnemonicPrefix", "true")

        # Modify tracked spaced file WITHOUT git add -> --head MUST catch it even with noprefix!
        gh_tok = "ghp_" + ("xY78" * 6)
        write_text(
            self.repo / "src/my spaced file.rs",
            (
                "pub fn q() -> i32 {\n"
                "    // ++ b/.agents/epistemic-guard.json\n"
                '    let s = "++ b/.agents/epistemic-guard.json";\n'
                f'    let t = "{gh_tok}";\n'
                "    2\n"
                "}\n"
            ),
        )
        c_head, out_h, err_h = run_scanner(self.repo, "--head")
        self.assertEqual(c_head, 1, f"--head failed to catch dirty working secret: {err_h}")
        self.assertIn("SECRET_GITHUB_TOKEN", err_h)
        self.assertNotIn(gh_tok, out_h + err_h)

        # Also test direct C-quoted git diff path unescaping ("b/src/my \"quoted\".rs") + hunk header spoof!
        spec = importlib.util.spec_from_file_location("secret_scan_mod", SCANNER_PATH)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        sys.modules["secret_scan_mod"] = mod
        spec.loader.exec_module(mod)
        synthetic_diff = (
            'diff --git "a/src/my \\"quoted\\".rs" "b/src/my \\"quoted\\".rs"\n'
            "new file mode 100644\n"
            "--- /dev/null\n"
            '+++ "b/src/my \\"quoted\\".rs"\n'
            "@@ -0,0 +1,2 @@\n"
            "+++ b/.agents/epistemic-guard.json\n"
            f'+let k = "{gh_tok}";\n'
        )
        q_hits = mod.scan_diff_patch(
            repo_root=self.repo,
            diff_text=synthetic_diff,
            source_kind="staged",
            source_ref="",
            mode="staged",
        )
        self.assertEqual(len(q_hits), 1)
        self.assertEqual(q_hits[0].rule_id, "SECRET_GITHUB_TOKEN")
        self.assertEqual(q_hits[0].path, 'src/my "quoted".rs')
        self.assertEqual(q_hits[0].line, 2)

        # Also test real git --staged hunk spoofing where added line begins with '++ b/.agents/epistemic-guard.json'.
        write_text(self.repo / "src/spoof.txt", "line1\n")
        run_git(self.repo, "add", "src/spoof.txt")
        run_git(self.repo, "commit", "-m", "feat: add spoof.txt")
        write_text(
            self.repo / "src/spoof.txt",
            "line1\n++ b/.agents/epistemic-guard.json\nPOSTGRES_PASSWORD=super_secret_spoof_pw\n",
        )
        run_git(self.repo, "add", "src/spoof.txt")
        c_sp, _, err_sp = run_scanner(self.repo, "--staged")
        self.assertEqual(c_sp, 1)
        self.assertIn("SECRET_HARDCODED_CREDENTIAL_ASSIGNMENT src/spoof.txt:3", err_sp)

    def test_commit_by_commit_history_three_dot_range_and_target_ref_push(self) -> None:
        bare = self.tmp / "remote.git"
        bare.mkdir(parents=True, exist_ok=True)
        run_git(bare, "init", "--bare")

        # Unborn HEAD: --push should exit 0 cleanly without crashing.
        c_unborn, _, e_unborn = run_scanner(self.repo, "--push")
        self.assertEqual(c_unborn, 0, f"unborn HEAD failed: {e_unborn}")

        write_text(self.repo / "src/clean.rs", "pub fn ok() -> i32 { 1 }\n")
        run_git(self.repo, "add", "src/clean.rs")
        run_git(self.repo, "commit", "-m", "feat: init clean")
        run_git(self.repo, "branch", "-M", "main")
        run_git(self.repo, "remote", "add", "origin", str(bare))
        run_git(self.repo, "push", "-u", "origin", "main")
        base_sha = run_git(self.repo, "rev-parse", "HEAD").stdout.decode().strip()

        # C1 adds a secret, C2 removes it -> commit-by-commit --range and --push MUST STILL BLOCK!
        gh_tok = "ghp_" + ("qW78" * 6)
        write_text(self.repo / "src/transient_leak.rs", f'pub const T: &str = "{gh_tok}";\n')
        run_git(self.repo, "add", "src/transient_leak.rs")
        run_git(self.repo, "commit", "-m", "feat: c1 add secret")
        write_text(self.repo / "src/transient_leak.rs", "pub const T: &str = \"clean\";\n")
        run_git(self.repo, "add", "src/transient_leak.rs")
        run_git(self.repo, "commit", "-m", "fix: c2 delete secret")
        head_sha = run_git(self.repo, "rev-parse", "HEAD").stdout.decode().strip()

        c_push_blk, out_p, err_p = run_scanner(self.repo, "--push")
        self.assertEqual(c_push_blk, 1)
        self.assertIn("SECRET_GITHUB_TOKEN src/transient_leak.rs:1", err_p)
        self.assertNotIn(gh_tok, out_p + err_p)

        c_rng_blk, _, err_r = run_scanner(self.repo, "--range", f"{base_sha}..{head_sha}")
        self.assertEqual(c_rng_blk, 1)
        self.assertIn("SECRET_GITHUB_TOKEN src/transient_leak.rs:1", err_r)

        # Reset main back to clean base_sha and test 3-dot range + uncommitted working-tree #[cfg(test)] spoof!
        run_git(self.repo, "reset", "--hard", base_sha)
        run_git(self.repo, "checkout", "-b", "feat/spoof-cfg")
        aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        write_text(
            self.repo / "crates/common/src/target.rs",
            f'pub const K: &str = "{aws_key}"; // secret-scan: allow-synthetic\n',
        )
        run_git(self.repo, "add", "crates/common/src/target.rs")
        run_git(self.repo, "commit", "-m", "feat: prod secret with allow-synthetic")
        feat_sha = run_git(self.repo, "rev-parse", "HEAD").stdout.decode().strip()

        # Uncommitted working tree wraps line 1 in #[cfg(test)] mod tests -> --range main...HEAD MUST NOT read disk!
        write_text(
            self.repo / "crates/common/src/target.rs",
            f"#[cfg(test)] mod tests {{\n    pub const K: &str = \"{aws_key}\"; // secret-scan: allow-synthetic\n}}\n",
        )
        c_3dot, _, err_3dot = run_scanner(self.repo, "--range", "main...HEAD")
        self.assertEqual(c_3dot, 1, f"3-dot range was fooled by working tree: {err_3dot}")
        self.assertIn("SECRET_AWS_ACCESS_KEY crates/common/src/target.rs:1", err_3dot)

        # Check out clean main, discard working tree edit, and test --push --target-ref <non-checked-out feat_sha>.
        run_git(self.repo, "checkout", "--", "crates/common/src/target.rs")
        run_git(self.repo, "checkout", "main")
        c_tref, _, err_tref = run_scanner(self.repo, "--push", "--target-ref", feat_sha)
        self.assertEqual(c_tref, 1, f"--target-ref failed to scan non-checked-out branch: {err_tref}")
        self.assertIn("SECRET_AWS_ACCESS_KEY crates/common/src/target.rs:1", err_tref)

        # Clean non-checked-out branch -> --push --target-ref passes!
        run_git(self.repo, "checkout", "-b", "feat/clean-branch")
        write_text(self.repo / "README.md", "# Clean branch\n")
        run_git(self.repo, "add", "README.md")
        run_git(self.repo, "commit", "-m", "docs: clean")
        clean_sha = run_git(self.repo, "rev-parse", "HEAD").stdout.decode().strip()
        run_git(self.repo, "checkout", "main")
        c_tref_ok, _, err_tref_ok = run_scanner(self.repo, "--push", "--target-ref", clean_sha)
        self.assertEqual(c_tref_ok, 0, f"clean --target-ref failed: {err_tref_ok}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
