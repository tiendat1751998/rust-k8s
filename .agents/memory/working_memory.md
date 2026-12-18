# Working Memory (`origin/main@a5a73e9` — Stage 11 Defense-in-Depth COMPLETE & LIVE VERIFIED)
## Active Status
- **Done**:
  - **Stage 1–10 COMPLETE & LIVE VERIFIED (`origin/main@9ec1403`, `DEC-034`, `LES-032`..`LES-036`)**: Zero-SSH Cockpit rebirth baseline.
  - **Stage 11 COMPLETE & LIVE VERIFIED (`origin/main@a5a73e9`, `DEC-035`, `LES-037`..`LES-038`)**:
    - Schema & Contracts: Column-only `0028_stage11_defense_in_depth.sql` (`28/28` migrations, exact `51` PG16 tables = `42 FORCE`-RLS + `9` global), `21/21` golden vectors (`v20` immutable `d70a197a...`, `v21` `97570412...`), `59/59` Vitest (`486/486`), Linux Rust `1.95.0` `0` clippy warnings (`--all-targets --all-features`) & `29/29` Linux `k8s-agent` tests (`rcgen 0.14` + 6-dir temp isolation).
    - Reboot-Persistent Firewall v2 & Platform Hardening: `.133` `control-plane` (`2ab3a180...`, `BOOTSTRAP_ADMIN_*` scrubbed, Nginx `TLSv1.2/1.3` + `server_tokens off` + login rate-limit, `postgres_db` `scram-sha-256` on `k8sagents,k8sagents_test`), `3/3` static-PIE `musl` `k8s-agent` (`941f83e5...`, `15.8–18.3 MiB` RSS, `3/3` SPIFFE mTLS `:8443`), 100% Web-UI Zero-SSH `-j RETURN`/`-j DROP` IPv4+IPv6 chains + `0600` `hardening_policy.json` verified across chaos `iptables` wipe + **real full-VM cold boot** (`:8765` & `:2375` BLOCKED, `0` critical/warning risks, K8s `2/2` Ready + `14/14` pods Running, Swarm `25/25` healthy).
    - Session Defense, Vault Rotation, HIDS/FIM & E2E: `3/3` zero-content HIDS/FIM baselines (`5` critical paths), Active Devices revocation & spoofed-UA `401`/cookie-clear/Critical incident, Vault `v1->v2` in-place rotation + `F5` reload + cleanup, `476/476` audit hash-chain (`broken_at_seq: null`), `totp_enabled=false`, and `14/14` verified PNGs (`docs/qa-evidence/2026-12-17/stage11-defense-in-depth/`).
- **In-Progress**: None.
- **Blocked**: None.
- **Next**: Ready for next user milestone (optional carry-forwards: `discovery.rs` `require_docker_user: bool` for hybrid Docker+K8s hosts, and `--ctorigdstport` for port-remapped Docker containers in `DOCKER-USER`).
