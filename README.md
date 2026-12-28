# Verifiable Swarm Kit

> **North Star 1.0:** Never let your speed of *generating* software outpace your ability to *prove how it fails*.
> **North Star 2.0:** Every runtime decision, cross-organization swarm handshake, and post-incident repair must carry a cryptographic proof of invariant compliance — turning live production drift and attacks into permanent, mechanically verified immunity.

A zero-dependency Python 3.12 reference architecture, MCP/HTTP runtime guard, and CI harness for **Zero-Trust AI-Era Systems & Parallel Swarm Engineering**—hardened across **eleven adversarial rounds** by independent **Invariant Verifier** and **Adversarial Red-Team** agent swarms (`253` tests + `10` deterministic CI gates + `139+` uncovered & patched exploit classes/vectors).

## Architecture Modules

| Path | Purpose |
| :--- | :--- |
| [`AGENTS.md`](AGENTS.md) & [`.github/CODEOWNERS`](.github/CODEOWNERS) | Multi-agent rules and GitHub CODEOWNERS locking protected security surfaces, banning custom crypto/auth, and requiring AST-verified Proof Bundles |
| [`src/runtime/mcp_http_adapter.py`](src/runtime/mcp_http_adapter.py) | `SovereignMcpJsonRpcAdapter` & `SovereignHttpWebhookGuard` (drop-in MCP JSON-RPC 2.0 & replay-protected `whsig1` HTTP middleware enforcing symmetric Bearer/tenant binding, scope-filtered `tools/list`, pre-return fail-closed durable `fsync`, and secret-redacted errors) |
| [`src/runtime/sovereign_swarm_orchestrator.py`](src/runtime/sovereign_swarm_orchestrator.py) | `SovereignSwarmOrchestrator` (unified Phase 1–11 sovereign runtime enforcing 7-subsystem secret sync, Layer-6 atomic human step-up consumption, sub-swarm carved budgets, live canary routing, 7-layer gateway execution, shadow postconditions, cold-start receipt restoration, and direct forensic counterexample synthesis) |
| [`src/runtime/shadow_verifier.py`](src/runtime/shadow_verifier.py) | `LiveShadowInvariantVerifier` (runtime postconditions, alias-normalized cross-tenant output bleed & multi-chunk secret/prompt-worm blocking, metered dual-execution shadow equivalence, automatic `0ms` canary rollback, and single-use `runtime:shadow-proof-v1` receipts) |
| [`src/telemetry/durable_sink.py`](src/telemetry/durable_sink.py) | `DurableAppendOnlyAuditSink` (`0o600` owner-only `O_NOFOLLOW` `fsync`-durable JSONL audit ledger with cold-start HMAC chain hydration and mid-run truncation/unlink/inode-swap detection) |
| [`src/security/federated_handshake.py`](src/security/federated_handshake.py) | `FederatedSwarmTrustBroker` (directional HKDF-SHA512 cross-org/MCP bilateral `fed1` envelopes, remote Proof-Bundle posture pinning, per-peer anti-replay, multi-chunk/hex prompt-worm auto-revocation, and deep `UNTRUSTED_EXTERNAL` Biba quarantine) |
| [`src/resilience/canary_drift_sentinel.py`](src/resilience/canary_drift_sentinel.py) | `RuntimeCanaryDriftSentinel` (SemVer 2.0.0 §11 anti-downgrade, quota-guarded single-use HMAC `CanaryRoutingTicket`s, Winsorized exact integer sum cross-multiplication, stage-local window isolation, graceful sibling completion, and `0ms` atomic rollback) |
| [`src/resilience/immunity_synthesizer.py`](src/resilience/immunity_synthesizer.py) | `CounterexampleImmunitySynthesizer` (split-brain-proof triage/forensic lineage verification, AST-whitelisted offline regression test synthesis, and live-executed 3-role BFT quorum immunity closure) |
| [`src/runtime/reference_swarm_app.py`](src/runtime/reference_swarm_app.py) | `VerifiableReferenceSwarmApp` (Phase 1–7 multi-agent coordinator composing planner root grants, Biba memory taint barriers, subagent scope/TTL/budget attenuation, 7-layer gateway execution, DNS-pinned egress, HKDF BFT release quorums, and time-travel forensic replay) |
| [`src/runtime/secure_gateway.py`](src/runtime/secure_gateway.py) | `ZeroTrustExecutionGateway` (unbypassable 7-layer execution kernel enforcing Auth -> Canary -> Firewall -> Loop -> Pre-Reservation -> Containment -> Audit + single-use `CryptoAgileKeyRing`-sealed receipts) |
| [`src/runtime/swarm_consensus.py`](src/runtime/swarm_consensus.py) | `AttenuatedDelegationAuthority` (monotonic sub-swarm scope/TTL/budget attenuation + cascading & out-of-band ancestor revocation) & `VerificationQuorumGate` (anti-Sybil BFT Separation-of-Powers release quorum with highest-precedence security veto) |
| [`src/security/human_approval_gate.py`](src/security/human_approval_gate.py) | `HumanEscalationGate` (isolated human HKDF-SHA512 subkeys, review dwell-time & comprehension-phrase anti-rubber-stamping, 2-person `CRITICAL_IRREVERSIBLE` dual control, atomic `DENY` vetoes, and subject/revocation-checked single-use receipts) |
| [`src/security/release_attester.py`](src/security/release_attester.py) | `HermeticReleaseBundleAttester` (BFT-quorum-bound deterministic PAX tar release bundling, authenticate-before-parse MAC verification, live tree/Proof-Bundle digest recomputation, and tar-slip/tar-bomb-proof extraction) |
| [`src/security/agent_identity.py`](src/security/agent_identity.py) | `AgentIdentityBroker` & `AgentSigningCredential` (zero-shared-secret per-agent RFC 5869 HKDF-SHA512 subkey derivation, permanent role binding, one-time ceremony challenge nonces, and authenticated canonical `asig1` envelopes) |
| [`src/security/egress_broker.py`](src/security/egress_broker.py) | `ZeroTrustEgressBroker` (DNS-rebinding-proof single-resolution IP pinning, RFC 9110 header-smuggling & `;` path-matrix defense, outbound binary/hex/Base64 secret scanning, authenticated redirect re-pinning, and single-use `EgressGrant`s) |
| [`src/security/memory_guard.py`](src/security/memory_guard.py) | `ZeroTrustMemoryGuard` (sealed tenant-isolated swarm memory enforcing Biba `MemoryTrustTier` taint barriers, finite TTL decay, and NFKC/NFKD/Cf/ChatML/Llama/Base64/hex stored prompt-injection blocking) |
| [`src/guards/wallet_shield.py`](src/guards/wallet_shield.py) | `WalletShield` (TOCTOU-proof pre-reservation micro-dollar spend caps, concurrency limits, per-tenant/global kill-switches, monotonic clock clamping, ephemeral-tenant pruning) & `BoundedAgentLoop` (length-prefixed oscillation & `max_steps` breaker) |
| [`src/security/policy.py`](src/security/policy.py) | `PolicyEngine` (centralized deny-by-default short-TTL capability tokens, wildcard bans, immediate `jti` revocation, canonical base64url constant-time verification) |
| [`src/security/ai_firewall.py`](src/security/ai_firewall.py) | `UntrustedOutputFirewall` (O(1)-stack pre-parse JSON depth guard, duplicate-key & prototype-pollution rejection, IDNA/NAT64-aware HTTPS SSRF blocking, multi-decoded path/flag-injection blocking, and 3-offset Base64 + 0/1-nibble hex secret-exfiltration blocking) |
| [`src/security/crypto_agility.py`](src/security/crypto_agility.py) | `CryptoAgileKeyRing` (RFC 5869 HKDF domain separation, atomic zero-downtime `ACTIVE`/`VERIFY_ONLY`/`REVOKED` key rotation, and monotonic `HMAC-SHA256` -> `HMAC-SHA512` anti-downgrade floor) |
| [`src/security/provenance.py`](src/security/provenance.py) | `GovernanceProvenanceVerifier` (SLSA-style SHA-256 governance manifest sealing/verification detecting byte edits, missing files, symlinks, and shadow files including inside `__pycache__`) |
| [`src/telemetry/audit_chain.py`](src/telemetry/audit_chain.py) | `TamperEvidentAuditLog` (append-only HMAC-SHA256 hash-chained audit ledger with cold-start `restore_verified_entries`) & `CanaryTripwireRegistry` (honey-token tripwires triggering fault-isolated token revocation + tenant isolation) |
| [`src/telemetry/forensic_replay.py`](src/telemetry/forensic_replay.py) | `DeterministicForensicReplayer` (TOCTOU-free hash-verified time-travel `up_to_seq` ledger replay, post-containment & low-and-slow silent-attacker detection, unattested cold-start execution detection, and sealed forensic reports) |
| [`src/resilience/containment.py`](src/resilience/containment.py) | `SelfHealingCoordinator` (closed-loop `CLOSED`/`OPEN`/single-flight `HALF_OPEN` circuit breaking, deterministic fallback shedding, per-tenant anomaly quarantine, and out-of-band `IncidentPacket` emission) |
| [`src/resilience/offline_triage.py`](src/resilience/offline_triage.py) | `OfflineIncidentTriager` (pre-triage audit chain verification, NFKC/ANSI-OSC/C1/BiDi/zero-width/secret/prompt-injection telemetry sanitization, and `OFFLINE_STAGING_ONLY` sealed bundles) |
| [`src/resilience/chaos_fuzzer.py`](src/resilience/chaos_fuzzer.py) | `DeterministicChaosStream` (SHA-256 counter-mode PRNG) & `ChaosCampaignRunner` (end-to-end fault-injection & adversarial campaign asserting global cross-module invariants) |
| [`scripts/vsk_cli.py`](scripts/vsk_cli.py) & [`scripts/pep517_backend.py`](scripts/pep517_backend.py) | Unified `vsk` CLI (`verify`, `cockpit`, `scaffold`, `install-hooks`, `build-release`, `build-wheel`) and air-gapped zero-dependency reproducible PEP 517 / PEP 660 build backend ([`pyproject.toml`](pyproject.toml)) |
| [`scripts/policy_gate.py`](scripts/policy_gate.py) | Deterministic AST CI gate blocking `eval`/`exec`/`__import__`, `shell=True`, weak hashes (`md5`/`sha1`), unsafe `pickle`/`yaml.load`, `random`, and aliased/reflective import bypasses |
| [`scripts/supply_chain_gate.py`](scripts/supply_chain_gate.py) | Supply-chain & workflow CI gate blocking `pull_request_target`, `write-all` / `*: write`, floating action refs, `curl \| bash` / `<(curl)`, `${{ github.event.* }}` injection, unowned `CODEOWNERS`, and unpinned `requirements*.txt` / `pyproject.toml` |
| [`scripts/proof_bundle_gate.py`](scripts/proof_bundle_gate.py) | Mechanical Proof-Bundle CI gate validating [`PROOF_BUNDLE.json`](PROOF_BUNDLE.json) against live Python AST symbols in `tests/`, blocking hallucinated/skipped/hollow tests and enforcing `(st_dev, st_ino)` Separation of Powers |
| [`scripts/run_chaos_drift_hunt.py`](scripts/run_chaos_drift_hunt.py) | Continuous architectural drift & multi-seed chaos hunting CLI checking untracked/symlinked modules, AST gates, Proof-Bundle AST evidence, and multi-seed fault-injection campaigns |
| [`scripts/verify_release_quorum.py`](scripts/verify_release_quorum.py) | Brokered BFT pre-deploy release quorum gate binding isolated `BUILDER`, `INDEPENDENT_VERIFIER`, and `ADVERSARIAL_REDTEAM` credentials to the live governed repository tree SHA-256 and `PROOF_BUNDLE.json` SHA-256 |
| [`scripts/verify_sovereign_capstone.py`](scripts/verify_sovereign_capstone.py) | Full Phase 1–10 Sovereign North Star capstone gate CLI (`--self-test`) exercising `SovereignSwarmOrchestrator`, `LiveShadowInvariantVerifier`, 2-human dual control, federated Biba quarantine, shadow-triggered canary rollback, and direct forensic immunity synthesis |
| [`scripts/run_reference_swarm_demo.py`](scripts/run_reference_swarm_demo.py) | End-to-end Phase 1–7 Reference Swarm live verification CLI (`--self-test`) exercising attenuated multi-agent execution, DNS-rebinding & Biba blocks, Red-Team vetoes, and time-travel forensic replay |
| [`scripts/run_north_star_v2_demo.py`](scripts/run_north_star_v2_demo.py) | End-to-end Phase 9 North Star 2.0 live verification CLI (`--self-test`) exercising cross-org federated handshakes & worm auto-revocation, canary drift auto-rollback, and closed-loop counterexample immunity |
| [`scripts/scaffold_verifiable_project.py`](scripts/scaffold_verifiable_project.py) | Drop-in commit-zero verifiable project scaffolder CLI (`--target <dir> --project-name <slug>` / `--self-test`) bootstrapping AST, supply-chain, Proof-Bundle, drift, and Verifier/Red-Team test gates |
| [`scripts/export_proof_cockpit.py`](scripts/export_proof_cockpit.py) | XSS-hardened Competence-Amplification Proof Cockpit HTML exporter compiling verified `PROOF_BUNDLE.json` + live chaos telemetry for human review |

## Quickstart & Zero-Dependency Installation

Install offline (`pip install --no-build-isolation --no-deps .`), install the local `pre-push` gate hook, and run all 10 deterministic gates + the 253-test Verifier & Red-Team suite:

```bash
pip install --no-build-isolation --no-deps .
python3 scripts/vsk_cli.py install-hooks
python3 scripts/vsk_cli.py verify
python3 scripts/run_chaos_drift_hunt.py --seeds 1,7,42,2026,9999 --steps 250
python3 scripts/verify_release_quorum.py --self-test
python3 scripts/run_reference_swarm_demo.py --self-test
python3 scripts/scaffold_verifiable_project.py --self-test
python3 scripts/run_north_star_v2_demo.py --self-test
python3 scripts/verify_sovereign_capstone.py --self-test
python3 scripts/vsk_cli.py cockpit --output /tmp/north_star_cockpit.html
python3 -m unittest discover -s tests -v
```
