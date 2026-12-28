# Verifiable Swarm Kit

> **North Star:** Never let your speed of *generating* software outpace your ability to *prove how it fails*.

A zero-dependency Python 3.12 reference architecture and CI harness for **Zero-Trust AI-Era Systems & Parallel Swarm Engineering**—hardened across **three adversarial rounds** by independent **Invariant Verifier** and **Adversarial Red-Team** agent swarms (`99` tests + `3` deterministic CI gates + scheduled multi-seed chaos/drift hunting).

## Architecture Modules

| Path | Purpose |
| :--- | :--- |
| [`AGENTS.md`](AGENTS.md) | Drop-in multi-agent rules locking protected security surfaces, banning custom crypto/auth, and requiring AST-verified Proof Bundles |
| [`src/guards/wallet_shield.py`](src/guards/wallet_shield.py) | `WalletShield` (TOCTOU-proof pre-reservation micro-dollar spend caps, concurrency limits, per-tenant/global kill-switches, monotonic clock clamping, ephemeral-tenant pruning) & `BoundedAgentLoop` (length-prefixed oscillation & `max_steps` breaker) |
| [`src/security/policy.py`](src/security/policy.py) | `PolicyEngine` (centralized deny-by-default short-TTL capability tokens, wildcard bans, immediate `jti` revocation, canonical base64url constant-time verification) |
| [`src/security/ai_firewall.py`](src/security/ai_firewall.py) | `UntrustedOutputFirewall` (O(1)-stack pre-parse JSON depth guard, duplicate-key & prototype-pollution rejection, IDNA/NAT64-aware HTTPS SSRF blocking, multi-decoded path/flag-injection blocking, and 3-offset Base64/hex/URL secret-exfiltration blocking) |
| [`src/security/crypto_agility.py`](src/security/crypto_agility.py) | `CryptoAgileKeyRing` (RFC 5869 HKDF domain separation, atomic zero-downtime `ACTIVE`/`VERIFY_ONLY`/`REVOKED` key rotation, and monotonic `HMAC-SHA256` -> `HMAC-SHA512` anti-downgrade floor) |
| [`src/telemetry/audit_chain.py`](src/telemetry/audit_chain.py) | `TamperEvidentAuditLog` (append-only HMAC-SHA256 hash-chained audit ledger detecting payload mutation, deletion, reordering, or tail truncation) & `CanaryTripwireRegistry` (honey-token tripwires triggering fault-isolated token revocation + tenant isolation) |
| [`src/resilience/containment.py`](src/resilience/containment.py) | `SelfHealingCoordinator` (closed-loop `CLOSED`/`OPEN`/single-flight `HALF_OPEN` circuit breaking, deterministic fallback shedding, per-tenant anomaly quarantine, and out-of-band `IncidentPacket` emission without live code rewriting) |
| [`src/resilience/chaos_fuzzer.py`](src/resilience/chaos_fuzzer.py) | `DeterministicChaosStream` (SHA-256 counter-mode PRNG) & `ChaosCampaignRunner` (end-to-end fault-injection & adversarial campaign asserting global cross-module invariants) |
| [`scripts/policy_gate.py`](scripts/policy_gate.py) | Deterministic AST CI gate blocking `eval`/`exec`/`__import__`, `shell=True`, weak hashes (`md5`/`sha1`), unsafe `pickle`/`yaml.load`, `random`, and aliased/reflective import bypasses |
| [`scripts/proof_bundle_gate.py`](scripts/proof_bundle_gate.py) | Mechanical Proof-Bundle CI gate validating [`PROOF_BUNDLE.json`](PROOF_BUNDLE.json) against live Python AST symbols in `tests/`, blocking hallucinated/skipped/hollow tests and enforcing `(st_dev, st_ino)` Separation of Powers |
| [`scripts/run_chaos_drift_hunt.py`](scripts/run_chaos_drift_hunt.py) | Continuous architectural drift & multi-seed chaos hunting CLI checking untracked/symlinked modules, AST gates, Proof-Bundle AST evidence, and multi-seed fault-injection campaigns |

## Quickstart

Run all deterministic gates and the multi-seed Chaos & Drift Hunt locally:

```bash
python3 scripts/policy_gate.py src scripts tests
python3 scripts/proof_bundle_gate.py PROOF_BUNDLE.json .
python3 scripts/run_chaos_drift_hunt.py --seeds 1,7,42,2026,9999 --steps 250
python3 -m unittest discover -s tests -v
```
