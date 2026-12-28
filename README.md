# Verifiable Swarm Kit

> **North Star:** Never let your speed of *generating* software outpace your ability to *prove how it fails*.

A zero-dependency Python 3.12 reference architecture and CI harness for **Zero-Trust AI-Era Systems & Parallel Swarm Engineering**—hardened across two adversarial rounds by independent **Invariant Verifier** and **Adversarial Red-Team** agent swarms (`74` tests + `2` deterministic AST CI gates).

## Architecture Modules

| Path | Purpose |
| :--- | :--- |
| [`AGENTS.md`](AGENTS.md) | Drop-in multi-agent rules locking protected security surfaces, banning custom crypto/auth, and requiring AST-verified Proof Bundles |
| [`src/guards/wallet_shield.py`](src/guards/wallet_shield.py) | `WalletShield` (TOCTOU-proof pre-reservation micro-dollar spend caps, concurrency limits, per-tenant/global kill-switches, monotonic clock clamping, ephemeral-tenant pruning) & `BoundedAgentLoop` (length-prefixed oscillation & `max_steps` breaker) |
| [`src/security/policy.py`](src/security/policy.py) | `PolicyEngine` (centralized deny-by-default short-TTL capability tokens, wildcard bans, immediate `jti` revocation, canonical base64url constant-time verification) |
| [`src/telemetry/audit_chain.py`](src/telemetry/audit_chain.py) | `TamperEvidentAuditLog` (append-only HMAC-SHA256 hash-chained audit ledger detecting payload mutation, deletion, reordering, or tail truncation) & `CanaryTripwireRegistry` (honey-token tripwires triggering fault-isolated token revocation + tenant isolation) |
| [`src/resilience/containment.py`](src/resilience/containment.py) | `SelfHealingCoordinator` (closed-loop `CLOSED`/`OPEN`/single-flight `HALF_OPEN` circuit breaking, deterministic fallback shedding, per-tenant anomaly quarantine, and out-of-band `IncidentPacket` emission without live code rewriting) |
| [`scripts/policy_gate.py`](scripts/policy_gate.py) | Deterministic AST CI gate blocking `eval`/`exec`/`__import__`, `shell=True`, weak hashes (`md5`/`sha1`), unsafe `pickle`/`yaml.load`, `random`, and aliased/reflective import bypasses |
| [`scripts/proof_bundle_gate.py`](scripts/proof_bundle_gate.py) | Mechanical Proof-Bundle CI gate validating [`PROOF_BUNDLE.json`](PROOF_BUNDLE.json) against live Python AST symbols in `tests/`, blocking hallucinated/skipped/hollow tests and enforcing `(st_dev, st_ino)` Separation of Powers |
| [`tests/`](tests/) | Independent Verifier suites (`test_invariants.py`, `test_phase2_invariants.py`) and Adversarial Red-Team suites (`test_redteam_attacks.py`, `test_phase2_redteam.py`) |

## Quickstart

Run all three deterministic gates locally:

```bash
python3 scripts/policy_gate.py src scripts tests
python3 scripts/proof_bundle_gate.py PROOF_BUNDLE.json .
python3 -m unittest discover -s tests -v
```
