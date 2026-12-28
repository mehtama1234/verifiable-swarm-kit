# AGENTS.md — Verifiable Swarm Engineering Rules

All AI agents and contributors working in this repository MUST follow these rules:

## 1. Protected Surfaces & Boring Primitives
- **Never author custom cryptography or bespoke auth protocols.** Use standard library/vetted primitives (`hmac.compare_digest`, RFC 5869 HKDF via [`CryptoAgileKeyRing`](src/security/crypto_agility.py), OS/cloud KMS, OIDC/WebAuthn SDKs) and route all access decisions through [`PolicyEngine`](src/security/policy.py).
- Validate all untrusted LLM/agent JSON outputs and tool arguments through [`UntrustedOutputFirewall`](src/security/ai_firewall.py) before execution.
- Changes under `src/security/`, `src/telemetry/`, `scripts/policy_gate.py`, `scripts/proof_bundle_gate.py`, or `scripts/run_chaos_drift_hunt.py` are **protected surfaces** and require explicit human architectural review.

## 2. Mandatory Denial-of-Wallet, Canary & Self-Healing Defenses
- Every metered, external, or LLM/agent operation MUST wrap execution through [`WalletShield`](src/guards/wallet_shield.py), [`BoundedAgentLoop`](src/guards/wallet_shield.py), and [`SelfHealingCoordinator`](src/resilience/containment.py).
- Record privileged actions and canary tripwire checks into [`TamperEvidentAuditLog`](src/telemetry/audit_chain.py) & [`CanaryTripwireRegistry`](src/telemetry/audit_chain.py).
- Self-healing must use deterministic containment/fallbacks—never hot-patching unverified AI code into live production.

## 3. Parallel Verification, Zero Drift & Mechanical Proof-Bundle Gate
- Do not merge feature code evaluated only by the agent that wrote it.
- Every `.py` module under `src/` and `scripts/` must be tracked in [`PROOF_BUNDLE.json`](PROOF_BUNDLE.json) with live, disjoint Invariant Verifier and Adversarial Red-Team test references. Verify all four gates pass before proposing changes:
  1. `python3 scripts/policy_gate.py src scripts tests`
  2. `python3 scripts/proof_bundle_gate.py PROOF_BUNDLE.json .`
  3. `python3 scripts/run_chaos_drift_hunt.py --seeds 1,7,42,2026,9999 --steps 250`
  4. `python3 -m unittest discover -s tests -v`
