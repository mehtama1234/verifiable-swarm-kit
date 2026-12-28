# AGENTS.md — Verifiable Swarm Engineering Rules

All AI agents and contributors working in this repository MUST follow these rules:

## 1. Protected Surfaces & Boring Primitives
- **Never author custom cryptography or bespoke auth protocols.** Use standard library/vetted primitives (`hmac.compare_digest`, OS/cloud KMS, OIDC/WebAuthn SDKs) and route all access decisions through [`PolicyEngine`](src/security/policy.py).
- Changes under `src/security/` or `scripts/policy_gate.py` are **protected surfaces** and require explicit human architectural review.

## 2. Mandatory Denial-of-Wallet & Swarm Defenses
- Every metered, external, or LLM/agent operation MUST wrap execution through [`WalletShield`](src/guards/wallet_shield.py) and [`BoundedAgentLoop`](src/guards/wallet_shield.py):
  - Pre-reserve estimated maximum cost *before* invoking upstream work (no post-hoc billing checks that allow concurrent TOCTOU bursts).
  - Enforce bounded in-flight concurrency, per-tenant spend caps, and `max_steps` loop breakers.

## 3. Parallel Verification & Proof Bundle Gate
- Do not merge feature code evaluated only by the agent that wrote it.
- Run `python3 scripts/policy_gate.py src` and the full adversarial test suite (`python3 -m unittest discover -s tests -v`) before proposing changes.
- Every critical PR must include a **Proof Bundle** (Blast Radius, Invariant Matrix, Adversarial Findings, 60s Rollback Plan).
