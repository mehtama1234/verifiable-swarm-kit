# Security Policy & Zero-Trust Verification Contract

## Supported Release Line

| Version | Supported | Runtime Baseline | Third-Party Dependencies |
| :--- | :--- | :--- | :--- |
| `2.0.x` (`main`) | Yes | Python `>= 3.12` | `0` (100% Python Standard Library) |
| `< 2.0.0` | No | Superseded by North Star 2.0 Sovereign Baseline | `0` |

## Non-Negotiable Security Guardrails

1. **Boring Cryptographic Primitives Only**: All signatures, domain-separated subkeys, and hash chains rely exclusively on Python 3.12 standard-library `hmac`, `hashlib.sha256` / `sha512`, `hmac.compare_digest`, RFC 5869 HKDF, and `secrets`. Custom cryptographic math, `eval`/`exec`/`__import__`, `pickle`, `shell=True`, `md5`/`sha1`, and `random` are mechanically blocked by `scripts/policy_gate.py`.
2. **Fail-Closed Denial-of-Wallet & Loop Containment**: Every metered call reserves worst-case micro-dollar budget under `WalletShield` prior to handler execution and enforces per-session `BoundedAgentLoop` step ceilings.
3. **Zero-Trust Execution, Live Shadow Postconditions & Biba Memory Taint**: Every tool invocation traverses `ZeroTrustExecutionGateway` and `LiveShadowInvariantVerifier` before returning data to callers; cross-organization envelopes are quarantined at `MemoryTrustTier.UNTRUSTED_EXTERNAL`.
4. **Anti-Rubber-Stamp Human Dual Control & BFT Release Quorums**: `HIGH` and `CRITICAL` mutations require dwell-enforced human step-up receipts consumed atomically at Layer 6; release archives require 3-role anti-Sybil BFT quorum attestation (`BUILDER`, `VERIFIER`, `RED_TEAM`) verified before tar parsing.

## Offline Verification Ceremony

Run the complete deterministic verification suite locally with zero network access:

```bash
python3 scripts/vsk_cli.py verify
python3 -m unittest discover -s tests -v
```

## Deterministic Emergency Rollback (`<= 30s`)

1. Trip global or tenant kill-switch: `shield.trip_kill_switch(None)`
2. Cascade-revoke delegated sub-swarm trees: `authority.revoke_cascade(root_token_id)`
3. Rotate agent identity and human approver epochs:
   - `broker.rotate_epoch(invalidate_previous_epochs=True)`
   - `human_gate.rotate_approver_epoch(invalidate_previous_epochs=True)`
4. Revoke compromised external federated peer domains: `fed_broker.revoke_peer(peer_domain)`
5. Revert repository commit atomically: `git revert --no-edit HEAD`

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately via GitHub Security Advisories (`Security -> Advisories -> Report a vulnerability`) rather than public issues, including a minimal deterministic reproduction test case.
