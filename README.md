# Verifiable Swarm Kit

> **North Star:** Never let your speed of *generating* software outpace your ability to *prove how it fails*.

A zero-dependency Python 3.12 reference starter kit for **Zero-Trust AI-Era Systems & Parallel Swarm Engineering**—hardened through independent **Invariant Verifier** and **Adversarial Red-Team** agent swarms.

## What's Inside

| Path | Purpose |
| :--- | :--- |
| [`AGENTS.md`](AGENTS.md) | Drop-in multi-agent rules locking protected security surfaces, banning custom crypto/auth, and requiring Proof Bundles |
| [`src/guards/wallet_shield.py`](src/guards/wallet_shield.py) | `WalletShield` (TOCTOU-proof pre-reservation micro-dollar spend caps, concurrency limits, per-tenant/global kill-switches, monotonic clock clamping, ephemeral-tenant pruning) & `BoundedAgentLoop` (length-prefixed oscillation & `max_steps` breaker) |
| [`src/security/policy.py`](src/security/policy.py) | `PolicyEngine` (centralized deny-by-default short-TTL capability tokens, wildcard bans, immediate `jti` revocation, canonical base64url constant-time verification) |
| [`scripts/policy_gate.py`](scripts/policy_gate.py) | Deterministic AST CI gate blocking `eval`/`exec`/`__import__`, `shell=True`, weak hashes (`md5`/`sha1`), unsafe `pickle`/`yaml.load`, `random`, and aliased/reflective import bypasses |
| [`tests/test_invariants.py`](tests/test_invariants.py) | `24` formal invariant tests authored by an independent Verifier subagent |
| [`tests/test_redteam_attacks.py`](tests/test_redteam_attacks.py) | `20` adversarial exploit & 40-thread concurrency tests authored by an independent Red-Team subagent |

## Quickstart

Run the deterministic AST policy gate and the full Verifier + Red-Team test suite:

```bash
python3 scripts/policy_gate.py src scripts tests
python3 -m unittest discover -s tests -v
```
