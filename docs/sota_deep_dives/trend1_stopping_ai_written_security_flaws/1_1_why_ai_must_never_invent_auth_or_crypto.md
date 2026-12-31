# Subtrend 1.1: Why AI Must Never Invent Its Own Login, Encryption, or Permission Code

> **Trend 1: Stopping AI Agents from Writing Their Own Security Rules & Backdoors**  
> **Plain-English Thesis:** Language models are trained to produce code that *looks* complete and passes happy-path login tests, not code that survives mathematical edge cases, timing leaks, or token-encoding tricks. Whenever an AI coding assistant writes custom token parsers, bespoke signature schemes, or scattered `if user.is_admin` checks, it quietly reintroduces bugs that security engineers spent thirty years eliminating. The only reliable architecture is strict delegation: lock authentication, key derivation, and authorization behind vetted, standard primitives and short-lived, single-task passes that expire in minutes and never accept wildcards.

---

## 1. The Exact Problem

Until 2025, writing a working authentication server or cryptographic handshake imposed a natural learning barrier: an engineer who did not understand byte padding, replay windows, or constant-time comparisons usually could not get the code to compile and interoperate. Generative coding tools removed the barrier to *producing* security code without supplying the knowledge needed to *see how it fails*.

Across 2025 and 2026 security audits of AI-generated applications and Model Context Protocol (MCP) tool servers, the same failure modes appeared repeatedly:

- **Plausible-looking signature bugs:** AI-generated Base64 token verifiers routinely accept trailing padding characters (`=`), unused non-zero trailing bits, or alternate URL-unsafe alphabets—allowing an attacker to mutate a valid token string into a "new" string that bypasses replay caches while decoding to the exact same bytes.
- **Timing leaks and type confusion:** AI-written comparison helpers use standard `==` string equality (leaking signature bytes via microsecond response-time differences) or parse JSON claims without rejecting boolean-as-integer confusion (`True == 1` in Python) and duplicate JSON keys (`{"role": "viewer", "role": "admin"}`).
- **Missing or wide-open tool permissions:** In the first 60 days of 2026 alone, more than **30 CVEs** were disclosed across public MCP servers and agent tool adapters—driven by absent authentication, wildcard scope grants (`*`), and scattered permission checks that protected the front door while leaving internal helper routes wide open (such as `CVE-2026-26118` privilege escalation in Azure MCP Server and `CVE-2026-27825` unauthenticated remote code execution in `mcp-atlassian`).
- **Long-lived static keys handed to autonomous agents:** Teams paste 90-day API keys into agent environment variables so the agent can call Slack, GitHub, or cloud billing APIs—meaning one indirect prompt injection gives the attacker full account control across every resource that key can touch.

---

## 2. Why It Is Hard

Stopping teams and coding agents from improvising broken security logic is difficult for four structural reasons:

1. **Broken Encryption Passes 100% of Functional Tests:** A login endpoint signed with a weak hash (`MD5` or raw unsalted `SHA-1`), checked with non-constant-time `==`, or encrypted with a reused nonce logs valid users in and blocks random passwords on every unit test. Standard QA cannot distinguish battle-tested cryptography from an amateur imitation.
2. **Agents Need Sub-Permissions That Shrink Step by Step:** Traditional user sessions represent one human clicking buttons. An autonomous planner agent spawns three research sub-agents, which call ten external tools. Standard OAuth static scopes were not designed to carve a 15-minute parent pass into a 3-minute child pass with a \$0.05 spending cap and instant cascade revocation if the parent misbehaves.
3. **Key Rotation Under Live Multi-Agent Traffic:** If an active signing key must be rotated during an incident, dropping the old key immediately crashes healthy in-flight agent tasks, while keeping old keys active for new signatures defeats the rotation. Safe rotation requires strict key states (`ACTIVE` for signing, `VERIFY_ONLY` for in-flight grace windows, and `REVOKED` for immediate kill) plus an anti-downgrade floor so an attacker cannot trick the service into falling back from `HMAC-SHA512` to a weaker algorithm.
4. **Static Linters Miss Aliased and Reflective Bypasses:** Simple grep rules banning `eval()` or `md5()` are trivial for an agent (or attacker) to route around via `getattr(hashlib, "m" + "d5")`, `hashlib.new("sha1")`, or aliased module imports (`import subprocess as sp`).

---

## 3. SOTA Research & Approaches (2024–2026)

Modern production systems solve this by banning custom security math at the syntax tree (AST) level and centralizing identity, key derivation, and authorization behind three narrow, auditable primitives:

| Defense Layer | Plain-English Mechanism | 2024–2026 Standards & Precedents | Failure Class Eliminated |
| :--- | :--- | :--- | :--- |
| **1. AST Policy Gates Against Bespoke Crypto & Eval** | Parse every Python/TypeScript file into its abstract syntax tree in CI; block weak hashes (`md5`, `sha1`), `eval`/`exec`, `pickle`, `shell=True`, `random` (non-cryptographic RNG), and reflective `getattr` / `__import__` bypasses before tests even run. | Semgrep custom AST rules; OWASP LLM/AISVS 2025–2026 controls; `verifiable-swarm-kit` `scripts/policy_gate.py`. | Stops AI-generated code from shipping weak hashes, shell injection sinks, or predictable random nonces. |
| **2. RFC 5869 Key Derivation & State-Machine Key Rings** | Derive separate, mathematically isolated subkeys for every subsystem and purpose from one high-entropy root key using **RFC 5869 HKDF**, and manage rotation via `ACTIVE -> VERIFY_ONLY -> REVOKED` states with a one-way algorithm strength floor. | IETF **RFC 5869** (HKDF); cloud KMS envelope hierarchies (AWS KMS, Google Tink, `libsodium`). | Prevents a leaked or abused token in one subsystem from forging receipts in another; enables zero-downtime key rotation. |
| **3. Short-Lived Capability Passes & Monotonic Attenuation** | Issue deny-by-default passes (`<= 15 minutes` TTL) tied to an exact tenant and explicit action list (banning `*` wildcards). Sub-agents only receive **strictly narrower** passes (subset of actions, shorter TTL, smaller dollar budget), and revoking any ancestor pass instantly invalidates the entire tree. | Macaroons / Biscuit capability tokens; Zanzibar / Cedar policy engines; IETF `draft-das-multi-agent-authority-control-00` (Oct 2026). | Eliminates long-lived static agent API keys, privilege escalation across sub-agents, and orphaned sub-agent permissions. |
| **4. Canonical Unpadded Encoding & Constant-Time Checks** | Re-encode decoded Base64URL bytes back to canonical unpadded strings before verifying signatures with `hmac.compare_digest` over UTF-8 bytes, and reject duplicate JSON keys before schema parsing. | RFC 4648 §5 canonical Base64URL; constant-time MAC verification best practices. | Stops token string malleability, replay-cache evasion, timing side-channels, and duplicate-key JSON smuggling. |

---

## 4. Startup & Industry Landscape — Who Plays Here & Where Gaps Remain

Between 2025 and late 2026, agent identity, secret custody, and code-security enforcement split across four commercial categories:

| Category | Notable Startups & Incumbents (2025–2026) | What They Do Well | Where Gaps Still Remain |
| :--- | :--- | :--- | :--- |
| **Non-Human & Agent Identity** | **Astrix Security** (acquired by Cisco), **Oasis Security**, **Teleport**, **WorkOS**, **Auth0 / Okta** (Auth for GenAI) | Discovery of shadow service accounts, OAuth brokerage for human-to-agent login, enterprise SSO lifecycle. | Most enterprise IAM tools still mint session-level OAuth tokens rather than per-subagent attenuated capability trees with micro-dollar budget carving. |
| **Authenticated Agent Tool Calling** | **Arcade.dev**, **Composio**, **Speakeasy**, **Runlayer** | Managed OAuth vaults and typed tool wrappers so raw SaaS API tokens are not pasted directly into LLM prompts. | Hosted tool brokers protect third-party SaaS credentials, but do not stop an application's *own* AI-generated backend code from introducing broken internal auth or weak crypto. |
| **Centralized Policy Engines** | **Styra (OPA)**, **AWS Cedar / Verified Permissions**, **Permify**, **AuthZed (SpiceDB)** | Deterministic, auditable authorization rules decoupled from handler code. | Require developers to route every tool call through a single unbypassable gateway—if an agent calls a Python function directly, policy files on the side are bypassed. |
| **AST & Code Supply-Chain Scanners** | **Semgrep**, **Socket**, **Snyk**, **Trail of Bits**, **Backslash Security** | Catching dangerous APIs, malicious package updates, and IDE/endpoint coding-agent misconfigurations. | Commercial scanners flag known bad patterns, but rarely enforce cryptographic proof that every protected module has disjoint invariant + red-team test coverage before merge. |

---

## 5. What Actually Works vs. Hype & Proxy-Gap

### What Actually Works (Caught Real Bugs in Our Own Builds)
1. **Canonical Base64URL Re-Encoding Caught Token Malleability:** During our Phase 1 Red-Team audit (`tests/test_redteam_attacks.py`), Python's standard `urlsafe_b64decode` silently ignored extra padding characters and non-zero unused trailing bits—meaning two different token strings could represent the exact same signed bytes. Re-encoding decoded bytes and requiring exact byte-for-byte canonical match closed that malleability gap completely.
2. **AST Tracking Caught Aliased & Reflective Bypasses:** Early static checks that looked only for direct `eval(` or `hashlib.md5(` calls were bypassed by Red-Team fixtures using `from hashlib import md5 as h`, `hashlib.new("md5")`, and `getattr(__builtins__, "exec")`. Teaching the AST gate to resolve import aliases, `hashlib.new` string literals, and reflection sinks blocked all three evasion routes.
3. **Full Ancestor Revocation Walk Caught Grandchild Token Survival:** In Phase 5 (`tests/test_phase5_redteam.py`), revoking a parent token directly inside `PolicyEngine` while checking only immediate delegation state allowed a *grandchild* delegated token to keep spending until expiry. Walking every ancestor `jti` against `PolicyEngine.is_token_revoked` on every call closed the bypass.

### Where the Hype Breaks Down
- **"Ask an LLM Security Reviewer to Audit Your Auth Code":** Language models reviewing AI-written auth code share the exact same blind spots as the model that wrote it—routinely praising clean variable names while missing sub-second clock-boundary TTL escalation or non-ASCII `compare_digest` `TypeError` crashes.
- **"Prompt Instructions Are Enough to Restrict Agent Permissions":** Telling an agent in its system prompt *"Only read records for tenant A; never call delete"* has zero security value. Permissions must be enforced deterministically in code outside the model's context window.

---

## 6. Open Frontier Challenges (What Still Needs to Be Solved)

1. **Cross-Language AST Purity Across Polyglot Repos:** Enforcing reflection-proof AST bans in pure Python is clean because Python ships `ast` in its standard library; enforcing equivalent zero-bypass guarantees across mixed Rust, C++, Go, TypeScript, and WebAssembly agent plugins requires unified multi-language IR verification.
2. **Standardizing Cross-Vendor Capability Attenuation Over MCP:** While IETF drafts (`draft-das-multi-agent-authority-control-00`, Oct 2026) and OWASP MCP guidelines define patterns for delegated agent authority, commercial MCP clients and third-party SaaS servers still lack one universal wire format for attenuated, budget-carved capability passes.
3. **Machine-Checked Formal Proofs of Policy & Delegation Kernels:** Adversarial unit tests and property fuzzing catch implementation bugs, but formally proving the core capability-attenuation and key-ring state machines in **Lean 4** or **TLA+** remains the gold standard for high-assurance certification.

---

## 7. What We Built & Measured Results (With Honesty Boundaries)

Measured directly in `/home/antigravity/verifiable-swarm-kit` (`v14.0.0`):

| Component | Implementation Module | Measured Result (`v14.0.0`) | Explicit Honesty Boundary |
| :--- | :--- | :--- | :--- |
| **Deny-by-Default Capability Engine** | `src/security/policy.py` (`PolicyEngine`) | Enforces `<= 900s` max TTL, bans `*` wildcards, constant-time UTF-8 tenant isolation, canonical Base64URL check, instant `jti` revocation (`INV-POLICY-02`). | Pure-Python HMAC capability tokens in-process; external OIDC/WebAuthn user login still delegates to an upstream IdP in production deployments. |
| **RFC 5869 Key Ring & Rotation** | `src/security/crypto_agility.py` (`CryptoAgileKeyRing`) | Domain-separated HKDF subkeys, atomic 40-thread `ACTIVE / VERIFY_ONLY / REVOKED` rotation, monotonic `HMAC-SHA256 -> HMAC-SHA512` anti-downgrade floor (`INV-CRYPTO-06`). | Uses Python 3.12 stdlib `hashlib`/`hmac` (`OpenSSL`-backed); does not claim hardware HSM physical tamper resistance. |
| **Monotonic Sub-Agent Delegation** | `src/runtime/swarm_consensus.py` (`AttenuatedDelegationAuthority`) | Enforces strict scope subsetting, `math.ceil` sub-second TTL clamping, carved micro-dollar budgets, fan-out/depth caps, and full-ancestor cascade revocation (`INV-CONSENSUS-COCKPIT-10`). | Verified in-memory across multi-thread swarm tests; distributed multi-node token revocation requires shared consensus or short TTL bounds. |
| **Deterministic AST Policy Gate** | `scripts/policy_gate.py` | Scans `100%` of `src/`, `scripts/`, and `tests/` (`0` violations across `86` tracked modules) in `< 1s`, blocking `eval`/`exec`, `md5`/`sha1`, `pickle`, `shell=True`, `random`, and reflective aliases (`INV-CHAOS-GATE-07`). | Static Python 3.12 AST gate; C-extension or external binary behavior is outside Python AST scope (handled instead by our zero-dependency rule). |

---

## 8. Key Takeaways & Disproof Conditions

- **Core Takeaway:** Never let an AI write custom authentication, encryption, or scattered permission checks. Ban dangerous primitives mechanically in the AST, derive per-purpose subkeys via RFC 5869 HKDF, and require every agent and sub-agent to carry a short-lived, scope-narrowed capability pass verified at a single unbypassable gateway.
- **Disproof Conditions:** This architecture fails its own contract if: (a) any Python file containing an aliased `md5`/`eval`/`shell=True` call passes `python3 scripts/policy_gate.py src scripts tests`, (b) any mutated padding or trailing-bit variant of a signed capability token is accepted by `PolicyEngine.authorize`, or (c) any sub-agent delegated pass retains validity or spending power 1 millisecond after its parent or grandparent token is revoked.
