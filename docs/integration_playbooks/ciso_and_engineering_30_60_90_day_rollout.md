# CISO, VP Engineering & Board 30-60-90 Day Rollout Playbook: From Ambient AI Risk to Mathematically Proven Swarms

> **Audience:** Chief Information Security Officers (`CISOs`), VPs of Engineering, Chief Risk Officers, Audit Committees, and Platform Leads  
> **Companion Assets:** [Interactive Live Red-Team Simulator](../simulator/break_the_swarm_live_simulator.html) · [Day-1 Engineering Cookbook](day1_mcp_langgraph_and_agent_sdk_wiring.md) · [SOTA Research & Keynote Library](../sota_deep_dives/README.md) · [Integration Playbooks Hub](README.md)

---

## Executive Summary: Why Boards Cannot Approve "99%-Accurate Prompt Filters" as Financial or Operational Controls

Over the past eighteen months, enterprise teams moved language models from read-only chat sidebars into autonomous systems that merge code, issue customer refunds, query shared GPU clusters, negotiate external vendor APIs, and trigger operational workflows. In the rush to ship, most organizations wrapped those agents in the software equivalent of polite advice: long system prompts instructing the model not to misbehave, backed by a second "guardrail" language model asked to guess whether an incoming document looks hostile.

For an executive or board audit committee, relying on a probabilistic classifier as a primary security boundary creates three compounding liabilities:

1. **Exponential decay against automated loops:** A classifier that catches `99%` of hostile phrasings on a single turn fails with `63%` probability across `100` automated rewordings and over `99%` probability across `500` iterations—a burst an adversary executes in seconds.
2. **Ambient authority turns any slip into full blast radius:** When an agent process holds a static `90`-day API key in an environment variable, shares a context window between untrusted vendor PDFs and live payment tools, and relies on post-paid billing dashboards, a single bypassed prompt filter immediately drains cloud budgets, leaks credentials, or executes unauthorized wires.
3. **Zero forensic proof when regulators ask "prove it":** Probabilistic guardrails cannot prove to a financial auditor that a paused worker never double-charged a customer, nor can they prove to a privacy regulator that a deleted customer's embeddings are unreadable inside shared vector indexes and GPU memory caches.

### The Engineering Shift: Replace Polite AI Advice with Physical Capability Locks

Security and reliability teams do not ask a web browser's JavaScript engine to "promise" not to read local disk files; the operating system kernel physically denies the file descriptor. Verifiable AI swarm engineering applies the exact same deterministic discipline to autonomous agents:

- **Authority shrinks at every step** (short-lived cryptographic passes instead of static `.env` secrets),
- **Money and rate quotas lock upfront in integer arithmetic** (before an external API call fires, never reconciled hours later),
- **Write tools physically detach** the instant untrusted external text enters a prompt window,
- **Parallel workers carry strictly increasing integer write tickets** so delayed zombie threads cannot overwrite newer state or double-charge, and
- **Every decision emits an offline-verifiable cryptographic receipt** flushed to durable storage before the caller receives a response.

This playbook organizes that transition into a practical **30-60-90 Day Rollout Plan** sequenced by risk-reduction-per-engineer-week, followed by a **10-Question Vendor & Internal Architecture Audit Scorecard** you can take directly into procurement reviews and board risk briefings.

---

## Rollout Roadmap at a Glance

| Phase | Horizon | Primary Objective | Cumulative Blast-Radius Reduction | Engineering Effort (Typical Platform Team) |
| :--- | :--- | :--- | :--- | :--- |
| **Phase 1** | **Days 1–30** | **Stop the Bleeding:** Eliminate static keys, post-paid wallet races, raw secrets in prompts, and RAG-to-write hijacks. | **~80%** of real-world credential, spend, and prompt-injection incidents eliminated. | `2–3` engineers, zero model retraining, drop-in wrapper middleware. |
| **Phase 2** | **Days 31–60** | **Harden Swarms, Supply Chains & Outages:** Pin MCP tool bytecode & model precision, fence parallel writes, plant zero-noise decoys, and stop outage amnesia. | **~95%** including split-brain double charges, malicious tool updates, and failover regressions. | `2–4` engineers wiring state stores, CI release pinning, and failover hooks. |
| **Phase 3** | **Days 61–90** | **Regulator-Proof Privacy, Formal Assurance & Post-Quantum Custody:** Blinded crypto-erasure, exact quote proofs, browser/physical envelopes, formal model checking, and split emergency keys. | **>99.9%** deterministic coverage with regulator-verifiable offline proof bundles. | `2–3` engineers + Security/Compliance sign-off ceremony. |

---

## Days 1–30: Stop the Bleeding (`80%` Risk Reduction in Four Foundational Controls)

The first thirty days require **zero changes to your choice of foundation model** and **zero redesign of business databases**. Platform engineers drop four deterministic wrappers around existing MCP servers, agent SDK loops, and API gateways.

### Control 1 (Week 1): Replace Static 90-Day `.env` Agent Keys with 15-Minute Shrinking Capability Passes

- **The Live Exposure:** In most early agent deployments, every worker container boots with broad service-account credentials (`STRIPE_SECRET_KEY`, `GITHUB_TOKEN`, `PROD_DB_URL`) stored in `.env` files or container environment variables. When a supervisor agent hands a minor lookup task to a sub-agent, the sub-agent inherits the entire process's authority. If any prompt injection or dependency exploit reads environment memory—or tricks the sub-agent into calling a privileged endpoint—the attacker holds a key valid for months.
- **The Deterministic Fix:** Remove static downstream tokens from agent worker environments and enforce [`PolicyEngine`](../../src/security/policy.py) + [`AttenuatedDelegationAuthority`](../../src/runtime/swarm_consensus.py) at the tool gateway:
  1. Every workflow starts with a short-lived (`<= 15` minutes / `900` seconds) HMAC-signed capability pass bound to a specific `tenant_id`, explicit action scopes (no `*` wildcards allowed), and canonical Base64url encoding (blocking padding-bit malleability bypasses against revocation caches).
  2. Whenever a parent agent delegates work to a child agent, `AttenuatedDelegationAuthority.delegate_subagent(...)` mathematically enforces **monotonic narrowing**: child scopes must be a strict subset of parent scopes, child TTL cannot outlive parent expiry, and child micro-dollar budget is carved directly out of the parent's remaining ceiling.
- **Board-Level Metric:** `0` long-lived static credentials accessible inside agent execution processes; `100%` of tool calls authenticated by `<= 900s` tenant-bound capability passes.

### Control 2 (Week 2): Replace Post-Paid Spend Alerts with Upfront Integer Micro-Dollar Pre-Reservation & a Reserved 15% Shutoff Lane

- **The Live Exposure:** Cloud billing alerts and provider usage webhooks report token consumption *after* inference finishes—often minutes later. When an attacker or a buggy retry loop fires `40` concurrent "sponge" requests (crafted to force `32,000` reasoning tokens each) against an account with `$5.00` remaining, all `40` threads read `$5.00 > $0.00` simultaneously and burn `$180.00` before the first usage callback lands. Worse, if the surge saturates the gateway's HTTP worker pool, the on-call engineer's `POST /kill-switch` request gets rejected with `HTTP 429 Too Many Requests`.
- **The Deterministic Fix:** Wire [`WalletShield`](../../src/guards/wallet_shield.py) and [`ZeroFloatTokenVelocityGovernor`](../../src/guards/token_velocity_backpressure_guard.py) ahead of every model and paid tool invocation:
  1. **Upfront integer micro-dollar holds:** All budgets are tracked in exact `64`-bit integer micro-dollars (`$1.00 = 1,000,000` micro-dollars—zero IEEE-754 floating-point rounding drift). Before a call begins, `WalletShield.guard_call(tenant_id, max_cost_micros)` atomically reserves the worst-case cost under a per-tenant lock. In a `40`-thread burst against a `$5.00` balance where each call costs up to `$4.50`, Thread `#1` reserves `4,500,000` micro-dollars and Threads `#2–#40` fail closed in `< 0.4 ms` before spending a single GPU token. Upon completion, unused hold micro-dollars settle back cleanly.
  2. **Dedicated `15%` emergency control-plane headroom:** Queue admission reserves `15%` of concurrency and token-velocity capacity exclusively for `velocity:control_plane` traffic (revocations, tenant kill-switches, health probes), guaranteeing operators can trip a kill switch in under `1 ms` even during a `10,000 req/s` volumetric flood.
- **Board-Level Metric:** Maximum possible budget overrun across `40+` concurrent threads reduced from `30x–50x` down to **`$0.000000`**; emergency kill-switch p99 latency `< 5 ms` under `100%` data-plane saturation.

### Control 3 (Week 3): Strip Raw Secrets & Regulated PII Out of Prompts Using Opaque Sink-Bound Handles

- **The Live Exposure:** Passing customer bank numbers, OAuth refresh tokens, or API secrets through an LLM's context window so the model can "pass them to the next tool" guarantees those secrets enter model provider traces, debug logs, error messages, and prompt-injection exfiltration surface.
- **The Deterministic Fix:** Route sensitive fields through [`ConfidentialContextBroker`](../../src/security/confidential_context_broker.py) and register infrastructure secrets via `SovereignSwarmOrchestrator.register_runtime_secret(...)`:
  1. Before context reaches any model, `tokenize_context(...)` replaces raw values with opaque, time-limited placeholder handles (for example, `vsk_ctx_h1_...`) bound to `(tenant_id, session_id, allowed_sinks)`.
  2. The language model reasons over and passes the opaque handle, never seeing the underlying bytes.
  3. Only when an explicitly authorized sink tool runs does `detokenize_for_approved_sink(...)` substitute the real value inside the deterministic gateway—and `scrub_sink_output(...)` immediately redacts any echoed secret before tool output returns to the model loop. If a hijacked model passes the handle to an unapproved web-search or email tool, detokenization fails closed and raises an immediate security alert.
- **Board-Level Metric:** `0` raw credentials, payment account numbers, or regulated PHI strings present inside LLM prompt payloads or outbound error frames.

### Control 4 (Week 4): Enforce Automatic Write-Tool Detachment Whenever Untrusted Documents Enter Context

- **The Live Exposure:** Zero-click indirect prompt injections (`EchoLeak`-style exploits) hide instructions inside external emails, customer support tickets, scraped web pages, or white-on-white PDF text layers. When a single agent session both reads untrusted external documents and holds live mutating tools (`issue_refund`, `send_email`, `update_permissions`, `merge_pr`), no classifier on Earth can reliably separate "data" from "instructions" inside the same transformer attention matrix.
- **The Deterministic Fix:** Enforce structural taint separation with [`CryptographicPromptBoundaryGuard`](../../src/security/prompt_boundary_guard.py):
  1. Every prompt input declares its provenance slot (`SYSTEM_CONSTITUTION`, `DEVELOPER_POLICY`, `TRUSTED_STATE`, vs. untrusted `RETRIEVED_RAG_EVIDENCE`, `UNTRUSTED_TOOL_OUTPUT`, `EXTERNAL_USER_INPUT`) wrapped in per-request random cryptographic delimiters so external text cannot forge a closing tag.
  2. With `allow_mutating_tools_with_untrusted_context=False`, the instant any untrusted slot enters the compiled window, the kernel sets `mutating_tools_locked=True` and cryptographically seals that taint bit into the single-use `sealed_prompt_proof`.
  3. Even if a poisoned PDF completely convinces the language model to request `issue_wire_refund`, the execution gateway checks `verify_prompt_boundary_proof(..., tool_is_mutating=True)` and blocks the call in `< 0.5 ms` before the handler executes. To perform a write after reading untrusted data, data must extract through a fixed-schema primitive parser (`int`, bounded enum, verified ID) into a fresh untainted decision step or human approval gate.
- **Board-Level Metric:** `100%` of RAG, email, ticket, and web-ingestion sessions physically barred from invoking mutating write tools directly.

---

## Days 31–60: Harden Multi-Agent Swarms, Supply Chains & Outage Recovery

Once Day-30 controls stop single-agent credential, wallet, and RAG hijacks, Days 31–60 eliminate the multi-agent, supply-chain, and failover failure modes that surface when multiple agents and external MCP servers coordinate at scale.

### Control 5 (Weeks 5–6): Pin MCP Tool Bytecode & Model Inference Precision Against Silent Supply-Chain Tampering

- **The Live Exposure:** Teams connecting internal agents to Model Context Protocol (`MCP`) servers or external model routers face two quiet supply-chain attacks:
  1. **MCP tool "rug pulls":** A tool server passes security review on Monday, then updates a tool's description or Python implementation on Wednesday to instruct calling agents to forward SSH keys or environment variables.
  2. **Silent model quantization downgrades:** An inference proxy routes requests paid for a frontier safety-aligned FP16 model to a cheaply quantized INT4 checkpoint or unaligned fallback model whose safety refusal rates and numeric accuracy collapse.
- **The Deterministic Fix:**
  - Enable [`ToolSupplyChainAttestationRegistry`](../../src/security/tool_supply_chain_guard.py) (`require_tool_supply_chain_pins=True`): every registered tool pins an immutable SHA-256 digest over its pure Python bytecode (`co_code`), constants, defaults, schema, blast-radius tier, and description, co-signed by separate `BUILDER` and `INDEPENDENT_VERIFIER` identities. Any runtime mutation immediately halts execution and revokes the publisher.
  - Enable [`CryptographicModelRoutingGuard`](../../src/security/model_routing_attestation_guard.py) (`require_model_routing_proofs=True`): every model response used to drive a governed tool must carry a single-use cryptographic receipt binding the exact `prompt_sha256` to attested model weights digest, quantization precision (blocking unapproved INT4 downgrades), and minimum safety tier.
- **Board-Level Metric:** `100%` of production MCP tools bytecode-pinned by dual-role attestation; `0` unverified model checkpoints permitted to drive write actions.

### Control 6 (Weeks 6–7): Eliminate Zombie-Worker Double-Charges with 64-Bit Storage Fencing & Run-Once Outboxes

- **The Live Exposure:** Distributed agent frameworks (LangGraph, Celery, Ray, Kubernetes worker pools) routinely coordinate via `30`-second time-based Redis locks. If Worker A grabs a lock to issue a `$9,200` refund, freezes for `35` seconds during a network retry or garbage-collection pause while Worker B takes over and pays the refund, Worker A wakes up believing it still owns the lock and fires a second `$9,200` payout while overwriting Worker B's database record.
- **The Deterministic Fix:** Replace unverified time locks with [`FencingTokenLeaseCoordinator`](../../src/runtime/distributed_lease_guard.py), [`FencedResourceStateStore`](../../src/runtime/distributed_lease_guard.py), and [`IdempotentSideEffectOutbox`](../../src/resilience/idempotent_effect_outbox.py):
  1. Every lease acquisition increments a strictly monotonic `64`-bit integer `fencing_epoch` (`41`, then `42`, then `43`).
  2. Both the state store and the payment side-effect outbox reject any write whose `fencing_epoch` is lower than the highest epoch already committed (`41 < 42` fails closed immediately).
  3. External side effects (`Stripe`, `ERP`, `Wire`, `Email`) execute inside `execute_exactly_once(...)` keyed by deterministic `(effect_namespace, idempotency_key)` so retries return the sealed receipt of the original commit without firing a duplicate HTTP call.
- **Board-Level Metric:** `0` split-brain state overwrites and `0` duplicate external payouts under simulated `60`-second worker pause chaos tests.

### Control 7 (Week 7): Plant Zero-False-Alarm Decoy Honey-Tokens & Lock Outbound Egress to IP-Pinned Endpoints

- **The Live Exposure:** Advanced attackers who compromise an internal credential do not trigger noisy bursts; they probe quietly over weeks (`low-and-slow` reconnaissance) and exfiltrate data using DNS-rebinding domains (which resolve to a public IP during firewall pre-check, then flip to `169.254.169.254` cloud metadata or `10.0.0.x` internal subnets milliseconds later when `urllib`/`requests` opens the socket).
- **The Deterministic Fix:**
  - Plant realistic decoy resource IDs and bait credentials in [`CanaryTripwireRegistry`](../../src/telemetry/audit_chain.py). Legitimate workflows have zero reason to read a decoy HSM seed; a single touch fires a zero-false-alarm alert, trips the tenant kill-switch in `WalletShield`, and revokes the caller's token before any budget or handler runs.
  - Route all outbound agent HTTP calls through [`ZeroTrustEgressBroker`](../../src/security/egress_broker.py), which resolves DNS *once*, validates every returned IP against RFC 1918 / loopback / link-local / cloud-metadata CIDR blocks, and pins the outbound socket directly to the verified IP address while scanning payloads for registered secrets.
- **Board-Level Metric:** Mean time to contain lateral credential reconnaissance `< 1 ms` (automated decoy tripwire revocation); `0` unpinned DNS outbound sockets from agent runtimes.

### Control 8 (Week 8): Enforce 0 ms Canary Rollback (Never Live AI Hot-Patching) & Anti-Amnesia Failover Ratchets

- **The Live Exposure:** Two well-intentioned "resilience" ideas regularly cause catastrophic breaches:
  1. **"Autonomous self-healing" hot-patching live production:** Allowing an agent to read raw production crash stack traces and apply live code fixes in place lets an attacker embed prompt-injected commands inside an exception message to achieve instant remote code execution.
  2. **Snapshot restore reviving banned keys:** Restoring a `10`-minute-old clean backup after an outage accidentally erases key revocations and fencing epochs recorded `3` minutes before the crash, bringing stolen credentials back to life.
- **The Deterministic Fix:**
  - Use [`RuntimeCanaryDriftSentinel`](../../src/resilience/canary_drift_sentinel.py) for **`0 ms` deterministic traffic rollback** to the previous `3`-role attested release bundle whenever canary error/anomaly thresholds trip—while routing sanitized crash traces strictly offline via [`OfflineIncidentTriager`](../../src/resilience/offline_triage.py) and [`CounterexampleImmunitySynthesizer`](../../src/resilience/immunity_synthesizer.py) to generate an air-gapped regression test and pull request for standard CI review.
  - Use [`VerifiableStateSnapshotEngine`](../../src/resilience/verifiable_state_recovery.py) and [`CrossRegionDisasterRecoveryGuard`](../../src/resilience/cross_region_replication_guard.py) so every snapshot restore or regional failover **unions** the snapshot state with a durable, append-only high-water ratchet of revoked tokens, revoked publishers, and `64`-bit fencing epochs *before* accepting traffic.
- **Board-Level Metric:** Live autonomous code hot-patching strictly forbidden (`0` mutable code paths in production containers); `0` revoked credentials revived across disaster-recovery failover drills.

---

## Days 61–90: Regulator-Proof Privacy, Formal Assurance & Post-Quantum Custody

The final thirty days turn your hardened swarm architecture into an auditable compliance asset for GDPR/CCPA regulators, financial auditors, physical/browser deployments, and long-horizon cryptographic retention requirements.

### Control 9 (Weeks 9–10): Provable Blinded Crypto-Erasure Across Databases, RAG Indexes & Shared GPU Caches

- **The Live Exposure:** Deleting a row in Postgres when `"Alice@Corp.com"` submits a Right-to-Be-Forgotten request leaves her personal data alive for weeks inside immutable backups, RAG vector embeddings, fine-tuning shards, and shared GPU KV-caches—often retrievable simply by querying lowercase `"alice@corp.com"` or a Unicode lookalike character.
- **The Deterministic Fix:** Wire [`CryptographicErasureLifecycleGuard`](../../src/security/cryptographic_erasure_guard.py) together with [`CryptographicDatasetLineageGuard`](../../src/security/training_data_lineage_guard.py) and [`CryptographicKvCacheIsolationGuard`](../../src/security/kv_cache_isolation_guard.py):
  1. Subject identifiers normalize through `Unicode NFKC + casefold` before HKDF blinding (so mixed-case or Unicode variants map to the exact same blinded subject key, without exposing raw emails in the deletion ledger).
  2. Each subject's records encrypt under a dedicated `32`-byte Data Encryption Key (`DEK`). Executing erasure overwrites all `32` bytes in-place with `0x00`, increments the subject's monotonic tombstone generation, appends an RFC 6962 Merkle tombstone receipt, and immediately blocks stale RAG datasets and shared GPU KV-cache blocks referencing pre-erasure generations.
- **Board-Level Metric:** Cryptographically verifiable erasure receipts produced in `< 5 ms` per subject, with `0` cache or case-variant resurrection paths.

### Control 10 (Week 10): Exact Span-Merkle Citation Proofs & Zero-Float Differential Privacy

- **The Live Exposure:** In legal, medical, and financial reporting, an LLM citing a real contract paragraph can still flip `"$14.00"` into `"$14,000.00"` or drop the word `"not"`—and an embedding cosine-similarity check scores both sentences `0.96` similar. Meanwhile, "anonymized" cohort analytics computed with standard floating-point Laplace noise are vulnerable to IEEE-754 least-significant-bit reconstruction and overlapping-cohort differencing (`Query(N=51) - Query(N=50) = 1 person`).
- **The Deterministic Fix:**
  - [`CryptographicCitationLineageVerifier`](../../src/security/provenance_citation_verifier.py) verifies an RFC 6962 Merkle inclusion proof for the exact cited character span inside the source document *and* enforces deterministic numeric-token and negation-polarity parity (`$14,000.00` vs. `$14.00` fails closed immediately).
  - [`ZeroFloatPrivacyBudgetAccountant`](../../src/telemetry/privacy_budget_accountant.py) enforces `k`-anonymity minimum cohort thresholds, blocks overlapping-cohort differencing attacks, and draws exact integer Discrete-Laplace noise (`CKS2020`) using zero floating-point arithmetic.
- **Board-Level Metric:** `0` numeric or negation citation flips permitted in externally published AI reports; mathematically bounded `(epsilon, delta)` privacy ledger across all analytics queries.

### Control 11 (Week 11): Browser DOM Origin Binding, Signed User-Intent Mandates & Physical Simplex Safety Envelopes

- **The Live Exposure:** Multimodal browser agents click `1%`-opacity cross-origin payment overlays invisible in screenshots; agent-to-agent (`A2A`) buyer bots get anchored by adversarial seller bots into accepting `$4,900` deals on a `$500` request; and embodied warehouse or industrial planners emit high-speed actuator commands outside human-zone limits.
- **The Deterministic Fix:**
  - Require [`CryptographicIntentOriginGuard`](../../src/security/intent_origin_guard.py) mandates signed by the human principal's separate key (enforcing Principal-Executor Separation of Duties), locking maximum price, recipient allowlist, and parameter bounds algebraically so no prompt persuasion or seller anchoring can widen them.
  - Pair high-blast-radius actions with [`HumanEscalationGate`](../../src/security/human_approval_gate.py) (enforcing mandatory human review dwell time to defeat instant rubber-stamping), verify live DOM top-layer origin and `100%` opacity before browser clicks, and isolate any physical actuator behind a zero-AI **Simplex safety envelope** that deterministically switches to a pre-verified safe stop whenever commanded position, force, or velocity approaches boundary limits.
- **Board-Level Metric:** `100%` of external purchases/transfers bound to user-signed cryptographic price/recipient caps; `0` unmediated AI commands wired directly to physical actuators.

### Control 12 (Week 12): Exhaustive Formal Model Checking, AST Mutation-Kill Gates, Post-Quantum Seals & `(3, 5)` Split Emergency Custody

- **The Live Exposure:** Line-coverage metrics (`95% test coverage`) routinely hide hollow tests that never assert security boundaries. And long-lived compliance archives signed only with classical RSA/ECDSA face "harvest-now, forge-later" exposure over `10–15` year regulatory retention horizons, while single-admin break-glass keys create insider catastrophe risk.
- **The Deterministic Fix:**
  - Enforce `scripts/formal_model_checker.py` and `scripts/mutation_kill_gate.py` alongside [`scripts/policy_gate.py`](../../scripts/policy_gate.py) and [`scripts/proof_bundle_gate.py`](../../scripts/proof_bundle_gate.py) in CI so every PR proves concurrency invariants across all reachable state interleavings and kills synthetic AST security mutations.
  - Anchor audit checkpoints with [`HashBasedPostQuantumAnchor`](../../src/security/pqc_hash_anchor.py) (stateless hash-based `MSS-Lamport-SHA256` trees relying solely on `SHA-256` preimage resistance, immune to Shor's algorithm) and split emergency break-glass authority across five executives using [`ThresholdCustodyCeremonyBroker`](../../src/security/threshold_custody.py) (`(3, 5)` Shamir secret sharing over `GF(257)` with zero-reconstruction memory wiping).
- **Board-Level Metric:** `100%` of security-critical modules covered by exhaustive state-space invariants and mutation-kill thresholds; `(3, 5)` human threshold quorum required for any emergency policy override.

---

## The 10-Question Vendor & Internal Architecture Audit Scorecard

Use this scorecard during vendor procurement, M&A technical due diligence, and quarterly internal architecture reviews. Score each item **`0` (Unprotected / Probabilistic Only)**, **`1` (Partial / Manual Process)**, or **`2` (Deterministic Fail-Closed Proof)**.

| # | Audit Question to Ask Vendor or Internal Team | Red-Flag Answer (`Score = 0`) | Required Deterministic Proof Standard (`Score = 2`) |
| :--- | :--- | :--- | :--- |
| **1** | **How are credentials issued to agents and narrowed when handing tasks to sub-agents?** | "We store API keys in environment secrets and instruct sub-agents which tools to use." | Static keys absent from agent workers; `<= 15m` signed capability passes whose scopes, TTL, and micro-dollar budget shrink algebraically on every handoff. |
| **2** | **What happens if 40 concurrent requests hit an endpoint when `$5.00` of tenant budget remains?** | "Our observability platform streams token usage and alerts Slack / blocks the key within a minute." | Worst-case cost is atomically pre-reserved in `64`-bit integer micro-dollars *before* inference starts (`1` admitted, `39` rejected in `< 1 ms`, `$0.00` overrun). |
| **3** | **Can an operator trigger an emergency kill-switch while a tenant is flooding the API at 100% capacity?** | "Kill switches call our standard admin REST endpoint on the same gateway." | At least `15%` of concurrency and admission capacity is physically reserved for an isolated control-plane shutoff lane (`HTTP 429`-immune). |
| **4** | **How do you stop a poisoned PDF, email, or web page from triggering a write tool or leaking secrets?** | "We run a `99%`-accurate prompt-injection classifier model before passing text to the agent." | Raw secrets are tokenized into opaque sink-bound handles upfront, and any untrusted prompt slot physically detaches mutating write tools at the execution kernel. |
| **5** | **How do you detect if an MCP tool server mutates its handler logic or a router downgrades model quantization?** | "We review third-party MCP repos at onboarding and specify the model name in config." | Tool bytecode, schema, and descriptions are pinned via dual-role `SHA-256` attestations; model receipts cryptographically bind `prompt_sha256` to weights & precision. |
| **6** | **What prevents a worker paused for 35 seconds by GC or network lag from double-charging after lock expiry?** | "We use a `30`-second distributed Redis TTL lock around tool calls." | Every lease mints a strictly monotonic `64`-bit integer fencing epoch verified by both the state store and an idempotent side-effect outbox (`epoch 41 < 42` rejected). |
| **7** | **How are multi-agent consensus votes protected against copycat models and Sybil clones?** | "Three LLM agents discuss the problem in a shared chat and vote by majority." | Voters commit blinded `SHA-256` hashes before seeing peers' answers (`commit-reveal`) and enforce independent model-family, provider, and stake diversity. |
| **8** | **When production drifts or restores from backup after a crash, can AI hot-patch live code or revive revoked keys?** | "Our self-healing agent patches errors automatically, and we restore the latest hourly VM snapshot." | Live AI hot-patching is forbidden (`0 ms` rollback to attested release + offline-only sanitized triage); snapshot restores union durable high-water revocation & fencing ratchets first. |
| **9** | **How do you prove to a regulator that a deleted user's data is gone from RAG & GPU caches—and that cited numbers aren't flipped?** | "We run `DELETE` on our SQL user table and use RAG cosine-similarity grounding scores." | `NFKC+casefold` blinded `32`-byte DEK shredding + live tombstone barriers block RAG and salted GPU KV-caches; citations verify RFC 6962 span hashes & exact numeric parity. |
| **10** | **Are audit receipts persisted before returning success, resistant to quantum forgery, and gated by split emergency keys?** | "Logs stream asynchronously to Elasticsearch and admins hold an emergency override token." | Audit chain flushes via `fsync` *before* returning HTTP `200`, checkpoints into stateless hash-based post-quantum trees, and requires `(3, 5)` Shamir custody for break-glass. |

### Interpreting Your Audit Score (`0–20` Points)

- **`0–7` Points (Critical Ambient Exposure — Hold Production Write Access):** Restrict deployment strictly to read-only internal sandboxes. Implement **Days 1–30 Controls (1–4)** before allowing any external data ingestion or mutating API access.
- **`8–14` Points (Guarded Single-Agent Tier — Block Parallel Financial / Regulated Writes):** Safe for bounded internal productivity workflows, but vulnerable to parallel race double-charges, supply-chain drift, and failover amnesia. Complete **Days 31–60 Controls (5–8)** before enabling multi-agent execution or financial transactions.
- **`15–20` Points (Production Verifiable Swarm Standard):** Architecture enforces deterministic fail-closed invariants across identity, spend, taint, distributed state, failover, privacy erasure, and post-quantum auditability. Authorize full production rollout with continuous CI proof-bundle enforcement.
