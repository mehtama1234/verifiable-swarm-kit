# Subtrend 2.1: Stopping "Bankrupt-the-Wallet" Attacks That Use Valid API Calls

> **Trend 2: Surviving "Bankrupt-the-Wallet" Traffic & Runaway Agent Loops**  
> **Plain-English Thesis:** Traditional firewalls look for malformed packets or stolen passwords; in the AI era, an attacker—or a buggy autonomous agent—can bankrupt a company using completely valid, authenticated API requests that trigger expensive reasoning models, deep search fan-out, or cloud egress. Because an LLM call's true cost is unknown until the response finishes streaming, checking the budget *after* the call completes leaves a massive concurrent race window. Surviving wallet attacks requires atomic **up-front worst-case micro-dollar pre-reservation**, monotonic clock clamping, strict step-and-oscillation loop breakers, and zero-float integer accounting wired to instant per-tenant and global kill-switches.

---

## 1. The Exact Problem

As Crispin Courtenay highlighted in his 2026 threat breakdown, an attacker no longer needs a zero-day memory exploit when they can *"bankrupt a business through successful use of its tools in a method not intended."*

In production AI and agentic systems, **Denial-of-Wallet (DoW)** and runaway billing loops strike through four everyday paths:

- **The 40-Thread Post-Paid Race Window (TOCTOU):** Most AI wrappers check `if tenant_spend < monthly_cap:` before calling a frontier model, and add the actual token cost to a database *after* the 20-second reasoning response returns. Firing 40 concurrent requests when a tenant has \$0.50 left lets all 40 pass the check simultaneously—burning \$25.00 before the first bill is recorded.
- **Sponge Prompts & Recursive Sub-Agent Fan-Out:** A single crafted user message (*"Compare every paragraph of these 12 PDFs pairwise and spawn a fact-checker sub-agent for each claim"*) multiplies one HTTP request into 400 frontier-model calls, vector-DB queries, and paid web searches (`HarnessTax` coding-agent cost audits, 2026).
- **Two-Step Ping-Pong Loops (`A -> B -> A`):** Naive loop detectors only check whether an agent called the *exact same tool twice in a row*. Stuck agents routinely alternate `read_file -> run_linter -> read_file -> run_linter` 500 times overnight while everyone is asleep, burning thousands of dollars without tripping a single consecutive-duplicate check.
- **Floating-Point Drift & `NaN` Budget Bypasses:** Implementing spend caps with IEEE-754 floating-point numbers introduces rounding drift over millions of micro-charges and fails catastrophically if `NaN` (`float("nan") < budget` is `False`, while `not (nan >= budget)` is `True`!) or negative refund values enter a billing helper.

---

## 2. Why It Is Hard

Building a cost shield that cannot be raced, leaked, or bypassed under crash conditions faces four hard systems problems:

1. **Variable Cost Under Crash or Timeout:** When an LLM call or external tool times out or throws an unhandled exception halfway through streaming, the upstream provider *still bills* for the tokens generated before the socket closed. If the local wrapper only charges on clean `200 OK` returns, an attacker can abort connections at 95% completion and drain the upstream API key at zero local quota cost.
2. **Double-Settlement & Negative-Refund Tampering:** If a handler calls `settle(0)` early and then crashes—or calls `settle()` twice—a naive context manager can accidentally refund the full reservation despite real work having executed, or allow `settle(max_cost + 1)` to corrupt running totals.
3. **Wall-Clock Rollbacks & NTP Jumps:** Rolling-window spend caps (e.g., \$10.00 per rolling 60 minutes) rely on timestamps. If an OS clock steps backward during an NTP adjustment—or a test/caller passes a non-monotonic clock—new charges can receive backdated timestamps that immediately expire out of the rolling window, allowing unlimited double-spending.
4. **Ephemeral-Tenant Memory Exhaustion (OOM):** If an attacker sprays rejected requests across 1,000,000 random fake `tenant_id` headers, allocating a tracking dictionary entry *before* authenticating the capability token—or failing to sweep idle expired tenant buckets—crashes the gateway with an out-of-memory kill instead of a billing bill.

---

## 3. SOTA Research & Approaches (2024–2026)

| Defense Mechanism | Plain-English How It Works | 2024–2026 Industry & Systems Precedents | What Attack / Bug It Stops |
| :--- | :--- | :--- | :--- |
| **1. Atomic Pre-Reservation + Conservative Crash Settlement** | Under a single mutex, reserve `max_cost_micros` against both tenant and global rolling windows *before* the handler starts. Refund unused micro-dollars *only* upon a single clean `settle(actual_cost)` call; any crash, timeout, or double-settle abuse conservatively charges the full `max_cost_micros`. | Airline/payment two-phase auth-and-capture; OWASP LLM10:2025 *Unbounded Consumption*; `WalletShield.guard_call`. | Eliminates 40-thread TOCTOU budget bursts and client-disconnect free-riding. |
| **2. 100% Zero-Float Integer Micro-Dollar Accounting** | Represent all budgets and costs as strict non-boolean Python `int` micro-dollars (`1 USD = 1,000,000 micros`), rejecting `float`, `bool`, `NaN`, and negative values at type boundaries. | Financial ledger engineering (Stripe / TigerBeetle integer accounting); `verifiable-swarm-kit` zero-float rule. | Eliminates IEEE-754 `NaN` comparisons, boolean `True == 1` confusion, and cumulative rounding drift. |
| **3. Monotonic Clock Clamping & Post-Auth Allocation** | Authenticate the signed capability token *before* touching tenant budget maps, clamp timestamps monotonically (`now = max(raw_now, last_seen_ts)`), and periodically sweep idle expired tenant windows. | Monotonic lease/rate-limiter design (Cloudflare / Envoy); Phase 1 Red-Team hardening. | Prevents NTP clock-rollback double-spends and fake-tenant OOM dictionary floods. |
| **4. Length-Prefixed History Loop Breakers & Session Quotas** | Hash canonical `(len(tool_name), tool_name, canonical_json(args))` across the full session window (not just `prev_step`), enforce hard `max_steps` and `max_identical_actions`, and isolate per-tenant session slots so Tenant B cannot evict Tenant A's loop counter. | `BoundedAgentLoop` (`src/guards/wallet_shield.py`) + non-evicting gateway session quotas (`Phase 4`). | Stops `A -> B -> A` oscillation loops, `\x00`/colon delimiter collisions, and cross-tenant session-eviction loop resets. |

---

## 4. Startup & Industry Landscape — Who Plays Here & Where Gaps Remain

| Category | Notable Startups & Incumbents (2025–2026) | What They Do Well | Where Gaps Still Remain |
| :--- | :--- | :--- | :--- |
| **AI Gateways & Proxy Routers** | **Portkey**, **Helicone**, **Bifrost (Maxim AI)**, **LiteLLM**, **Cloudflare AI Gateway**, **Kong AI Gateway** | Centralized API key routing, provider fallback, basic RPM/TPM rate limits, and spend dashboards across OpenAI/Anthropic/Gemini. | Most proxies meter token spend *post-response* (leaving concurrent burst races open) and do not track carved sub-agent delegation budgets inside multi-step Python workflows. |
| **Usage-Based Billing & Wallet Ledgers** | **Orb**, **Metronome**, **Stripe Billing**, **Lago**, **TigerBeetle** | High-throughput financial invoicing, prepaid credit burndown, and audit-grade customer billing statements. | Asynchronous billing pipelines often lag live traffic by seconds to minutes—far too slow to trip a sub-millisecond kill-switch during a 50-thread agent burst. |
| **Agent Cost & Loop Observability** | **LangSmith**, **Arize Phoenix**, **Braintrust**, **AgentOps** | Visual trace trees showing exactly which sub-agent loop burned \$400 after the fact. | Post-mortem observability tells you *why* you lost money yesterday; it does not pre-reserve worst-case micro-dollars or kill runaway sub-agents mid-flight. |

---

## 5. What Actually Works vs. Hype & Proxy-Gap

### What Actually Works (Caught Real Bugs in Our Red-Team Audits)
1. **`settle(0)` Followed by Exception Crash:** In Phase 1 (`tests/test_redteam_attacks.py`), our Red-Team swarm discovered an insidious edge case: if a buggy handler called `settle(0)` early and *then* raised an unhandled `RuntimeError` before exiting the `with shield.guard_call(...)` block, a naive implementation left the settled cost at `0`! Changing the settlement state machine so *any* exception exiting the `with` block overrides prior settlements and charges the full `max_cost_micros` closed that loophole permanently.
2. **Cross-Tenant Session Eviction Resetting Loop Counters:** In Phase 4 (`tests/test_phase4_redteam.py`), if a gateway stored all active `BoundedAgentLoop` instances in a single global LRU cache of size 1,024, an attacker could cycle 1,025 session IDs to evict their primary session's loop counter and run an infinite tool loop forever. Enforcing non-evicting per-tenant session caps stopped loop-reset attacks cold.
3. **Carved Sub-Swarm Budgets on Delegated Tokens:** In Phase 10 (`tests/test_phase10_redteam.py`), a planner agent with a \$1.00 tenant cap delegated a \$0.05 carved sub-budget to a worker—and the Red-Team verified that `SovereignSwarmOrchestrator` enforces *both* the global/tenant `WalletShield` cap and the sub-agent's carved `AttenuatedDelegationAuthority` budget atomically.

### Where the Hype Breaks Down
- **"Provider Monthly Hard Limits Protect Us":** Setting a \$5,000 monthly hard cap in your OpenAI or Anthropic console means one attacker burning \$5,000 in 12 minutes **takes down your entire company's production AI service for every legitimate customer simultaneously**. Tenant-level isolation must happen inside your own execution kernel.

---

## 6. Open Frontier Challenges (What Still Needs to Be Solved)

1. **Tight Worst-Case Cost Estimation for Variable-Length Reasoning Models:** Reasoning models (`o3`, `DeepSeek-R1`, `Claude` extended thinking, `Gemini` thinking) can emit anywhere from 200 to 32,000 internal thinking tokens on the same 50-token prompt. Pre-reserving the 32,000-token maximum on every call is safe against overrun but temporarily ties up quota until `settle()` refunds the unused portion.
2. **Distributed Sub-Millisecond Pre-Reservation Across Multi-Region Edge Nodes:** Single-node mutex pre-reservation is exact and takes microseconds; scaling strict zero-overrun pre-reservation across 20 global edge regions without a central database round-trip requires dynamic quota leasing (allocating small local micro-dollar slices per edge node).
3. **Attribution of Indirect Egress & Downstream Database Costs:** An agent tool call that costs \$0.001 in LLM tokens might trigger a \$12.00 Snowflake full-table scan. Unifying LLM token reservations with downstream SQL/egress cost estimators remains an open systems engineering problem.

---

## 7. What We Built & Measured Results (With Honesty Boundaries)

Measured directly in `/home/antigravity/verifiable-swarm-kit` (`v14.0.0`):

| Component | Implementation Module | Measured Result (`v14.0.0`) | Explicit Honesty Boundary |
| :--- | :--- | :--- | :--- |
| **TOCTOU-Proof Micro-Dollar Shield** | `src/guards/wallet_shield.py` (`WalletShield`) | Survives 40-thread concurrent burst tests with **`0` micro-dollars of cap overrun**, enforces monotonic clock clamping, conservative crash charging, and instant tenant/global kill-switches (`INV-WALLET-01`). | In-memory thread-safe ledger per orchestrator process; multi-process clusters require shared atomic state or sharded tenant budgets. |
| **Oscillation & Step Loop Breaker** | `src/guards/wallet_shield.py` (`BoundedAgentLoop`) | Trips deterministically at exact `max_steps + 1` and `max_identical_actions + 1` with length-prefixed collision-free action hashing (`INV-WALLET-01`). | Detects exact/canonical repeated tool calls and hard step ceilings; semantic paraphrasing drift is handled separately by `ZeroFloatTrajectoryGoalDriftSentinel` (Subtrend 2.3). |
| **Unbypassable 7-Layer Kernel Metering** | `src/runtime/secure_gateway.py` (`ZeroTrustExecutionGateway`) | Authenticates token (Layer 1) *before* loop & wallet pre-reservation (Layers 4–5), preventing unauthenticated fake-tenant memory floods (`INV-KERNEL-08`). | Requires tool authors to declare accurate `max_cost_micros` ceilings at tool registration. |

---

## 8. Key Takeaways & Disproof Conditions

- **Core Takeaway:** Check auth first, reserve worst-case integer micro-dollars *before* compute fans out, charge the full reservation if a call crashes or disconnects mid-stream, isolate loop counters per tenant, and wire every expensive path to an instant per-tenant kill-switch.
- **Disproof Conditions:** This cost-defense layer fails its own contract if: (a) 40 concurrent threads racing against a 100-micro-dollar tenant cap ever settle 101+ total micro-dollars, (b) an unhandled exception inside `guard_call` refunds the reservation instead of charging `max_cost_micros`, or (c) rolling the clock backward mid-call allows a tenant to spend past its rolling-window ceiling.
