# Subtrend 2.2: Keeping One Noisy Customer or Stalled Request from Starving Everyone Else

> **Trend 2: Surviving "Bankrupt-the-Wallet" Traffic & Runaway Agent Loops**  
> **Plain-English Thesis:** Even when every customer stays inside their monthly dollar cap, a single noisy tenant firing a burst of 500 long-context requests—or holding slow-drip "Slowloris" reservations open without finishing—can clog shared worker pools and starve quiet customers and emergency shutoff commands alike. Keeping a multi-tenant AI platform responsive under stress requires three interlocking zero-float governors: **Deficit Round-Robin (DRR)** fair queues that prevent credit hoarding, **Vegas AIMD** adaptive concurrency limits that auto-reap stalled Slowloris tickets, and **Hierarchical Token-Velocity Pools** that permanently wall off an emergency headroom lane for critical control-plane actions.

---

## 1. The Exact Problem

Dollar budgets cap *total spend over an hour*, but they do not protect *instantaneous throughput and tail latency right now*. In multi-tenant agent platforms, three starvation attacks routinely take down shared services without exceeding a single billing cap:

1. **Noisy-Neighbor Queue Monopolization & Priority Starvation:** Tenant A dumps 2,000 batch document-summarization tasks marked `"priority": "URGENT"` into a shared worker queue. Under simple FIFO or global-priority queues, Tenant B's single interactive user request waits 14 minutes behind Tenant A's wall of work.
2. **Agentic Slowloris & Speculative Under-Reporting:** Named after the classic HTTP Slowloris attack, an adversarial or hung client acquires concurrency slots or pre-reserves a tiny `estimated_tokens = 10` ticket, then holds the connection open for minutes—or streams a massive `1,000,000`-token response—tying up all worker slots while sending almost no network traffic.
3. **Control-Plane Lockout During a Traffic Storm:** The worst moment in any production incident occurs when an operator tries to call `revoke_token` or `trip_kill_switch`, only to receive `HTTP 429 Too Many Requests: Global Token Pool Exhausted` because runaway worker agents consumed 100% of the global rate-limit bucket. When control-plane commands share a quota pool with data-plane inference, the system loses its brakes at the exact moment the car accelerates.

---

## 2. Why It Is Hard

Designing fair, non-starving admission and scheduling governors for AI swarms is full of subtle traps:

1. **The "Deficit-Battery" Hoarding Exploit in Fair Queues:** Standard Shreedhar-Varghese Deficit Round-Robin (DRR) adds a `quantum` of credits to each tenant on every round. If a quiet tenant is allowed to accumulate unused credits while its queue is empty—or while its head task is temporarily blocked—it builds up a massive "deficit battery" and later unleashes an unfair burst that starves everyone else.
2. **1-Millisecond Error Probes Fooling Latency Controllers:** Adaptive concurrency controllers (like Netflix's TCP Vegas / Little's-Law limiters) compare current round-trip latency (`RTT`) against historical minimum latency (`min_rtt`). If fast `1 ms` validation rejections update `min_rtt`, real `250 ms` model calls suddenly look 250× congested—causing the controller to collapse concurrency limits down to the minimum floor! Conversely, if `min_rtt` never rolls over across windows, one lucky fast sample freezes an unrealistic baseline forever.
3. **Speculative Token Under-Reporting Eroding Emergency Headroom:** Suppose global capacity is `100,000` tokens/minute with `15%` (`15,000` tokens) reserved exclusively for `CRITICAL_CONTROL_PLANE` emergency actions. If a dishonest data-plane agent reserves `100` tokens (`< 85,000` ceiling) but actually consumes `95,000` tokens at settlement, naive overage accounting subtracts the `94,900`-token overage directly from the global bucket—silently eating into the `15,000`-token emergency reserve and locking out operators!
4. **Floating-Point Rate Math Drifts Across Threads and Platforms:** Computing token-bucket refill rates as `tokens += elapsed_seconds * 16.6666667` introduces IEEE-754 rounding discrepancies across CPU architectures and clock intervals, breaking deterministic replay.

---

## 3. SOTA Research & Approaches (2024–2026)

| Governor Layer | Plain-English Mechanism | Foundational & 2024–2026 Precedents | Starvation Mode Defeated |
| :--- | :--- | :--- | :--- |
| **1. Zero-Float Deficit Round-Robin (DRR) with No-Hoard Reset** | Give every active tenant an integer micro-credit quantum per round; restrict priority heaps to *intra-tenant* ordering only (so Tenant A's `"HIGH"` never jumps ahead of Tenant B), and reset a tenant's deficit to `0` whenever its queue empties or its head task switches. | Shreedhar & Varghese (**DRR**, SIGCOMM 1995); Linux `fq_codel`; `ByzantineFairSwarmScheduler`. | Eliminates noisy-neighbor queue monopolization, cross-tenant priority spoofing, and "deficit-battery" burst hoarding. |
| **2. Integer Vegas AIMD Concurrency + Slowloris Auto-Reaping** | Adjust total in-flight concurrency using pure integer TCP-Vegas `queue_estimate` math with a `congestion_rtt_floor_ms` guard and periodic `min_rtt` window rollover; cap any single tenant's share of slots (e.g., `<= 50%`); and automatically reap & penalize tickets held past `max_hold_ms`. | Little's Law; TCP Vegas (Brakmo & Peterson); Envoy / Netflix `concurrency-limits`; `AdaptiveConcurrencyAdmissionGuard`. | Stops Slowloris stalled connections from wedging worker pools and prevents `1 ms` probe collapse. |
| **3. Hierarchical `GLOBAL -> TENANT -> WORKFLOW` Token-Velocity Pools** | Track token throughput in integer **milli-tokens** (`time.time_ns() // 1_000_000`) across both leaky-bucket burst caps and sliding windows at three hierarchy levels simultaneously, with a separate cumulative cap on speculative traffic. | Hierarchical Token Bucket (HTB); Google Borg / Envoy hierarchical quota trees; `ZeroFloatTokenVelocityGovernor`. | Prevents speculative branch storms or single-workflow spikes from exhausting tenant or cluster token velocity. |
| **4. Non-Erodible `CRITICAL_CONTROL_PLANE` Emergency Headroom** | Carve out `reserved_control_plane_bps` (e.g., `1,500` bps = `15%`) of global and tenant burst/window pools accessible *only* to tokens carrying `velocity:control_plane` scope, and clamp data-plane under-report overage penalties so they debit data-plane debt without ever eroding the control-plane reserve. | Aviation/telecom out-of-band management planes; AWS control-plane/data-plane static stability. | Guarantees kill-switches, token revocations, and quorum failovers succeed even during a 100% data-plane DDoS storm. |

---

## 4. Startup & Industry Landscape — Who Plays Here & Where Gaps Remain

| Category | Notable Startups & Incumbents (2025–2026) | What They Do Well | Where Gaps Still Remain |
| :--- | :--- | :--- | :--- |
| **Distributed Rate Limiting & Edge Traffic** | **Cloudflare**, **Upstash**, **Envoy Proxy**, **Fastly**, **gravitee.io** | Global edge HTTP request-per-second rate limiting and classic network DDoS absorption. | HTTP edge proxies count *requests*, not hierarchical `GLOBAL -> TENANT -> WORKFLOW` LLM token velocity with post-stream overage settlement and speculative branch caps. |
| **LLM Inference Engines & Schedulers** | **vLLM**, **SGLang**, **NVIDIA TensorRT-LLM**, **Together AI**, **Fireworks AI**, **Baseten** | Continuous batching, PagedAttention GPU scheduling, and high token-per-second throughput. | Engine-level schedulers optimize GPU utilization across arrived prompts, but treat incoming requests equally unless an upstream tenant-fair DRR & control-plane governor mediates admission. |
| **Workflow & Queue Orchestrators** | **Temporal.io**, **Inngest**, **Trigger.dev**, **BullMQ**, **Celery** | Durable retries, concurrency caps per queue/tenant, and workflow state persistence. | General workflow queues rarely implement HMAC-authenticated Slowloris strike auto-reaping or cryptographically verified fair-dispatch receipts (`scheduler:fair-dispatch-v1`). |

---

## 5. What Actually Works vs. Hype & Proxy-Gap

### What Actually Works (Caught Real Bugs in Our Red-Team Audits)
1. **Priority-Heap Deficit-Battery Exploit (Phase 15 Red-Team):** Our Red-Team swarm found that if a tenant had one huge `cost=100` task at the head of its queue accumulating credits across 3 rounds (`deficit = 90`), and then inserted a higher-priority `cost=10` task that preempted the head of its own intra-tenant heap, the tenant could burst 9 small tasks at once! Resetting accumulated deficit whenever `accumulating_head_task_id` changes defeated the deficit-battery burst completely.
2. **Expired Slowloris Ticket Minting a Valid Proof (Phase 16 Red-Team):** If a worker acquired an admission ticket, stalled past `max_hold_ms`, and then called `release_ticket` late, a naive `pop` before checking expiry allowed the stalled worker to walk away with a valid concurrency proof! Reaping expired tickets *before* pop and recording a Slowloris strike closed that race.
3. **1,000,000-Token Under-Report Starving Control Plane (Phase 21 Red-Team):** When our Red-Team reserved `100` tokens on a regular data-plane workflow and settled `1,000,000` actual tokens, naive debiting drained the entire global bucket to `0`, blocking emergency `CRITICAL_CONTROL_PLANE` calls. Clamping data-plane overage debits to the non-reserved data-plane slice while penalizing the offending tenant/workflow preserved 100% of emergency control-plane headroom.

### Where the Hype Breaks Down
- **"Autoscaling Solves Noisy Neighbors":** Cloud GPU pools do not autoscale in 50 milliseconds—and scaling *up* in response to an attacker's speculative fan-out merely converts a **Denial-of-Service** outage into a **Denial-of-Wallet** bankruptcy. You must shed and shape load fairly before scaling hardware.

---

## 6. Open Frontier Challenges (What Still Needs to Be Solved)

1. **Preemptive Mid-Generation GPU Eviction Without Wasting Prefill Work:** Once a 64,000-token prompt starts decoding on a GPU, pausing it mid-stream to let a higher-fairness tenant run requires swapping gigabytes of KV-cache pages between GPU HBM and host DRAM without cross-tenant memory leaks.
2. **Predicting Output Token Length Before Decoding:** Input tokens can be counted before execution, whereas output tokens are unknown in advance. Learned lightweight length-prediction heads that bound worst-case output length within tight confidence intervals would dramatically improve admission efficiency.
3. **Cross-Cluster Fair DRR Over Asynchronous Gossip:** Maintaining exact Shreedhar-Varghese DRR fairness across 16 stateless gateway replicas without a central Redis bottleneck requires low-overhead distributed credit synchronization.

---

## 7. What We Built & Measured Results (With Honesty Boundaries)

Measured directly in `/home/antigravity/verifiable-swarm-kit` (`v14.0.0`):

| Governor | Implementation Module | Measured Result (`v14.0.0`) | Explicit Honesty Boundary |
| :--- | :--- | :--- | :--- |
| **Zero-Float DRR Multi-Tenant Scheduler** | `src/runtime/fair_swarm_scheduler.py` (`ByzantineFairSwarmScheduler`) | Proven fair dispatch order (`['tenant-noisy-a', 'tenant-noisy-a', 'tenant-quiet-b', 'tenant-quiet-b', 'tenant-quiet-c']` under weighted quanta), No-Hoard deficit reset, revoked-`jti` pruning, and authorized dispatcher isolation (`INV-IFC-COMMIT-DRR-20`). | Single-process deterministic priority/DRR queue; distributed multi-host queue sharding is outside stdlib reference scope. |
| **Vegas AIMD & Anti-Slowloris Admission** | `src/guards/adaptive_concurrency_guard.py` (`AdaptiveConcurrencyAdmissionGuard`) | 100% zero-float integer Little's-Law/Vegas scaling, `congestion_rtt_floor_ms` anti-collapse, `MIN_RTT_RESET_SAMPLES` rollover, per-tenant Slowloris share cap, and `(actor_subject, token_id)` HMAC ticket binding (`INV-SUPPLY-SNAPSHOT-ADMISSION-21`). | Simulates/meters handler wall-clock `RTT` in integer milliseconds; does not hook Linux kernel TCP socket buffers directly. |
| **Hierarchical Token-Velocity & Control-Plane Reserve** | `src/guards/token_velocity_backpressure_guard.py` (`ZeroFloatTokenVelocityGovernor`) | 100% zero-float integer milli-token `GLOBAL -> TENANT -> WORKFLOW` leaky-bucket + sliding-window pools, `CRITICAL_CONTROL_PLANE` reserved headroom (`velocity:control_plane`), unused output-token refund, and Slowloris `vtok1` reaping (`INV-MODEL-ERASURE-VELOCITY-26`). | Enforces caller/gateway-reported token counts with overage penalties; real production LLM gateways must feed authoritative tokenizer counts from the model server into `settle_token_reservation`. |

---

## 8. Key Takeaways & Disproof Conditions

- **Core Takeaway:** Never let priority flags cross tenant boundaries, never let idle tenants hoard queue credits, reap stalled Slowloris reservations automatically, and permanently wall off at least 10–15% of global and tenant token velocity exclusively for `CRITICAL_CONTROL_PLANE` emergency operations.
- **Disproof Conditions:** These governors fail their own contract if: (a) Tenant A submitting 1,000 `"CRITICAL"` tasks delays Tenant B's first task past one DRR round, (b) a 1,000,000-token data-plane under-report overage blocks an authorized `CRITICAL_CONTROL_PLANE` reservation, or (c) any floating-point operation (`float`) is executed inside the scheduling, AIMD, or token-velocity calculation paths.
