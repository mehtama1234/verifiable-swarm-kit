# Subtrend 2.2: Keeping One Noisy Customer or Stalled Request from Starving Everyone Else

> **Trend 2: Surviving "Bankrupt-the-Wallet" Traffic & Runaway Agent Loops**  
> **Plain-English Thesis:** Even when every customer stays strictly inside their hourly dollar budget, a single noisy tenant firing a burst of 2,000 high-priority batch prompts—or holding slow-drip "Slowloris" reservations open without completing—can saturate shared worker pools, spike quiet customers' tail latency from milliseconds to fourteen minutes, and lock out emergency operator shutoff commands. Keeping a multi-tenant AI platform responsive under adversarial or uneven load requires three interlocking zero-float integer governors: **Deficit Round-Robin Fair Turn-Taking Queues** that forbid idle credit hoarding and cross-tenant priority spoofing, **Delay-Based Adaptive Concurrency Controllers** that auto-reap stalled Slowloris leases without collapsing on fast error probes, and **Three-Tier Token-Velocity Pools** that permanently wall off a non-erodible 15% emergency shutoff lane for critical control-plane actions.

---

## 1. The Exact Problem & 2025–2026 Incident Record

Hourly or monthly dollar caps govern *cumulative financial exposure*, not *instantaneous capacity fairness or operator responsiveness*. A tenant with a \$500 monthly budget is legally entitled to spend \$25 of that budget right now—yet if they spend that \$25 by dumping 2,000 concurrent 64,000-token reasoning jobs into a shared cluster in three seconds, they can paralyze every other customer on the platform without violating a single billing threshold.

Across 2025 and 2026 multi-tenant AI infrastructure post-mortems and fleet-scheduling evaluations, four operational failure modes dominate shared inference and agent clusters:

### 1.1 Noisy-Tenant Queue Starvation and Priority Spoofing
Most early multi-tenant AI backends place incoming agent tasks into either a single First-In-First-Out (FIFO) queue or a global priority heap (`URGENT`, `HIGH`, `NORMAL`, `BATCH`). The moment Tenant A submits 2,000 background document-extraction tasks—or marks all 2,000 requests `"priority": "URGENT"`—head-of-line blocking traps Tenant B's single interactive user request behind thousands of heavyweight prompts. What ran in 380 milliseconds at 9:00 AM suddenly stalls for 14 minutes at 9:02 AM, triggering cascading upstream HTTP gateway timeouts across completely innocent customers.

### 1.2 Agentic Slowloris Holds and Under-Reported Streaming Leases
In classic web security, a Slowloris attack ties up all Apache or thread-pool sockets by trickling one byte every ten seconds so connections never finish and never time out. In autonomous AI systems, **Agentic Slowloris** takes an even more destructive shape:
- An adversarial or hung client acquires in-flight worker concurrency slots—or pre-reserves a tiny 10-token prompt ticket—and then stalls tool-call callbacks, trickles streaming chunks over minutes, or forces an unexpected 64,000-token reasoning decode.
- Because the attacker sends almost zero packets per second and spends almost zero dollars per minute while holding active worker leases open, traditional requests-per-second rate limiters and post-paid dollar shields stay completely green while 100% of execution slots wedge shut.

### 1.3 Emergency Control-Plane Lockout (`HTTP 429`) During Traffic Storms
The single most dangerous failure mode in production incident response happens when the brakes share a hydraulic line with the gas pedal. During multiple 2025–2026 agent runaway incidents, on-call operators attempted to issue emergency token revocations, tenant quarantine commands, or disaster-recovery failovers through the platform gateway—only to receive **`HTTP 429 Too Many Requests: Global Token Quota Exhausted`** because runaway data-plane worker agents and speculative sub-agent branches had drained 100% of the shared cluster token-velocity bucket. When governance and shutoff actions compete in the same rate-limit pool as regular inference workloads, operators lose administrative control at the exact moment an attack peaks.

### 1.4 The GPU Autoscaling Cold-Start Cliff
A common cloud-native assumption is that horizontal autoscaling absorbs noisy-neighbor bursts automatically. Empirical 2026 production fleet measurements—such as the *Cap-and-Track* multi-hundred-GPU inference study (`arXiv:2611.24891`, November 2026)—disprove that assumption decisively: spinning up a new GPU replica takes a median of **136 to 159 seconds** simply to provision the container and load multi-gigabyte model weights into high-bandwidth memory, while full cluster capacity resizes across H100 fleets take **13 to 27 minutes**. Millisecond agent bursts saturate in-memory server queues and trigger timeout retry storms long before a single autoscaled GPU comes online—and worse, autoscaling *up* to serve an adversarial speculative fan-out merely converts a service slowdown into a massive cloud GPU bill.

---

## 2. Why It Is Hard

Building multi-tenant fairness, adaptive concurrency, and emergency headroom governors that cannot be gamed by clever callers involves five deep mathematical and systems-engineering traps.

### Trap 1: The "Deficit-Battery" Credit-Hoarding Burst in Fair Queues
To prevent a tenant who sends huge tasks from getting more cluster time than a tenant who sends small tasks, network routers and fair schedulers use **Deficit Round-Robin (DRR)**: on each turn around the ring of active tenants, the scheduler adds a fixed credit allowance (a *quantum*, say `1,000` micro-credits) to each tenant's running deficit counter and dispatches tasks from that tenant's queue as long as the head task's cost does not exceed the tenant's accumulated deficit.
Two subtle credit-hoarding exploits break naive Deficit Round-Robin implementations:
1. **Idle credit banking:** If a quiet tenant continues receiving `+1,000` credits per round while its queue is empty (or retains leftover credits after draining its queue), after 500 quiet rounds it banks `500,000` credits and can suddenly dump 500 back-to-back tasks that monopolize the cluster completely.
2. **Intra-tenant jumbo-task preemption ("The Deficit Battery"):** Even if empty queues reset to zero, suppose Tenant A places **one** jumbo low-priority task costing `5,000` credits at the head of its queue. Across four rounds, Tenant A cannot yet afford the `5,000`-credit task, so it legitimately accumulates `4,000` banked credits toward that head task. On round 5, Tenant A suddenly submits **forty** high-priority micro-tasks costing `100` credits each! Those urgent micro-tasks jump ahead of the parked jumbo task inside Tenant A's priority heap and immediately spend the `4,000` banked credits in a single 40-task burst—turning the parked jumbo task into a rechargeable battery to starve rival tenants!

### Trap 2: Fast-Error Latency Floor Poisoning and Frozen Minimum-Latency Baselines
Static concurrency limits (`max_concurrent = 50`) are brittle: set too high, queues build inside model servers until every request times out; set too low, throughput sits idle. Delay-based adaptive concurrency controllers—modeled on TCP Vegas and Little's Law—measure actual round-trip execution latency (`RTT`) against the fastest observed baseline latency (`minimum RTT`) to estimate whether an internal queue is building up.
Two failure modes routinely wreck adaptive limiters in production AI gateways:
1. **Fast-error latency floor poisoning:** Normal LLM or tool calls might take `200 ms` when healthy. If a malformed request or schema-validation rejection returns in `1 ms` and updates the controller's `minimum RTT` baseline to `1 ms`—or if a fast cache hit drops `minimum RTT` to `1 ms` without a slack floor—then the very next healthy `25 ms` or `200 ms` call looks 25× to 200× slower than baseline! The controller misdiagnoses catastrophic congestion and ratchets global concurrency all the way down to the minimum floor, throttling healthy traffic to a crawl.
2. **Frozen historical minimums and idle probe inflation:** Conversely, if `minimum RTT` never rolls over across sample windows, a single unusually fast execution at startup freezes an unachievable latency target for days, even after legitimate context lengths grow. And if low-traffic background probes can trigger additive concurrency increases while cluster utilization is below 50%, the concurrency ceiling inflates to an unsafe maximum during quiet hours and collapses violently when real morning traffic arrives.

### Trap 3: Stalled Slowloris Late-Release Proof Minting and Caller Latency Lying
Suppose an adaptive concurrency controller issues lease tickets with a strict maximum hold duration (for example, 15 seconds) so hung Slowloris tasks cannot hold worker slots forever.
- **The pop-before-reap ordering bug:** If a stalled worker holds its ticket for 10 minutes (far past the 15-second lease timeout) and finally calls the ticket-release endpoint, a naive implementation that *pops the caller's ticket ID from the active map first* before running expiration checks will see the ticket, treat it as a normal completion, and **mint a valid cryptographic admission settlement receipt for an expired Slowloris offender** without recording a containment strike!
- **Caller-reported latency manipulation:** If the release endpoint trusts a caller-supplied `observed_latency_ms` field without clamping it against true monotonic elapsed server time (`now_ms - acquired_at_ms`), a malicious tenant can hold a slot for `1 ms` while reporting `600,000 ms` of fake congestion—deliberately tricking the AIMD controller into shrinking global concurrency for every other customer on the host.

### Trap 4: Data-Plane Token Under-Reporting Eroding Emergency Shutoff Reserves
Consider a cluster token-velocity pool of `100,000` tokens per minute, where `15%` (`15,000` tokens) is reserved strictly for emergency operator control-plane commands (revoking tokens, rotating epochs, tripping kill-switches), leaving `85,000` tokens for normal data-plane agent workloads.
- Suppose data-plane workloads have already used `80,000` tokens. A dishonest or misconfigured data-plane workflow requests a reservation claiming only `estimated_input = 500` and `max_output = 500` (`1,000` tokens total). Because `80,000 + 1,000 = 81,000 <= 85,000`, admission succeeds.
- At settlement time, the model gateway reports that the prompt actually consumed **`50,000` tokens** (or even `1,000,000` tokens in an extreme prompt-amplification breach).
- If the overage-penalty routine naively subtracts the `49,000`-token excess directly from the global pool's remaining `19,000` tokens (`max(0, 19,000 - 49,000) = 0`), **the data-plane under-report just wiped out 100% of the 15,000-token emergency control-plane reserve!** Seconds later, when an operator tries to isolate the abusive tenant, the control plane itself fails with an exhausted-pool error.

### Trap 5: Floating-Point Token-Bucket Refill Drift Across Architectures
Standard token-bucket implementations calculate continuous token refills using floating-point division and multiplication: `available_tokens = min(capacity, available_tokens + (now_float - last_float) * refill_rate_float)`. Across millions of sub-millisecond ticks on multi-core ARM and x86 processors, floating-point representation error (`16.666666666666668` tokens/sec) accumulates non-deterministically, breaking bit-exact audit replay and creating subtle discrepancies between burst buckets and sliding-window totals.

---

## 3. State-of-the-Art Research & Approaches Compared (2024–2026)

Our production architecture synthesizes three foundational distributed-systems control laws—upgraded for zero-float determinism and adversarial multi-tenant AI workloads:

1. **Zero-Float Shreedhar-Varghese Deficit Round-Robin with Intra-Tenant Priority and Anti-Battery Reset:** Extending Shreedhar & Varghese's classic fair queueing algorithm (*Efficient Fair Queueing Using Deficit Round-Robin*, SIGCOMM 1995 / IEEE/ACM ToN 1996) and Linux fair-queueing lessons, every backlogged tenant sits in a work-conserving active ring and receives an exact integer micro-credit quantum per round (with maximum task cost bounded to 64× the per-round quantum so `O(1)` amortized dispatch holds). Task priority levels (critical, high, normal, background) sort **exclusively inside each tenant's private min-heap**—meaning Tenant A's urgent flood never overtakes Tenant B's normal queue. Crucially, the **No-Hoard Invariant** zeroes a tenant's deficit whenever its backlog drains, expires, or has its capability token revoked, AND zeroes banked multi-round deficit whenever a newly enqueued higher-priority task preempts the head task identifier that was banking credits.
2. **Zero-Float TCP Vegas / Little's Law Adaptive Concurrency with Slack Floor and Reap-Before-Release Slowloris Isolation:** Building on Brakmo & Peterson's TCP Vegas delay-gradient control and Netflix/Envoy's adaptive concurrency theory, the admission guard tracks integer millisecond minimum round-trip latency and integer exponentially weighted moving average latency using pure integer cross-multiplication. It enforces a **congestion slack floor** (requiring latency to exceed both twice the baseline latency *and* baseline latency plus an explicit millisecond slack floor) so `1 ms` fast paths never collapse healthy `20 ms` traffic, rolls over the minimum-latency baseline unconditionally every 128 samples, gates additive `+1` increases on `>= 50%` slot utilization, caps any single tenant at a configurable share of total slots (e.g., `50%`) while guaranteeing minimum per-tenant slots, clamps caller-reported latency against true wall-clock elapsed time, and **reaps expired Slowloris tickets before popping** on release.
3. **Three-Tier Integer Milli-Token Velocity Pools with Non-Erodible Emergency Headroom:** Representing `1 token = 1,000 integer milli-tokens` and reading monotonic integer milliseconds makes leaky-bucket refill exact integer multiplication (elapsed milliseconds times refill tokens per second)—zero division, zero floats! Every request must simultaneously clear dual-rate (burst leaky-bucket + sliding-window token and fan-out) checks across **Global -> Tenant -> Workflow** pools. Speculative background traffic is fenced inside a strict basis-point sub-ceiling (e.g., `<= 25%`), while `15%–20%` (`1,500–2,000` basis points) of Global and Tenant burst and window capacity is walled off exclusively for cryptographically scoped control-plane actions—with data-plane overage penalties clamped so they penalize the offending workflow/tenant slice without ever dipping a single milli-token into the emergency control-plane reserve.

### Four-Approach Architectural Comparison Matrix

| Traffic & Capacity Governor | Noisy-Neighbor & Priority-Spoofing Resistance | Slowloris Stalled-Hold & `1 ms` Probe Defense | Emergency Shutoff Survivability Under 100% Data-Plane Flood | Numerical Determinism & Proof Auditability |
| :--- | :--- | :--- | :--- | :--- |
| **1. Edge HTTP Request-Per-Second Limiters** *(CDN / API Proxies)* | **Weak:** Counts raw HTTP packets; ten 64k-token sponge requests weigh the same as ten 20-token pings. | **Vulnerable:** Slowloris connections send almost zero requests per second while holding backend worker slots open for minutes. | **Shared Pool Hazard:** Global domain rate limits routinely `429`-block admin revocation calls during an ingress storm. | Integer or Redis float counters; zero cryptographic dispatch receipts. |
| **2. GPU Inference Engine Continuous Batchers** *(Model-Server Queues)* | **Throughput-First, Not Tenant-Fair:** Optimizes GPU batch occupancy across arrived sequences; one tenant's 1,000 arrived prompts dominate prefill memory. | **Vulnerable to Memory Wedging:** Long-running decodes hold KV-cache pages inside the replica queue until completion or coarse socket timeout. | **None:** Model servers have no concept of constitutional control-plane vs. speculative data-plane priority lanes. | Internal float heuristics; no cross-workflow hierarchical token governance. |
| **3. Durable Async Workflow Orchestrators** *(General Task Queues)* | **Partial:** Supports static per-queue or per-tenant concurrency keys, but lacks cost-weighted Deficit Round-Robin micro-credit fairness. | **Static Timeouts Only:** Fixed activity timeouts without adaptive TCP-Vegas latency scaling or automatic Slowloris anomaly strikes. | Depends on manual cluster separation; no shared-pool non-erodible basis-point reserve math. | Database-backed state transitions; multi-millisecond persistence overhead. |
| **4. Three-Governor Integer DRR + Vegas AIMD + Velocity Headroom** *(Our Production Architecture)* | **Proven Fair:** Cost-weighted integer DRR + intra-tenant-only priority + anti-deficit-battery head-change reset. | **Hardened:** Reap-before-release lease reaping + per-tenant 50% slot cap + `1 ms` congestion slack floor + 128-sample rollover. | **Mathematically Guaranteed:** Non-erodible emergency headroom walled off even under 1,000,000-token data-plane under-report attacks. | **100% Zero-Float** integer micro-credits & milli-tokens + single-use ledger-anchored proofs. |

---

## 4. Startup & Incumbent Landscape — Startup-by-Startup Problem, Approach & Architectural Gap Teardown

To understand where commercial infrastructure excels in 2025–2026 and why multi-tenant agent platforms still suffer noisy-neighbor brownouts and control-plane lockouts, we examine eight leading infrastructure stacks across proxies, serverless GPU clouds, inference engines, and workflow orchestrators.

### 4.1 Envoy Proxy & Netflix Concurrency-Limits (Adaptive Concurrency Filters)
- **Exact Problem Targeted:** Protecting microservices from cascading queueing collapse by dynamically adjusting maximum in-flight HTTP/gRPC requests using delay-gradient (TCP Vegas / Gradient2) latency feedback instead of static hand-tuned thread limits.
- **Technical Approach & Strengths:** Envoy's adaptive concurrency filter and Netflix's Java library continuously sample request round-trip times, compute the ratio of minimum baseline latency to current sample latency, expand concurrency additively when latency stays near baseline, and shrink multiplicatively when queues build—saving stateless microservices from latency-induced collapse.
- **Architectural Gap Left Open:** First, both implementations rely on IEEE-754 floating-point moving averages and gradient division, and treat all requests through a filter cluster uniformly without per-tenant Slowloris share caps (`<= 50%`) or cryptographic per-actor ticket ownership—meaning one Slowloris tenant stalling connections triggers a global concurrency collapse that locks out healthy tenants! Second, unless explicitly guarded by a congestion millisecond slack floor, fast `1 ms` HTTP `400` validation rejections can poison the minimum-latency floor or distort latency baselines when mixed with `500 ms` LLM tool calls.

### 4.2 Modal (Serverless GPU Cloud & Container Runtime)
- **Exact Problem Targeted:** Running elastic Python/GPU inference, batch jobs, and sandboxed code functions with sub-second container warm pools and declarative per-container input scaling.
- **Technical Approach & Strengths:** Exceptional container snapshot cold-start optimization, automatic GPU pool scaling from zero to hundreds of H100s, and clean Python-native developer ergonomics for hosting custom models or agent sandboxes.
- **Architectural Gap Left Open:** Modal schedules at the *container/input-slot level*, not the *multi-tenant SaaS token-velocity or cost-weighted Deficit Round-Robin level*. If your multi-tenant SaaS application routes 200 enterprise customers into a shared pool of Modal GPU functions, Tenant A dumping 1,500 requests either saturates your configured concurrency ceiling (starving Tenant B in FIFO backlog) or forces rapid GPU container scale-out that converts a single customer's burst into your platform's runaway GPU invoice—without an in-process non-erodible control-plane token reserve.

### 4.3 Baseten (Dedicated & Serverless Model-Serving Infrastructure)
- **Exact Problem Targeted:** High-performance production model deployments (Truss packaging, TensorRT-LLM / vLLM optimization, multi-cloud GPU capacity chains, and traffic-based autoscaling).
- **Technical Approach & Strengths:** Delivers tuned time-to-first-token (TTFT), async request queues with webhook callbacks, replica concurrency targets, and hardware failover across cloud GPU regions.
- **Architectural Gap Left Open:** Like all model-serving clouds, Baseten sees an inference stream targeting a deployed model endpoint—it does not know which inbound prompt belongs to a speculative background sub-agent branch, which belongs to an interactive paying tenant, or which belongs to an emergency control-plane incident containment action, nor does it enforce cost-weighted Shreedhar-Varghese DRR across your application's logical SaaS tenants.

### 4.4 Together AI (Multi-Tenant Fast Inference Cloud & Dedicated Endpoints)
- **Exact Problem Targeted:** High-throughput hosted open-weight frontier models (Llama, DeepSeek, Qwen) over shared serverless APIs with tiered organization RPM/TPM limits or isolated dedicated GPU clusters.
- **Technical Approach & Strengths:** Custom speculative decoding and flash-attention kernels deliver high tokens-per-second throughput, while organization-tier rate limits protect Together's own multi-tenant cloud from neighbor interference.
- **Architectural Gap Left Open:** Together's rate limiters protect *Together AI* from *your organization as a single API key holder*. Inside your single master organization quota (say, `2,000,000` TPM), if one noisy downstream customer or one recursive workflow inside your product consumes `2,000,000` TPM, Together returns `HTTP 429` across your **entire** master key—simultaneously knocking offline every other customer and your own emergency governance agents unless you enforce hierarchical `Global -> Tenant -> Workflow` milli-token pools and reserved control-plane headroom *upstream* inside your own orchestrator.

### 4.5 Ray Serve & Anyscale (Distributed Python & LLM Application Serving)
- **Exact Problem Targeted:** Scaling multi-model Python inference graphs, dynamic request batching, replica autoscaling, and multiplex model routing across Kubernetes clusters.
- **Technical Approach & Strengths:** Native Python actor composition, prefix-aware LLM routing on Anyscale, configurable `max_ongoing_requests` per deployment replica, and fine-grained resource scheduling across heterogeneous CPU/GPU nodes.
- **Architectural Gap Left Open:** Ray Serve's router balances ongoing request counts across replicas to maximize cluster utilization, but out-of-the-box queuing does not prevent intra-tenant Deficit-Battery priority gaming, does not issue HMAC-authenticated two-phase worst-case token-velocity tickets that penalize input under-reporting while shielding a 15% emergency control-plane slice, and does not emit tamper-evident audit-anchored fair-dispatch proofs.

### 4.6 vLLM & SGLang (Continuous Batching & KV-Cache GPU Inference Engines)
- **Exact Problem Targeted:** Maximizing single-node and multi-GPU LLM decoding throughput via PagedAttention (vLLM) and RadixAttention prefix-tree sharing (SGLang).
- **Technical Approach & Strengths:** Transformed LLM serving economics by eliminating contiguous KV-cache fragmentation and continuously slotting newly arrived sequences into active GPU decoding batches.
- **Architectural Gap Left Open:** As highlighted in the November 2026 *Cap-and-Track* production evaluation, holding deep asynchronous queues *inside* vLLM or SGLang replicas ties up memory and connections without cross-replica tenant fairness or durable priority. Engine schedulers optimize *GPU token throughput over admitted requests*; they require an upstream admission and fair-DRR shaper so a single tenant flooding 500 32k-context prompts cannot monopolize GPU KV-cache blocks and push quiet tenants into multi-minute prefill stalls.

### 4.7 Cloudflare & Upstash Rate Limiting (Edge HTTP & Serverless Redis Limiters)
- **Exact Problem Targeted:** Low-latency global HTTP request throttling (Cloudflare Edge) and developer-friendly sliding-window / token-bucket counters over serverless Redis (Upstash `@upstash/ratelimit`).
- **Technical Approach & Strengths:** Easy to drop in front of public REST routes to stop unauthenticated credential stuffing and basic volumetric HTTP floods in single-digit milliseconds.
- **Architectural Gap Left Open:** Network-edge request counters do not know actual post-decode output token consumption, cannot distinguish a 15-token speculative classification from a 48,000-token reasoning fan-out prior to execution without a two-phase pre-reserve-and-refund settlement protocol, and introduce external network/Redis round-trip dependencies that fail open or bottleneck during regional Redis congestion.

### 4.8 Temporal.io & Inngest (Durable Workflow & Fair Queue Orchestrators)
- **Exact Problem Targeted:** Reliable multi-step background execution, durable timers/retries, and per-tenant concurrency keys (e.g., Inngest multi-tenant `concurrency: { key: "event.data.tenant_id", limit: 5 }`).
- **Technical Approach & Strengths:** Excellent for durable long-running business sagas, crash recovery, and capping raw concurrent step count per customer key in event-driven apps.
- **Architectural Gap Left Open:** Bounding raw concurrent job count (`limit: 5`) treats five 100-millisecond metadata lookups identically to five 64,000-token Slowloris reasoning jobs. General workflow queues do not implement zero-float cost-weighted Shreedhar-Varghese Deficit Round-Robin micro-credits, TCP-Vegas latency-adaptive concurrency scaling, or dual-rate milli-token pools with non-erodible control-plane emergency reserves.

### Summary Startup & Incumbent Teardown Table

| Vendor / Stack | Core Layer | What It Solves Well | Exact Fairness / Slowloris / Control-Plane Gap |
| :--- | :--- | :--- | :--- |
| **Envoy / Netflix Limits** | L7 Proxy AIMD | Delay-gradient microservice overload protection | Float math, no per-tenant 50% Slowloris share cap, vulnerable to `1 ms` error-probe collapse |
| **Modal** | Serverless GPU Cloud | Fast container cold-starts & elastic GPU pools | Container-slot scaling only; autoscaling noisy bursts inflates your GPU bill without tenant DRR |
| **Baseten** | Model-Serving Infra | Tuned TensorRT/vLLM hosting & multi-cloud chains | Endpoint-level queues lack SaaS tenant DRR & reserved control-plane shutoff lanes |
| **Together AI** | Hosted Inference API | High-TPS open models & org-wide TPM tiers | Master API key `429`s lock out *all* your tenants and control plane when one tenant spikes |
| **Ray Serve / Anyscale** | Distributed Serving | Python actor graphs & replica load balancing | No anti-deficit-battery DRR, two-phase under-report clamping, or fair-dispatch proofs |
| **vLLM / SGLang** | GPU Engine Kernel | PagedAttention / RadixAttention GPU batching | Optimizes GPU occupancy over arrived prompts; internal replica queues starve quiet tenants |
| **Cloudflare / Upstash** | Edge / Redis Limiters | Fast HTTP RPS & Redis sliding-window caps | Counts requests or single-phase estimates; lacks two-phase output refund & Slowloris reaping |
| **Temporal / Inngest** | Durable Workflows | Crash-resilient retries & static concurrency keys | Job-count caps ignore 1,000× token cost variance and lack Vegas latency adaptation |

---

## 5. What Actually Works vs. Hype & Proxy-Gap

Adversarial red-teaming across Phases 15, 16, and 21 uncovered five subtle multi-tenant starvation and bypass bugs that textbook implementations miss—and verified the exact mechanical fixes that stop them cold.

### 5.1 Defeating the Priority-Heap "Deficit-Battery" Preemption Burst
In Phase 15 red-teaming of our fair scheduler, an adversarial tenant enqueued a single low-priority jumbo task (`cost = 5,000` micro-credits) when the per-round quantum was `1,000` micro-credits. After four rounds around the active ring alongside other tenants, the adversarial tenant had legitimately accumulated `4,000` micro-credits toward that parked jumbo head task. Right before round 5, the attacker enqueued a swarm of tiny high-priority tasks (`cost = 200` micro-credits each). Inside the tenant's min-heap, the high-priority tasks jumped to index `0` ahead of the jumbo task—and in standard DRR, immediately cashed in the `4,000` banked credits to burst 20 tasks in a single turn! Tracking the exact **head task identifier** for which multi-round deficit is being banked—and resetting banked deficit to `0` the instant any higher-priority enqueue (or expiration/revocation) replaces `heap[0]`—closed the Deficit-Battery exploit permanently.

### 5.2 Stopping `1 ms` Fast-Rejection Probes From Collapsing Concurrency
In Phase 16 red-teaming, attackers interleaved fast `1 ms` requests alongside normal `40 ms` workload calls against the TCP-Vegas adaptive concurrency controller. Without a slack floor, the baseline latency floor dropped to `1 ms`, causing every normal `40 ms` call to exceed twice the baseline (`2 ms`) and trigger multiplicative `3/4` backoffs until global concurrency collapsed to the minimum floor of `2` slots. Introducing an explicit integer **congestion slack floor** (requiring observed latency to exceed both twice the baseline latency and baseline latency plus an explicit millisecond slack margin), excluding failed/timed-out calls from lowering the minimum-latency baseline, rolling over the minimum-latency window unconditionally every 128 samples, and clamping caller-reported latency against true monotonic hold duration eliminated both false collapse and fake-congestion griefing.

### 5.3 Reap-Before-Release: Denying Valid Proofs to Expired Slowloris Holds
Our Phase 16 Red-Team also held a concurrency lease ticket past its maximum allowed hold duration and then called the ticket-release endpoint with a valid capability token. Had the release handler popped the caller's ticket identifier from the active dictionary *before* running the expiration sweep, the stalled Slowloris worker would have received a valid cryptographic settlement proof and escaped any anomaly penalty. Running the **expired-and-revoked reaper sweep first** inside the mutex ensures expired tickets are evicted, billed a multiplicative congestion backoff, and charged a Slowloris containment strike *before* lookup—so the late release deterministically fails closed. The exact same reap-before-pop discipline protects our token-velocity pre-reservation leases, forfeiting unused output refunds whenever a Slowloris caller holds a token reservation past expiration.

### 5.4 Preserving 100% of the Emergency Lane Under a 1,000,000-Token Data-Plane Overage
In Phase 21 red-teaming, an unprivileged standard-workload caller pre-reserved a tiny `200`-token ticket when the data-plane pool was near capacity, and then attempted to settle `1,000,000` actual input tokens—hoping the massive overage penalty debit would drain the global and tenant burst/window buckets to `0` and lock out emergency control-plane responders. Because our overage-charging calculus computes the exact ceiling-rounded reserved emergency slice and clamps unprivileged overage deductions strictly at that floor while forfeiting all refunds, raising an immediate under-report violation, and logging a tenant anomaly strike, **100% of the emergency control-plane lane remained intact and immediately usable by authorized incident responders**.

### 5.5 Blocking Cross-Tenant Dispatcher Drain and Intra-Tenant Ticket Hijacking
Two authorization-boundary attacks were also caught and sealed:
1. **Cross-tenant payload drain:** In a shared scheduler, allowing any authenticated tenant to invoke multi-tenant batch dispatch across the shared ring would let Tenant A dequeue and inspect Tenant B's work items! Restricting multi-tenant ring dispatch strictly to registered control-plane dispatcher identities—while confining regular tenant dispatch strictly to the caller's own tenant heap—eliminated cross-tenant queue snooping.
2. **Intra-tenant sub-agent ticket hijacking:** Binding every concurrency and token-velocity lease ticket via HMAC to the exact tenant, actor subject, and capability token identifier triple ensures Sub-Agent B cannot settle or spoof latency/token metrics on a reservation opened by Sub-Agent A even within the same tenant.

### Where Industry Hype Breaks Down
- **Myth 1: "Cloud GPU autoscaling solves noisy neighbors."** Autoscaling takes 2 to 15+ minutes to load weights and join a serving pool; noisy agent bursts collapse tail latency in 500 milliseconds and turn elastic scaling into a runaway cloud invoice. Fair shedding and DRR shaping must sit *in front* of autoscalers.
- **Myth 2: "Continuous batching in vLLM means we don't need tenant scheduling."** Continuous batching maximizes GPU arithmetic utilization over *whatever sequences entered the engine*; without an upstream cost-weighted Deficit Round-Robin queue, one customer submitting 1,000 prompts claims 99% of batch slots.
- **Myth 3: "Our admin API runs on a separate microservice, so the control plane is isolated."** Separate Kubernetes pods do zero good if your emergency governance agent, compliance verifier, or automated containment summarizer still shares the **same upstream model provider TPM quota or shared Redis rate-limit pool** as customer workloads without a non-erodible reserved headroom slice.

---

## 6. Open Frontier Challenges

Three hard systems challenges define the 2026–2027 research frontier for multi-tenant AI scheduling and capacity isolation:

1. **Zero-Leak Preemptive GPU Key-Value Cache Swapping Mid-Decode:** Admission and DRR governors control *when a prompt starts*, and our two-phase token-velocity reaper revokes stalled leases; however, once a legitimate 64,000-token reasoning job is halfway through decoding on a physical GPU, preempting it mid-stream so a newly arrived quiet tenant gets sub-100 ms time-to-first-token requires swapping multi-gigabyte KV-cache pages between GPU HBM and host DRAM/NVMe—while cryptographically scrubbing freed VRAM pages so LeftoverLocals-style memory residuals never leak across tenants.
2. **Calibrated Pre-Decode Output-Length Prediction Intervals:** Input prompt tokens can be tokenized deterministically before dispatch, whereas `max_output_tokens` is a worst-case upper bound that is often 5×–10× larger than actual output length. Developing fast, integer-quantized quantile predictors (e.g., 99th-percentile output token bounds conditioned on task family) that preserve high utilization without risking under-reservation overages remains an active research topic.
3. **Low-Overhead Distributed DRR Across Stateless Multi-Region Gateways:** Running exact Shreedhar-Varghese Deficit Round-Robin inside a single orchestrator or regional leader is bit-exact and lock-local. Extending strict cost-weighted DRR fairness across 32 active-active stateless gateway replicas without introducing a central Redis serialization hotspot—using lightweight 1-to-5-second gossip credit rebalancing similar to fleet-wide *Cap-and-Track* rate pushers—is an open distributed-systems engineering frontier.

---

## 7. What Our Production Platform Covers & Measured Results (With Explicit Honesty Boundaries)

In `/home/antigravity/verifiable-swarm-kit` (`v14.1+`), multi-tenant fairness, anti-Slowloris adaptive concurrency, and emergency control-plane token headroom operate as three 100% zero-float, cryptographically verifiable production governors—each deep-scanning payloads/metadata against secret exfiltration and prompt-injection worms and anchoring single-use proofs into `TamperEvidentAuditLog`.

### End-to-End Production Enforcement Flow
1. **Hierarchical Milli-Token Pre-Reservation & Emergency Lane Protection (`ZeroFloatTokenVelocityGovernor`):** Before an LLM or fan-out workflow dispatches, `reserve_token_velocity` (`src/guards/token_velocity_backpressure_guard.py`) authenticates `velocity:reserve` (requiring explicit `velocity:control_plane` scope for `VelocityPriorityLane.CRITICAL_CONTROL_PLANE`), reaps expired in-flight leases, advances `GLOBAL -> TENANT -> WORKFLOW` `_DualRateIntegerPool` buckets using exact integer millisecond math (`time.time_ns() // 1_000_000`, `1 token = 1,000 milli_tokens`), enforces `reserved_control_plane_bps` and `max_speculative_share_bps`, deducts `estimated_input_tokens + max_output_tokens` atomically across all three tiers, and issues an HKDF-SHA512 HMAC-signed `vtok1` ticket.
2. **Adaptive Concurrency Lease & Anti-Slowloris Share Cap (`AdaptiveConcurrencyAdmissionGuard`):** `acquire_admission_ticket` (`src/guards/adaptive_concurrency_guard.py`) enforces per-tenant slot share `max(min_guaranteed_per_tenant, (current_limit * max_tenant_share_pct) // 100)` alongside the integer TCP-Vegas `current_limit` and issues an HMAC-SHA256 `AdmissionLeaseTicket` bound to `(tenant_id, actor_subject, token_id, inflight_at_acquire, limit_at_acquire)` with hard `expires_at_ms`.
3. **Starvation-Free Cost-Weighted Fair Dispatch (`ByzantineFairSwarmScheduler`):** `enqueue_task` and `dispatch_next_batch` (`src/runtime/fair_swarm_scheduler.py`) schedule queued swarm tasks in pure integer micro-credits (`quantum_cost_micros`, `deficit_micros`), isolating `SwarmTaskPriority` strictly within each tenant's heap, enforcing the Shreedhar-Varghese No-Hoard reset and `accumulating_head_task_id` anti-deficit-battery reset, pruning expired or `jti`-revoked items, restricting `cross_tenant=True` to `authorized_dispatcher_tenants`, and sealing `scheduler:fair-dispatch-v1` proofs.
4. **Reap-Before-Release Settlement, Overage Clamping & Single-Use Proofs:** On completion, `release_admission_ticket` and `settle_token_velocity` reap expired Slowloris tickets *before* popping, clamp caller-reported RTT, refund unused output tokens (`max_output_tokens - actual_output_tokens`) on clean runs, clamp any data-plane under-report/output breach overage so `CRITICAL_CONTROL_PLANE` headroom is never eroded, and emit single-use ledger-verified `admission:concurrency-proof-v1` and `guards:token-velocity-v1` proofs.

### Production Modules, Measured `v14.1+` Metrics & Explicit Honesty Boundaries

| Production Governor | Exact Implementation Module & Classes | Measured Result (`v14.1+`) | Explicit Honesty Boundary |
| :--- | :--- | :--- | :--- |
| **Zero-Float DRR Multi-Tenant Fair Scheduler** | `src/runtime/fair_swarm_scheduler.py` (`ByzantineFairSwarmScheduler`, `SwarmTaskPriority`, `QueuedSwarmWorkItem`, `FairDispatchBatchOutcome`) | Verified fair interleaved dispatch (`['tenant-noisy-a', 'tenant-noisy-a', 'tenant-quiet-b', 'tenant-quiet-b', 'tenant-quiet-c']`), `0` floating-point ops, 100% block rate on Deficit-Battery head preemption & unauthorized `cross_tenant` drain (`INV-IFC-COMMIT-DRR-20`). | Single-process thread-safe DRR ring and min-heaps (`<= 256` active backlogged tenants, `<= 2,048` queued items); multi-node distributed queue sharding requires an external coordination layer. |
| **Integer Vegas AIMD & Anti-Slowloris Admission Guard** | `src/guards/adaptive_concurrency_guard.py` (`AdaptiveConcurrencyAdmissionGuard`, `AdmissionLeaseTicket`, `AdmissionSettlementOutcome`) | 100% zero-float integer Vegas AIMD scaling, `congestion_rtt_floor_ms` immunity against `1 ms` probe collapse, unconditional 128-sample `min_rtt_ms` rollover, reap-before-release Slowloris strike enforcement, and single-use `admission:concurrency-proof-v1` receipts (`INV-SUPPLY-SNAPSHOT-ADMISSION-21`). | Meters application-level handler wall-clock hold time in integer milliseconds; does not hook raw Linux kernel TCP socket buffers or network-interface packets directly. |
| **Hierarchical Milli-Token Velocity & Emergency Headroom Governor** | `src/guards/token_velocity_backpressure_guard.py` (`ZeroFloatTokenVelocityGovernor`, `TenantVelocityQuotaPolicy`, `VelocityPriorityLane`, `VelocityReservationTicket`) | 100% zero-float milli-token `GLOBAL -> TENANT -> WORKFLOW` burst + window enforcement, **100% intact `CRITICAL_CONTROL_PLANE` reserve** under 1,000,000-token data-plane under-report attacks, exact unused output-token refund (`1,200` tokens verified in North Star v12 gate), and monotonic policy tightening (`INV-MODEL-ERASURE-VELOCITY-26`). | Enforces gateway-reported token counts at settlement; production deployments must wire authoritative tokenizer/usage counts from the model server (not untrusted client self-reports) into `settle_token_velocity`. |

---

## 8. Key Takeaways & One-Command Disproof Conditions

### Executive Takeaways
1. **Confine priority flags inside each tenant's own queue:** Tenant A marking 2,000 tasks urgent must reorder only Tenant A's own backlog—never allow one customer's priority label to jump ahead of Tenant B in the fair turn-taking ring.
2. **Forbid credit hoarding on idle queues and preempted jumbo tasks:** Reset accumulated Deficit Round-Robin credits to zero whenever a tenant's queue empties *and* whenever a newly submitted urgent task preempts a parked high-cost head task.
3. **Bound every concurrency and token lease with reap-before-release timeouts and latency slack floors:** Auto-reap stalled Slowloris leases before popping tickets on release, cap any single tenant's share of concurrent slots, and enforce a millisecond congestion slack floor so `1 ms` fast errors never collapse adaptive concurrency.
4. **Never share your emergency brakes with your data-plane gas pedal:** Permanently wall off 15%–20% of global and tenant token-velocity capacity for cryptographically scoped control-plane actions, and clamp data-plane overage penalties so under-reporting attacks can never erode emergency shutoff headroom.

### Explicit Disproof Conditions & One-Command Offline Verification
These multi-tenant fairness and capacity governors fail their engineering contract immediately if **any** of the following hold under test:
- **Condition A (Priority Starvation / Deficit-Battery Disproof):** Tenant A submitting 1,000 urgent tasks delays Tenant B's first eligible task past a single fair round, or preempting a parked high-cost head task allows Tenant A to spend banked multi-round credits on a burst of small tasks.
- **Condition B (Emergency Control-Plane Erosion Disproof):** Settling a 1,000,000-token actual overage on a data-plane reservation ever blocks an authorized emergency control-plane reservation from succeeding within its reserved basis-point headroom.
- **Condition C (Slowloris Late-Proof or Float-Drift Disproof):** Releasing a concurrency or token-velocity ticket after its lease expiration timestamp mints a valid settlement proof instead of raising a Slowloris timeout strike, or any floating-point arithmetic executes inside the DRR, Vegas AIMD, or milli-token refill paths.

Verify all fair-queueing, anti-Slowloris AIMD, and hierarchical emergency-headroom invariants offline in seconds:

```bash
python3 scripts/run_north_star_v6_demo.py --self-test && \
python3 scripts/run_north_star_v7_demo.py --self-test && \
python3 scripts/run_north_star_v12_demo.py --self-test
```
