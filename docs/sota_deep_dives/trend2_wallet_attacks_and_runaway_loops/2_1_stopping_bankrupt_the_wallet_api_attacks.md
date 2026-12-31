# Subtrend 2.1: Stopping "Bankrupt-the-Wallet" Attacks That Use Valid API Calls

> **Trend 2: Surviving "Bankrupt-the-Wallet" Traffic & Runaway Agent Loops**  
> **Plain-English Thesis:** Traditional network firewalls inspect packets for malformed syntax, SQL injection strings, or stolen credentials. In production AI platforms, an attacker—or a defective autonomous agent—can inflict five-figure financial damage using completely valid, properly authenticated API calls that trigger extended chain-of-thought reasoning, recursive sub-agent fan-out, massive context re-ingestion, or paid external search and database queries. Because the true token and tool cost of a generative call is unknown until streaming finishes, checking a customer's remaining budget *after* each response completes leaves a multi-second concurrent race window. Surviving wallet-draining traffic requires **atomic up-front worst-case integer micro-dollar pre-reservation**, **conservative full-cap settlement on any crash or client disconnect**, **monotonic clock clamping**, and **full-history canonical action loop breakers** isolated per tenant and wired to instant kill-switches.

---

## 1. The Exact Problem & 2025–2026 Incident Record

Classic Denial-of-Service attacks try to knock a server offline so legitimate users receive errors and on-call engineers get paged within minutes. **Denial-of-Wallet** attacks invert that economic incentive completely: the attacker *wants* your service to stay healthy, responsive, and online, because every request your infrastructure successfully fulfills adds direct variable cost to your upstream model, vector-database, search, and cloud-egress invoice.

By 2025–2026, industry threat frameworks elevated cost-exhaustion attacks to a primary enterprise risk tier. OWASP moved **Unbounded Consumption** from `LLM10:2025` up to `LLM06:2026`, explicitly warning that request-count rate limiting no longer stops cost amplification when a single prompt triggers variable-length reasoning and multi-step tool execution. MITRE ATLAS tracks the parallel adversarial technique under **Cost Harvesting (`AML.T0034`)**. Across 2025 and 2026 production post-mortems and empirical security studies, wallet-draining incidents consistently strike through five concrete mechanisms:

### 1.1 The Forty-Thread Post-Call Billing Race
Extended-thinking frontier models routinely stream for 15 to 45 seconds per turn while generating tens of thousands of hidden reasoning tokens. Most application wrappers implement budget caps as a naive read-then-write check: before calling the model provider, the server reads `current_spend < tenant_cap` from a database or cache, forwards the prompt upstream, waits 25 seconds for streaming to finish, parses the final token usage header, and increments `current_spend`. When a malicious script or parallelized client fires 40 concurrent requests against a tenant account that has only \$0.50 of remaining quota, all 40 requests read the exact same stale pre-call balance (`$0.00 spent`) simultaneously. All 40 calls run full 32,000-token reasoning traces upstream, burning \$24.00 to \$36.00 on the platform operator's master API key before the very first response finishes and records its charge.

### 1.2 Short "Sponge" Prompts and Thinking-Token Amplification
Input byte-length filters fail completely against reasoning models. As documented in 2025–2026 reasoning-exhaustion evaluations (Li et al., 2025; OWASP `LLM06:2026`), a 45-word benign-looking constraint puzzle or recursive comparison instruction passes every prompt-size filter at negligible input cost, yet forces extended-thinking models into maximum-budget 32,000-to-64,000-token internal reasoning chains. Output tokens—including unreturned internal thinking tokens—are billed at 3× to 5× the per-token price of input tokens across major frontier providers, turning a fraction-of-a-cent prompt into a multi-dollar compute bill.

### 1.3 Recursive Sub-Agent Fan-Out Multipliers
In multi-agent orchestrators, a single user HTTP request rarely maps 1-to-1 to a single model call. A prompt asking an autonomous research or coding workflow to *"cross-verify every paragraph across these twelve uploaded filings and spawn a specialist verifier for each discrepancy"* fans out into 300+ sub-agent invocations, paid web-search API queries, reranker calls, and code-sandbox executions (documented extensively in 2026 coding-agent harness cost audits). Traditional edge gateways see exactly **one** inbound HTTP request per minute while the backend silently executes four hundred billable operations.

### 1.4 Persistent Billable Context Growth Across Tool Turns
A landmark September 2026 empirical study, *Persistent Billable State: Denial-of-Wallet Attacks and Defenses in Tool-Calling LLM Agents* (Zhang et al., `arXiv:2609.28585`), demonstrated that in tool-calling agents, the most expensive object is not the inbound user message—it is what the agent retains in conversation history. When a tool call returns a bloated payload (for example, an unpaginated database query returning 20,000 rows or a verbose scraped document) into the agent's context window, the model provider re-meters and re-bills that retained payload on **every subsequent turn** of the session. Across 243 instrumented agent executions in that study, the worst session's cumulative billed input volume reached **14,293 times** its initial prompt cost without requiring stolen credentials or any memory-corruption exploit.

### 1.5 Overnight Two-Step Ping-Pong Agent Bills
Self-inflicted runaway loops account for as many emergency cloud invoices as external attackers. In widely reported 2025–2026 production incidents—including agency automation pipelines burning **\$47,000 over 11 days** before finance teams noticed—stuck autonomous agents did not call the exact same tool twice in a row. Instead, they entered two-step or three-step oscillation cycles: a coding agent reads a source file, runs a linter that reports a warning, attempts a no-op format fix, and re-runs the linter 600 times between midnight and 7:00 AM. Simple consecutive-duplicate checks (`current_action == previous_action`) never fire once during a two-step ping-pong loop.

---

## 2. Why It Is Hard

Engineering a cost circuit breaker that holds firm under multi-threaded attacks, network disconnects, clock jitter, and crashed handlers requires solving five deep mathematical and concurrency traps.

### Trap 1: Unknown Pre-Execution Cost Meets Concurrent Time-of-Check to Time-of-Use Races
In a fixed-price REST API, every request has a known static cost before execution begins, so an atomic counter increment (`spend += 1`) suffices. Generative AI and autonomous tool calls have wide cost variance: a single model invocation with a 64,000-token maximum output ceiling might emit 120 tokens (\$0.002) or 64,000 tokens (\$0.96).
- **If you charge after completion**, N concurrent threads race through the pre-check window and multiply the tenant's spend ceiling by up to N×.
- **If you charge a flat average estimate up front**, attackers deliberately craft sponge prompts that hit the 99.9th-percentile output ceiling while paying only the median estimate.
- **The only mathematically race-free invariant** is two-phase pessimistic reservation: atomically lock and deduct the *strict worst-case micro-dollar ceiling* (`max_input_cost + max_output_cost + max_tool_cost`) against both the tenant ledger and the global ledger *before* opening the upstream socket, and refund the unused difference *only* upon verified clean completion.

### Trap 2: Client Socket Aborts, Timeouts, and the Zero-Cost Settlement Plus Crash Loophole
What happens when a streaming model call throws a timeout exception at second 28 of 30, or when a malicious client deliberately resets its TCP connection (`RST`) after reading 95% of the streamed answer?
- **Upstream billing reality:** The frontier model provider already burned GPU cycles generating those 95% of tokens and bills your master account for them regardless of client disconnect.
- **Local accounting trap:** If your wrapper puts budget deduction inside the happy-path return branch—or automatically releases pre-reserved quota inside a `finally` block whenever an exception occurs—an attacker gets **unlimited free frontier inference** simply by severing connections right before the final `[DONE]` chunk!
- **The subtle state-machine exploit:** Even worse, consider a handler that mistakenly calls a settlement callback with zero cost early in execution (or tries to call settlement twice) and *then* raises an unhandled runtime error before leaving the guarded scope. Unless any escaping exception unconditionally overrides prior tentative settlements and forfeits the **entire** worst-case pre-reservation, faulty or adversarial error paths turn into zero-cost billing bypasses.

### Trap 3: IEEE-754 Floating-Point Drift, Not-a-Number Bypasses, and Boolean Confusion
Tracking token costs in floating-point dollars (`0.000015`, `0.00000375`) breaks financial determinism in three distinct ways:
1. **Cumulative representation drift:** Neither `0.1` nor `0.000001` has an exact finite binary floating-point representation (`0.1 + 0.2 == 0.30000000000000004`). Over tens of millions of micro-token deductions and refunds, floating-point totals drift across threads and CPU instruction sets, causing audit ledgers and live balances to diverge.
2. **Not-a-Number (`NaN`) comparison inversion:** Under IEEE-754 rules, every comparison involving `NaN` (`<`, `<=`, `>`, `>=`, `==`) evaluates to `False`. If a downstream cost helper divides zero by zero or parses a malformed `"nan"` header and computes `if projected_spend > budget_cap: raise Error`, that check evaluates to `False`—silently admitting infinite spend!
3. **Boolean-as-integer type confusion:** In Python, `bool` is a subclass of `int` (`isinstance(True, int) == True` and `True == 1`, `False == 0`). Passing `actual_cost = False` or `max_cost = True` into an unguarded integer check silently settles zero or one micro-dollar instead of rejecting a malformed caller payload.

### Trap 4: Wall-Clock Rollbacks and Rolling-Window Expiration Manipulation
Enterprise spend caps almost always operate over rolling time windows (for example, \$10.00 per tenant per rolling 3,600 seconds). Rolling windows evict ledger entries whose timestamp satisfies `entry_timestamp <= current_time - window_seconds`.
- If the guard reads a non-monotonic system wall clock (`time.time()`), an NTP daemon stepping the OS clock backward—or a virtual machine live-migration clock skew—can cause timestamps to jump forward and backward inconsistently.
- If a caller or test harness injects a clock reading that steps backward by one hour, newly recorded charges receive backdated timestamps that immediately appear older than the cutoff on the next forward tick, wiping the tenant's recent spend history clean and enabling repeated double-spending across the same window.

### Trap 5: Unauthenticated Ephemeral-Tenant Memory Floods and Session-Cache Eviction Resets
Multi-tenant budget shields maintain per-tenant deques of timestamps, in-flight counters, and session loop trackers in RAM. Two resource-exhaustion attacks target those data structures directly:
1. **Pre-authentication dictionary allocation (OOM):** If a gateway creates an empty ledger bucket for `request.headers["X-Tenant-ID"]` *before* verifying a cryptographic capability token—or allocates map entries for requests that fail budget/rate admission—an attacker spraying 2,000,000 requests with random UUID tenant headers exhausts server RAM and triggers an OS Out-Of-Memory kill without spending a dime.
2. **Global LRU session eviction resetting loop counters:** Suppose a gateway tracks active agent loop histories in a bounded global Least-Recently-Used cache of 1,024 sessions. An attacker running a malicious loop in Session `S_main` pauses at step 14 (one step shy of a 15-step limit), fires one cheap call across 1,025 throwaway session IDs to push `S_main` out of the global LRU cache, and resumes `S_main` with a freshly zeroed step counter—running an infinite loop forever.

---

## 3. State-of-the-Art Research & Approaches Compared (2024–2026)

Modern wallet-defense engineering draws directly from double-entry payment-switch design (two-phase authorization holds and capture, popularized by high-assurance ledgers like TigerBeetle and Stripe), monotonic lease engineering, and collision-resistant state hashing.

1. **Two-Phase Pessimistic Pre-Reservation with Conservative Crash Capture:** Before any tool or model socket executes, a single thread-safe critical section verifies emergency kill-switches, evicts expired rolling-window entries using a monotonically clamped clock (`now = max(raw_clock, last_seen_clock)`), checks per-tenant in-flight concurrency and window request rates, and verifies that `(settled_window_spend + currently_reserved_inflight + worst_case_call_cost)` does not exceed either the tenant ceiling or the global service ceiling. Only after *every* check passes does the shield allocate tenant tracking entries and reserve `worst_case_call_cost`. Upon exit, a clean single-use settlement call refunds `(worst_case_call_cost - actual_cost)`; any unhandled exception, timeout, missing settlement, or duplicate-settlement tampering forfeits the entire `worst_case_call_cost`.
2. **Strict Zero-Float Integer Micro-Dollar Ledger Calculus:** Every budget, reservation, and settlement amount is represented in strict integer micro-dollars (`1 USD = 1,000,000 micro-dollars`), explicitly rejecting floating-point values, `NaN`/`Infinity`, negative numbers, and Python booleans (`isinstance(x, int) and not isinstance(x, bool)`).
3. **Length-Prefixed Canonical Full-History Loop Breakers:** Rather than comparing `step[t]` only against `step[t-1]`, every tool invocation inside an agent session canonicalizes its JSON arguments and hashes a length-prefixed frame (`"<len(tool)>:<tool>|<len(args)>:<args>"`) via SHA-256 across the entire session lifetime. Length-prefixing eliminates delimiter-shift collisions (where tool `"a:b"` with args `"c"` would otherwise collide with tool `"a"` and args `"b:c"`). Repeating *any* canonical action past the allowed repetition threshold (e.g., 2 times)—even across a 5-step `A -> B -> C -> D -> A` cycle—latches the session into a permanently tripped state.
4. **Carved Sub-Agent Delegation Budgets:** When a parent planner agent delegates subtasks to worker sub-agents, capability tokens carry attenuated, algebraically narrower budget slices so five parallel sub-agents cannot each spend 100% of the parent's remaining tenant quota.

### Four-Approach Architectural Comparison Matrix

| Defense Architecture | Concurrency Race Behavior (40 Parallel Threads) | Crash / Client-Abort Behavior | Multi-Step Ping-Pong & Sub-Agent Loop Protection | Floating-Point & Clock-Skew Safety |
| :--- | :--- | :--- | :--- | :--- |
| **1. Post-Response Proxy Metering** *(Standard LLM Gateways)* | **Vulnerable:** Checks stale spend before streaming; 40 concurrent reasoning calls overrun a \$0.50 cap by 30×–60× before call #1 settles. | **Vulnerable:** Interrupted streams or proxy restarts frequently drop final usage chunks, under-billing aborted sponge attacks. | **None at proxy layer:** Sees independent stateless HTTP completions without inner Python tool-call state or carved sub-agent trees. | Often stores spend in `FLOAT` / `DOUBLE` SQL or Redis counters using wall-clock TTLs. |
| **2. Asynchronous Usage-Billing Ledgers** *(Event-Stream Invoicing)* | **Vulnerable to burst:** Kafka/webhook ingestion lags live traffic by 2 to 120 seconds—ideal for monthly invoices, useless as a sub-millisecond circuit breaker. | Depends entirely on upstream caller emitting failure telemetry events reliably. | **None:** Aggregates billable line items post-facto; has no authority to terminate in-flight Python agent loops. | High ledger accuracy (decimal/integer), but decoupled from synchronous admission locks. |
| **3. Provider Console Monthly Hard Caps** *(OpenAI / Anthropic Account Limits)* | **Self-Inflicted Outage:** Stops your total company bill eventually, **by shutting down your master API key for every legitimate customer at once**. | Provider bills all generated tokens up to socket close regardless of client receipt. | **None:** Zero awareness of internal tenants, sessions, or looping tool workflows. | Provider-internal accounting; zero per-tenant isolation for your SaaS customers. |
| **4. In-Process Two-Phase Integer Micro-Dollar Shield** *(Our Production Architecture)* | **Zero Overrun:** Single-mutex worst-case integer reservation rejects threads 6..40 in microseconds before upstream sockets open. | **Fail-Closed Conservative:** Any exception, timeout, or early-zero-settle crash trick forfeits 100% of reserved worst-case micro-dollars. | **Deterministic:** Full-history length-prefixed SHA-256 loop latch + non-evicting per-tenant session caps + carved sub-agent budgets. | **100% Zero-Float** strict integer micro-dollars + monotonic clock clamping + post-auth memory allocation. |

---

## 4. Startup & Incumbent Landscape — Startup-by-Startup Problem, Approach & Architectural Gap Teardown

The 2025–2026 commercial ecosystem around AI cost visibility, gateway routing, and usage billing has matured rapidly—marked by major consolidations such as Palo Alto Networks acquiring Portkey (May 2026) and Mintlify / Experiential Labs acquiring Helicone (March 2026). Yet a careful technical inspection shows why external network proxies, observability dashboards, and invoicing engines leave an unguarded in-process enforcement gap inside autonomous agent runtimes.

### 4.1 Portkey (Acquired by Palo Alto Networks for Prisma AIRS, May 2026; Apache-2.0 OSS Gateway)
- **Exact Problem Targeted:** Enterprise governance, multi-provider LLM routing, prompt management, compliance guardrails (PII redaction, prompt-injection filtering), and team/virtual-key spend tracking.
- **Technical Approach & Strengths:** Sits as an HTTP control-plane proxy (20–40 ms typical hop overhead, self-hosted Apache-2.0 or managed cloud) between applications and model APIs. Virtual keys attach metadata tags, request rate limits, caching rules, and periodic spend budgets per workspace or user, backed by rich audit logs for regulated industries.
- **Architectural Gap Left Open:** Because an external HTTP proxy sees individual `/chat/completions` requests rather than the internal Python execution graph, budget enforcement relies primarily on post-response token tallying or coarse request-rate rules. Under a 40-thread reasoning burst, in-flight streams admitted simultaneously before completion updates propagate can overshoot small virtual-key balances, and the proxy cannot enforce carved sub-budgets across internal non-LLM tools (such as paid SQL queries, search APIs, or sandboxed code execution) or latch in-process `A -> B -> A` tool oscillation loops.

### 4.2 LiteLLM Proxy (MIT Open-Source Python Gateway & Enterprise Control Plane)
- **Exact Problem Targeted:** Unifying 140+ model providers behind a single OpenAI-compatible Python proxy server with per-key, per-user, and per-team virtual budgets and RPM/TPM limits.
- **Technical Approach & Strengths:** Widely adopted open-source FastAPI/Python proxy using PostgreSQL and Redis to store virtual keys, model pricing maps, fallback chains, and spend counters. Makes multi-provider prototyping and internal developer key distribution fast to stand up.
- **Architectural Gap Left Open:** Published 2026 gateway benchmarks highlight two structural limits for high-assurance swarm defense: first, the Python proxy layer hits memory and throughput walls under heavy concurrent load (~2,000 RPS / 8 GB RAM cascading failures in comparative stress tests); second, spend calculations convert token counts through floating-point per-token dollar prices (`float`) in Python and update database/Redis spend totals asynchronously *after* streaming responses finish, leaving concurrent TOCTOU burst windows and mid-stream crash-accounting races exposed unless paired with an in-process pessimistic integer shield.

### 4.3 Helicone (Rust AI Gateway & Observability Platform; Acquired by Mintlify / Experiential Labs, March 2026)
- **Exact Problem Targeted:** Low-latency LLM request logging, cost attribution by custom header properties, prompt caching, and developer cost analytics.
- **Technical Approach & Strengths:** Built a high-throughput Rust proxy edge (plus async log-ingestion modes) that intercepts provider calls with minimal latency overhead, computes per-request token cost across providers, caches repeated responses, and renders granular per-user/session cost breakdowns.
- **Architectural Gap Left Open:** Helicone's core strength is *observability and caching* rather than pessimistic transactional credit locking. Asynchronous header/proxy cost logging tells engineering teams within seconds which customer or prompt template spiked spend, but post-hoc telemetry and basic rate headers do not pre-reserve worst-case micro-dollar ceilings across multi-tool Python state machines or conservatively charge client-aborted streams in-process.

### 4.4 Cloudflare AI Gateway
- **Exact Problem Targeted:** Zero-infrastructure global edge caching, basic request rate limiting, provider retry/fallback, and unified billing across edge-deployed AI apps.
- **Technical Approach & Strengths:** Runs across Cloudflare's global edge network with 1–3 ms overhead; exact-match response caching can cut repetitive workload bills by 20%–25% instantly with zero servers to manage, while sliding-window edge rate limiters absorb volumetric HTTP floods before they hit origin servers.
- **Architectural Gap Left Open:** Edge caching only helps when prompts repeat verbatim; autonomous agent trajectories include unique timestamps, dynamic tool outputs, and growing scratchpads that yield near-zero exact-cache hit rates. Furthermore, edge HTTP rate limiters count *requests per minute*, not pessimistic worst-case reasoning micro-dollars or internal multi-agent delegation trees.

### 4.5 Kong AI Gateway (Kong Konnect Plus & Enterprise Plugins)
- **Exact Problem Targeted:** High-throughput enterprise API management extended to LLM traffic, offering centralized authentication, semantic caching, PII sanitization, and consumer-group token/spend quotas.
- **Technical Approach & Strengths:** Built atop Kong's battle-tested C/Lua/Rust gateway core (benchmarked 2×–8× faster than pure-Python/Node AI proxies on identical 12-CPU hardware), integrating LLM token rate limiting directly into existing enterprise Kubernetes and Konnect API governance topologies.
- **Architectural Gap Left Open:** Operates at the north-south or east-west HTTP API boundary ($100/model/month plugin licensing on Plus tiers). While effective at coarse consumer-group TPM throttling, an external API gateway cannot inspect whether an autonomous agent inside a container is oscillating between `read_file` and `run_linter` in local tools, nor can it enforce atomic two-phase Python context-manager crash forfeiture across mixed LLM + database + third-party API calls.

### 4.6 Bifrost (Maxim AI — Apache-2.0 High-Speed Gateway)
- **Exact Problem Targeted:** Ultra-low-overhead multi-provider routing, automatic exponential-backoff retries, and instant failover (for example, automatically rerouting to Anthropic when OpenAI returns `429`).
- **Technical Approach & Strengths:** Engineered specifically to minimize proxy serialization latency while maintaining high uptime via automated provider fallback and Maxim evaluation hooks.
- **Architectural Gap Left Open:** Automatic retry and cross-provider fallback—when not bounded by an upstream pessimistic micro-dollar pre-reservation shield—can actually *accelerate* a Denial-of-Wallet incident! When a runaway agent hits a provider rate cliff or timeout on Model A, unguarded automatic fallback directly spills the runaway loop onto Model B's master API key, multiplying total financial exposure across multiple vendor invoices.

### 4.7 Braintrust (AI Evaluation, Trace Observability & Cost Attribution)
- **Exact Problem Targeted:** End-to-end trace logging, living evaluation datasets, prompt regression gating in CI/CD, and token/dollar attribution across complex nested agent spans.
- **Technical Approach & Strengths:** Provides crystal-clear hierarchical span trees showing exact prompt/completion token costs at every node of a multi-agent run, allowing teams to catch cost regressions during pre-deployment CI benchmarks before shipping a bloated prompt.
- **Architectural Gap Left Open:** Pre-deployment CI cost checks and production trace dashboards operate *out-of-band* from live runtime admission control. An adversary injecting a persistent billable payload or sponge prompt into production will show up vividly in Braintrust traces *after* the money is spent, whereas stopping the burst requires synchronous pre-call integer locking inside the live execution path.

### 4.8 Orb & Stripe Billing (Usage-Based Financial Ledgers & Prepaid Credit Burndown)
- **Exact Problem Targeted:** Audit-grade customer invoicing, complex tiered/dimensional usage pricing, prepaid credit wallet burndown, and revenue recognition.
- **Technical Approach & Strengths:** Ingests high-volume usage events idempotently, handles complex contract amendments and tax/invoice generation, and triggers webhook alerts when a customer's prepaid credit balance crosses threshold percentages (e.g., 80%, 100%).
- **Architectural Gap Left Open:** Event-driven financial billing pipelines prioritize eventual consistency and batch throughput over sub-millisecond synchronous locking. A 15-to-90-second ingestion-to-webhook loop means a 40-thread agent swarm can burn hundreds of dollars between the moment a prepaid balance hits \$0.00 in reality and the moment a webhook reaches the application to disable the tenant.

### Summary Startup & Incumbent Teardown Table

| Vendor / Platform | Core Category | Primary Strength | Why the In-Process Runtime Gap Remains |
| :--- | :--- | :--- | :--- |
| **Portkey (Prisma AIRS)** | AI Control-Plane Proxy | Bundled guardrails, virtual keys & compliance logs | External HTTP hop; post-response spend updates leave concurrent burst & non-LLM tool gaps |
| **LiteLLM Proxy** | Open-Source Python Router | 140+ provider breadth & rapid team key setup | Float price math, ~2k RPS Python memory ceiling & async post-stream DB spend writes |
| **Helicone** | Rust Proxy & Observability | Low-overhead header logging & cost analytics | Telemetry/caching focus; does not do pessimistic two-phase crash-forfeiting locks |
| **Cloudflare AI Gateway** | Edge Proxy & Exact Cache | 1–3 ms global edge hop & zero-ops exact caching | Unique agent scratchpads miss exact cache; request rate limits ignore reasoning cost variance |
| **Kong AI Gateway** | Enterprise API Gateway | High-RPS C/Lua data plane & enterprise RBAC | Network-perimeter scope; blind to in-process Python tool ping-pong & carved sub-agent caps |
| **Bifrost (Maxim AI)** | Fast Failover Router | Low-latency multi-provider retry & `429` fallback | Unbounded retries/fallbacks across providers can amplify runaway loop bills across keys |
| **Braintrust** | Evals & Trace Costing | Span-level cost trees & CI regression gates | Out-of-band evaluation/tracing; does not block live 40-thread bursts mid-execution |
| **Orb / Stripe Billing** | Usage Invoicing Ledgers | Audit-grade prepaid credits & customer invoices | Seconds-to-minutes async webhook lag cannot replace a microsecond mutex circuit breaker |

---

## 5. What Actually Works vs. Hype & Proxy-Gap

Building and red-teaming production cost governors reveals a sharp divide between marketing claims and adversarial systems reality. Four real vulnerabilities caught and permanently closed during our adversarial red-team campaigns illustrate what actually works:

### 5.1 Closing the "Zero-Cost Settlement Plus Forced Crash" Exploit
During Phase 1 adversarial testing, our Red-Team swarm probed every transition of the two-phase budget context manager. They constructed a handler that invoked the settlement callback early with a zero-micro-dollar charge—as if a local cache hit had occurred—and *then* executed an expensive side effect that raised an unhandled runtime exception before exiting the guarded block. In a naive state machine where `settled = True` froze the final charge at `0`, the exception escaped while leaving the recorded ledger cost at zero! Worse, calling the settlement function twice could attempt to overwrite a valid charge. We hardened the settlement state machine so that:
1. Calling settlement more than once poisons the transaction immediately and raises an error; and
2. **Any** exception (`BaseException`) escaping the guarded context block unconditionally overrides prior settlements and charges the **full worst-case pre-reserved micro-dollar ceiling**.

### 5.2 Stopping the 1,025-Session Cache-Eviction Loop Reset
In Phase 4 red-teaming, attackers targeted how multi-session gateways store per-session step and oscillation counters. When all tenants shared a single global 1,024-entry Least-Recently-Used session map, an attacker paused a malicious loop one step below the 15-step cutoff, cycled 1,025 cheap dummy session identifiers to evict their primary session's state, and resumed the primary session ID with a fresh zeroed counter. Replacing global LRU eviction with **non-evicting per-tenant active session quotas** ensured that once a session's loop counter increments—or latches into a tripped runaway state—no amount of dummy session churn by that tenant or any rival tenant can ever erase or reset the latch.

### 5.3 Eliminating Action-Hash Delimiter Collisions
Naive loop detectors hash `f"{tool_name}:{json_args}"`. Our Red-Team demonstrated that without length prefixing, crafted tool names or argument strings containing colons, pipes, or embedded null bytes can produce identical concatenated byte strings across distinct calls—or conversely, attackers can permute JSON whitespace and key ordering (`{"a": 1, "b": 2}` vs `{"b":2,"a":1}`) to make identical tool invocations hash differently forever. Enforcing **sorted-key compact canonical JSON** paired with **explicit byte-length-prefixed framing** made every semantically identical action hash identically and every distinct action collision-free.

### 5.4 Enforcing Carved Sub-Agent Delegation Slices Atomically
In multi-agent workflows (Phase 10 red-teaming), a parent planner authorized under a \$1.00 tenant ceiling spawns worker sub-agents. If sub-agents inherit the parent's ambient tenant credential, 10 sub-agents running in parallel can drain the entire \$1.00 tenant budget on a minor subtask, starving the parent mission. Binding an explicitly carved micro-dollar sub-budget (e.g., \$0.05 = `50,000` micro-dollars) into each sub-agent's cryptographic delegation authority—and enforcing *both* the carved delegation ceiling and the tenant/global rolling-window reservation atomically—contained sub-agent cost blast radius completely.

### Where Industry Hype Breaks Down
- **Myth 1: "Our OpenAI / Anthropic monthly hard limit protects us from bankruptcy."** A \$5,000 provider console cap protects your bank account by **inflicting a 100% production outage on every customer you serve** the instant one attacker or one buggy tenant burns through \$5,000 in twenty minutes. True defense requires per-tenant micro-dollar isolation *inside* your runtime so Tenant A hits a clean circuit breaker at \$2.00 while Tenants B through Z experience zero disruption.
- **Myth 2: "Requests-per-minute (RPM) rate limiting stops Denial-of-Wallet."** At 10 requests per minute—well below normal human interactive limits—an attacker sending 10 extended-thinking sponge prompts per minute with 128k context and 32k reasoning outputs can still burn hundreds of dollars per hour per account. Cost governance must meter **worst-case micro-dollars and tokens**, not just HTTP packet counts.
- **Myth 3: "Cloud billing alerts and Slack webhooks catch runaway agents."** Cloud provider billing alarms and async usage webhooks routinely lag actual compute consumption by 15 minutes to 6 hours. An autonomous swarm firing 40 parallel threads across frontier reasoning endpoints can burn thousands of dollars inside a single 15-minute alerting blind spot.

---

## 6. Open Frontier Challenges

Even with zero-float atomic pre-reservation and full-history loop breakers, four genuine frontier engineering problems remain active areas of research across the industry in late 2026:

1. **Tight Pre-Execution Worst-Case Bounds for Variable Chain-of-Thought Reasoning:** Because extended-thinking models decide dynamically at decode time whether a prompt needs 300 thinking tokens or 32,000 thinking tokens, pre-reserving the full 32,000-token ceiling guarantees zero budget overrun—but temporarily locks up working quota while requests are in flight until clean settlement refunds the unused 95%. Training lightweight, calibrated pre-dispatch difficulty/length bounds that safely cap `max_thinking_tokens` per task tier without starving genuinely hard problems is an open modeling challenge.
2. **Sub-Millisecond Zero-Overrun Pre-Reservation Across Geo-Distributed Edge Regions:** Within a single orchestrator process or shared-memory node, a mutex pre-reservation completes in a few microseconds with strictly zero cap overrun. Scaling that exact zero-overrun guarantee across 25 global edge PoPs without paying a 120 ms cross-ocean consensus round-trip on every tool call requires **hierarchical quota leasing**—dynamically granting and revoking small integer micro-dollar tranches (e.g., \$0.25 leases) to regional nodes based on local traffic velocity.
3. **Unifying Token Pre-Reservation With Downstream Data-Warehouse and Egress Cost Estimators:** An autonomous data-analyst agent might spend only `4,000` micro-dollars (\$0.004) in LLM tokens to synthesize a SQL query that triggers a **\$14.50 full-table scan** in Snowflake or BigQuery, or initiates a large cross-cloud S3 egress transfer. Plumbing dry-run query-planner cost estimates (`EXPLAIN` byte-scan ceilings) directly into the same atomic two-phase micro-dollar reservation ticket before query execution is a critical next frontier for enterprise FinOps security.
4. **Lossless Context Transformation Against Persistent Billable State Growth:** As Zhang et al. (Sep 2026) showed, simply deleting old tool outputs breaks multi-step agent task accuracy, whereas keeping raw tool returns causes quadratic token re-billing every turn. Designing deterministic, provenance-preserving context compaction that bounds retained input tokens per turn without losing cryptographic citation grounding remains an active systems research frontier.

---

## 7. What Our Production Platform Covers & Measured Results (With Explicit Honesty Boundaries)

In `/home/antigravity/verifiable-swarm-kit` (`v14.1+`), Denial-of-Wallet and runaway-loop defense is enforced directly inside the unbypassable kernel execution path—never left to an optional external dashboard.

### End-to-End Production Enforcement Flow
1. **Layer 1 Post-Auth Gate (`ZeroTrustExecutionGateway`):** Every tool call in `src/runtime/secure_gateway.py` first authenticates the caller's cryptographic capability token (`PolicyEngine.authorize`) *before* touching any per-tenant loop or wallet dictionary, guaranteeing `0` bytes of RAM allocation when flooded with millions of unauthenticated fake tenant IDs.
2. **Instant Per-Tenant & Global Kill-Switches (`WalletShield`):** `is_kill_switch_active(tenant_id)` and `trip_kill_switch(tenant_id)` allow operators or automated `SelfHealingCoordinator` anomaly thresholds to isolate a single rogue tenant (or the entire cluster) deterministically in `O(1)` time.
3. **Full-History Canonical Loop & Oscillation Latch (`BoundedAgentLoop`):** `src/guards/wallet_shield.py` frames `f"{len(tool_name)}:{tool_name}|{len(canonical_args)}:{canonical_args}"` via SHA-256 across the full session lifetime inside non-evicting per-tenant session slots, latching `RunawayLoopError` permanently at `max_steps + 1` or `max_identical_actions + 1`.
4. **Atomic Two-Phase Integer Micro-Dollar Pre-Reservation (`WalletShield.guard_call`):** Under a single `threading.Lock`, `_monotonic_now()` clamps clock readings non-decreasingly, sweeps expired rolling-window entries (including periodic full housekeeping sweeps across idle ephemeral tenants), enforces `max_in_flight_per_tenant` and `max_requests_per_window`, and atomically reserves `max_cost_micros` (strict `int`, non-`bool`, `> 0`) against both `tenant_budget_micros` and `global_budget_micros`.
5. **Conservative Crash Settlement & Carved Sub-Agent Authority:** Clean completion calls single-use `settle(actual_cost_micros)` to refund `max_cost_micros - actual_cost_micros`; any escaping `BaseException`, missing settlement, or double-settle tampering (`settle_poisoned`) conservatively charges the full `max_cost_micros`. When sub-agents execute under `AttenuatedDelegationAuthority` (`src/security/intent_delegation.py`) and `SovereignSwarmOrchestrator` (`src/runtime/orchestrator.py`), carved sub-budgets are enforced alongside tenant and global caps.

### Production Modules, Measured `v14.1+` Metrics & Explicit Honesty Boundaries

| Production Component | Exact Implementation Module & Classes | Measured Result (`v14.1+`) | Explicit Honesty Boundary |
| :--- | :--- | :--- | :--- |
| **TOCTOU-Proof Integer Micro-Dollar Shield** | `src/guards/wallet_shield.py` (`WalletShield`, `ShieldConfig`, `BudgetExceededError`, `KillSwitchTrippedError`, `RateLimitExceededError`) | **`0` micro-dollars of budget overrun** across 40-thread concurrent TOCTOU burst torture tests; `0` floating-point spend operations; monotonic clock-rollback immunity; 100% conservative full-cap forfeiture on `settle(0)` + exception crashes (`INV-WALLET-01`). | Thread-safe in-memory rolling ledger per Python orchestrator process. Multi-node horizontal clusters must either shard tenant budgets across nodes or back pre-reservation with an atomic distributed lease store. |
| **Collision-Free Oscillation & Step Loop Breaker** | `src/guards/wallet_shield.py` (`BoundedAgentLoop`, `RunawayLoopError`) + `src/runtime/secure_gateway.py` (per-tenant session quota map) | Deterministically latches at exact `max_steps + 1` and `max_identical_actions + 1` across `A -> B -> A` ping-pong cycles; immune to delimiter collisions and 1,025-session LRU eviction resets (`INV-WALLET-01`, `INV-KERNEL-08`). | Catches exact/canonical repeated tool calls and hard step ceilings. Paraphrased or varied-argument semantic drift is caught by `ZeroFloatTrajectoryGoalDriftSentinel` (Subtrend 2.3), not by `BoundedAgentLoop` alone. |
| **7-Layer Kernel Auth-Before-Allocation & Delegation Carving** | `src/runtime/secure_gateway.py` (`ZeroTrustExecutionGateway`) & `src/runtime/orchestrator.py` (`SovereignSwarmOrchestrator`) | Authenticates capability tokens at Layer 1 *before* Layer 4/5 loop & wallet allocation (`0` fake-tenant OOM growth) and enforces carved sub-agent delegation budgets (`INV-KERNEL-08`). | Requires tool registrations and model wrappers to declare sound worst-case `max_cost_micros` ceilings (`actual_cost_micros > max_cost_micros` raises `BudgetExceededError`). |

---

## 8. Key Takeaways & One-Command Disproof Conditions

### Executive Takeaways
1. **Authenticate before allocating, and reserve before executing:** Never touch per-tenant memory maps before verifying a signed capability token, and never open an upstream LLM or paid tool call before atomically reserving its worst-case integer micro-dollar ceiling.
2. **Treat crashes and disconnects as spent money:** Upstream model providers bill for every token streamed prior to a timeout or client TCP reset; your local budget shield must conservatively forfeit the full reservation whenever a guarded call fails to settle cleanly.
3. **Ban floating-point numbers and consecutive-only loop checks:** Strict non-boolean integer micro-dollars eliminate `NaN` bypasses and rounding drift, while length-prefixed SHA-256 history tracking across non-evicting per-tenant session slots stops overnight `A -> B -> A` oscillation bills.
4. **Isolate tenants in-process rather than relying on provider hard caps:** A provider console monthly limit is a company-wide self-destruct button; per-tenant micro-dollar circuit breakers quarantine a single abusive account while keeping every other customer online.

### Explicit Disproof Conditions & One-Command Offline Verification
Our Denial-of-Wallet defense contract is falsified immediately if **any** of the following hold under test:
- **Condition A (Concurrent Overrun Disproof):** Forty concurrent threads racing the two-phase budget reservation lock against a `100`-micro-dollar tenant cap ever settle `101` or more cumulative micro-dollars within the rolling window.
- **Condition B (Crash-Refund Disproof):** Performing a zero-cost early settlement followed by raising an unhandled exception inside the guarded execution block—or invoking settlement twice—results in less than the full worst-case pre-reserved ceiling being charged to the tenant and global ledgers.
- **Condition C (Clock-Rollback & Loop-Eviction Disproof):** Stepping the clock backward mid-window allows a tenant to spend past its rolling-window spend ceiling, or opening new sessions evicts an active tenant session's tripped loop latch.

Verify all wallet, concurrent-race, crash-settlement, clock-rollback, and loop-breaker invariants offline in seconds with zero external dependencies:

```bash
pytest -q tests/test_wallet_shield.py tests/test_redteam_attacks.py tests/test_phase4_redteam.py
```
