# Subtrend 3.3: Preventing Memory Leaks Between Customers on Shared AI Hardware

> **Trend 3: Locking Down Prompts, Tools, Models & Shared GPU Memory**  
> **Plain-English Thesis:** To make AI fast and affordable, cloud servers share GPUs, reuse pre-computed prompt caches (KV-caches), and run untrusted agent code on multi-tenant hosts. Between 2024 and late 2026, hardware and cloud vulnerabilities (`LeftoverLocals`, GPU container escapes, cross-tenant prefix-cache timing leaks, and confidential-VM firmware gaps) proved that **shared AI memory bleeds across customers unless isolated cryptographically at every layer**. True multi-tenant isolation requires four defenses working together: **opaque capability handles** so raw secrets never enter LLM prompts or KV-caches in the first place, **HKDF-isolated KV-cache partition keys with single-use VRAM integrity receipts**, **process-isolated OS-rlimit / PEP 578 sandboxes** for untrusted compute, and **remote TEE hardware quote attestation** enforcing monotonic firmware floors and workload binding.

---

## 1. The Exact Problem

When Enterprise Customer A and Enterprise Customer B send requests to the same AI platform—or when two departments with different security clearances share an internal LLM cluster—data leaks across four physical and logical memory layers:

1. **Raw Secrets Pasted Into Prompts & Logs:** Most agent frameworks fetch a database password, Stripe API key, or patient SSN and inject the raw plaintext straight into the LLM's context window so the model can pass it to a tool. Once plaintext enters the prompt, it lands in GPU KV-cache RAM, trace logs, crash dumps, and any prompt-injected response.
2. **GPU Local Memory Bleed (`LeftoverLocals`, `CVE-2023-4969`) & Container Escapes (`NVIDIAScape`, `CVE-2025-23266`):** Trail of Bits demonstrated in *LeftoverLocals* that uninitialized GPU local memory allowed a co-tenant process on affected Apple, AMD, and Qualcomm GPUs to dump `~5.5 MB` per kernel call and reconstruct another user's private LLM conversation! At Black Hat USA 2025, **NVIDIAScape (`CVE-2025-23266`, CVSS 9.0)** and earlier `CVE-2024-0132` exposed container-escape paths in shared GPU cloud infrastructure.
3. **Prefix / KV-Cache Sharing & Side-Channel Bleed:** Inference engines (`vLLM`, `SGLang`, `TensorRT-LLM`) achieve massive speedups via **RadixAttention / Automatic Prefix Caching**—reusing pre-computed key/value tensors whenever two prompts share a prefix. Without strict cryptographic partitioning:
   - **Timing oracle:** Measuring time-to-first-token (`TTFT`) on shared global caches lets an attacker guess whether another tenant recently queried a confidential merger target or medical condition (*PromptPeek* / KV-cache timing side-channels, 2024–2025).
   - **Context & lockdown bleed:** Reusing a KV block materialized while `mutating_tools_locked=True` (tainted by untrusted data) inside a privileged mutating session—or keeping a warm KV block alive in GPU RAM *after* the user's token was revoked or the user exercised a GDPR Right-to-Be-Forgotten deletion!
4. **Confidential Computing (TEE) Firmware Drift & Inside-Out Blind Spots (`Nov 2026`):** As documented in the Cloud Security Alliance's November 2026 research note (*Confidential AI Under Pressure*), AMD **SEV-SNP (`CVE-2026-0462` / `AMD-SB-3059`)** required verifiers to enforce updated `TCB[SNP]` firmware floors (`0x1F` / `0x1E` / `0x8`), while an **SGLang RCE** inside a confidential AI cloud proved that hardware TEEs stop *malicious host operators* (outside-in), NOT *unpatched code-execution bugs inside the guest container* (inside-out).

---

## 2. Why It Is Hard

Closing every cross-tenant memory and execution leak without destroying AI inference speed faces four tough engineering tensions:

1. **Tokenized Secret Handles Still Leak If Sinks Echo Encoded Outputs:** Replacing a raw API key or SSN with an opaque capability handle (`{{HANDLE:ctx1:...}}`) keeps the prompt clean, **until an approved execution sink detokenizes the secret and accidentally returns a Base64-, URL-, or hex-encoded fragment—or splits the secret across a JSON dictionary key and value—back to the LLM!** Output re-scrubbing must catch 4-offset URL-safe Base64, Variation-Selector (`\ufe0f`) / combining-mark Unicode smuggling, and multi-field splits—even *after* the handle's TTL expires.
2. **Zero-Downtime Key Rotation vs. Warm KV-Cache Thrashing:** If rotating the platform's master `CryptoAgileKeyRing` signing key (`ACTIVE -> VERIFY_ONLY`) instantly invalidated every warm GPU KV-cache block across 10,000 active sessions, routine key rotation would trigger a catastrophic thundering-herd prefill storm. KV blocks must record their `materialized_kid` so graceful `VERIFY_ONLY` rotation preserves warm caches while emergency `KeyState.REVOKED` immediately shreds them in place.
3. **Python Subprocesses Inherit Host Secrets & Syscalls by Default:** Spawning `subprocess.run(["python3", "-c", code])` inherits `os.environ` API keys, current working directories, open file descriptors, and network sockets—and an infinite `print("A" * 10**9)` loop in the child process crashes the *parent* orchestrator via unbounded `stdout` pipe buffering before any timeout fires!
4. **Preventing `kvrec1` VRAM Receipt Replay & Dataset Smuggling:** If a GPU worker signs a VRAM page-integrity receipt (`kvrec1`) once when a KV block is clean, and an attacker replays that same `kvrec1` receipt *after* dirtying VRAM—or smuggles a dataset-derived KV block onto a tool that lacks a verified dataset lineage proof—static block hashes fail to catch the stale state.

---

## 3. SOTA Research & Approaches (2024–2026)

| Isolation Layer | Plain-English Mechanism | 2024–2026 Research & Industry Precedents | Cross-Tenant Leak Stopped |
| :--- | :--- | :--- | :--- |
| **1. Zero-Leakage `ctx1` Secret Tokenization & 41-Engine Atomic Scrubbing** | Replace `SECRET`/`PII`/`FIN`/`PHI` values with session-salted HKDF capability handles (`{{HANDLE:ctx1:...}}`) before prompts run; detokenize *only* inside policy-authorized sinks; and re-scrub all 41 subsystem boundaries across 6-pass URL/HTML unquoting, NFKD mark/`Cf`-stripped views, `kv_bucket` joins, and 4-offset Base64 sliding windows. | PCI-DSS vault tokenization (**Skyflow** / **Evervault**); `ConfidentialContextBroker` + 41-engine sync. | Ensures reasoning LLMs and GPU KV-caches never contain raw secrets in the first place, and blocks encoded sink echo leaks. |
| **2. HKDF `kvblk1` Partitioned KV-Cache Keys + Single-Use `kvrec1` VRAM Receipts** | Derive a mutable `bytearray(32)` block key via RFC 5869 `HKDF-SHA512` binding `(tenant_id, principal_subject, clearance_tier, model_id, model_pin_gen, dataset_id, dataset_pin_gen, mutating_tools_locked, kv_epoch, prefix_tokens_sha256)`. Require single-use `kvrec1` VRAM page-commitment receipts, and zeroize `bytearray(32)` in place on token revocation, `KeyState.REVOKED`, or GDPR subject erasure. | *LeftoverLocals* (`CVE-2023-4969`) mitigations; tenant-salted RadixAttention prefix isolation; `CryptographicKvCacheIsolationGuard`. | Eliminates cross-tenant/cross-clearance prefix timing oracles, stale VRAM reuse, `kvrec1` replay, and post-GDPR cache ghosts. |
| **3. Hermetic `python3 -I -S -B` OS-Rlimit & PEP 578 Enclave Sandboxes** | Execute untrusted compute in an isolated process group (`env={}`, `0o700` empty temp jail, `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE=0`, `RLIMIT_NOFILE`) with a **PEP 578 `sys.addaudithook`** denying `open`/`chdir`/`listdir`/`socket`/`ctypes` and bounded `selectors` pipe streaming + `SIGKILL`. | POSIX rlimits; Python **PEP 578** runtime audit hooks; microVM/jail isolation; `HermeticSubprocessSandbox`. | Blocks filesystem traversal (`chdir` + relative `open`), socket egress, env-var theft, and parent-OOM stdout bombs. |
| **4. Remote Hardware TEE Quote Attestation (`eq1`) & Monotonic TCB Floors** | Verify HKDF hardware-endorsed enclave quotes against `PCR0`/`PCR1`/`PCR2`/`MRSIGNER` allowlists, ban `debug_mode=True` in production, enforce Shamir-ratcheted monotonic `min_tcb_svn` firmware floors, and cryptographically bind `(tenant_id, tool_name, arguments, actor_subject)` to defeat MITM relay. | AWS Nitro Enclaves; AMD SEV-SNP (`AMD-SB-3059` TCB floor enforcement); Intel TDX + NVIDIA H100/H200 (**EnclaveX**, `arXiv:2606.31408`); `CryptographicEnclaveAttestationVerifier`. | Defeats malicious cloud-host memory inspection, downgraded `TCB_SVN` firmware rollback, and cross-workload quote splicing. |

---

## 4. Startup & Industry Landscape — Who Plays Here & Where Gaps Remain

| Category | Notable Startups & Incumbents (2025–2026) | What They Do Well | Where Gaps Still Remain |
| :--- | :--- | :--- | :--- |
| **Agent Code Sandboxes** | **E2B** (Firecracker microVMs), **Modal** (`gVisor`), **Daytona**, **Fly.io Machines**, **Cloudflare Dynamic Workers** | Fast hardware-virtualized (`KVM`/Firecracker) or user-space kernel (`gVisor`) sandboxes for untrusted AI code execution. | Hosted cloud sandboxes require external network hops and vendor accounts; air-gapped & local defense-in-depth stacks also need zero-dependency POSIX + PEP 578 hermetic process sandboxes. |
| **Confidential Computing & GPU TEEs** | **Edgeless Systems** (`Constellation` / `Contrast`), **Evervault**, **Fortanix**, **Anjuna**, **Phala / NEAR AI**, **NVIDIA Confidential Computing (H100/H200/Blackwell)** | Hardware-encrypted VM & GPU HBM memory protecting weights and prompts from cloud hypervisors. | As the Nov 2026 `SGLang` RCE & `CVE-2026-0462` incidents showed, TEEs fail if verifiers do not ratchet `min_tcb_svn` firmware floors or if inside-out application bugs bypass tool/prompt confinement. |
| **PII Vaults & Tokenization** | **Skyflow**, **Evervault**, **Basis Theory**, **OneShield Privacy Guard** (IBM, USENIX PEPR 2025) | Tokenizing credit cards and PII before data hits third-party SaaS or LLM APIs. | External vaults tokenize known database columns, whereas in-process swarms also need retired-handle ring scrubbing and 41-engine multi-encoding leak detection on arbitrary tool outputs. |

---

## 5. What Actually Works vs. Hype & Proxy-Gap

### What Actually Works (Caught Real Bugs in Our Phase 12, 14, 19 & 23 Audits)
1. **PEP 578 `os.chdir` + Relative `open` & Integer `os.open` Write Flags (Phase 14 Red-Team):** Naive PEP 578 audit hooks that block `open("/etc/passwd")` by checking for leading `/` were bypassed by calling `os.chdir("..")` followed by relative `open("passwd")`, or calling low-level `os.open("pwn", os.O_WRONLY | os.O_CREAT)`. Unconditionally denying `os.chdir`, `os.listdir`, `os.stat`, `os.readlink`, and non-read `os.open` integer flags after worker startup—paired with `RLIMIT_FSIZE=0`—sealed every escape path.
2. **Bounded `selectors` Streaming vs. Child `stdout` Memory Bomb (Phase 14 Red-Team):** Calling `proc.communicate()` on a child writing `100 MB` to `stdout` buffers all `100 MB` in parent RAM before checking output length. Reading pipes incrementally with `selectors` and sending process-group `os.killpg(..., signal.SIGKILL)` the instant bytes exceed `MAX_STDIO_BYTES` kept parent memory flat.
3. **Burning `kvrec1` Nonce Strictly *After* Auth/Principal/HMAC Checks (Phase 23 Audit):** Making `kvrec1` VRAM receipts single-use stops stale VRAM replay—but if the nonce were burned *before* checking principal and clearance, an unauthorized tenant probing someone else's `block_handle_id` could burn the honest worker's receipt! Burning `receipt_nonce` under lock strictly *after* all auth, clearance, lock, HMAC, and GDPR checks succeed gave us both replay immunity and DoS immunity.

### Where the Hype Breaks Down
- **"Running Inside a Confidential GPU TEE Means We Don't Need Input/Tool Security":** False. Hardware memory encryption stops a rogue data-center technician with a bus analyzer; it does **nothing** when a prompt injection or `SGLang`/`Langflow` RCE walks right through the front HTTPS port into plaintext enclave memory.

---

## 6. Open Frontier Challenges (What Still Needs to Be Solved)

1. **Physical GPU Driver Page-Zeroing Guarantees Across All Accelerator Vendors:** Software `bytearray(32)` key zeroization and `kvrec1` SHA-256 page commitments enforce cryptographic isolation at the runtime control layer, while physical HBM page scrubbing between CUDA/ROCm/Metal kernels still depends on up-to-date vendor firmware (`LeftoverLocals` patches and confidential GPU DMA firewalls).
2. **Zero-Knowledge Hardware Attestation Without Vendor Root Centralization:** Remote TEE verification ultimately trusts AMD, Intel, NVIDIA, or AWS root-of-trust certificates (and timely BIOS/PI firmware transparency, which lagged in `AMD-SB-3059`). Open-silicon roots of trust (`Calango` / `OpenTitan`) for AI accelerators remain early.
3. **Selective Safe Prefix Sharing for Public System Prompts Without Timing Oracles:** Allowing tenants to share read-only constitutional system-prompt KV blocks while provably padding `TTFT` latency so zero cross-tenant cache-hit timing signal leaks requires constant-time prefill batching.

---

## 7. What We Built & Measured Results (With Honesty Boundaries)

Measured directly in `/home/antigravity/verifiable-swarm-kit` (`v14.0.0`):

| Isolation Engine | Implementation Module | Measured Result (`v14.0.0`) | Explicit Honesty Boundary |
| :--- | :--- | :--- | :--- |
| **HKDF `kvblk1`/`kvrec1` KV-Cache Isolation** | `src/security/kv_cache_isolation_guard.py` (`CryptographicKvCacheIsolationGuard`) | Isolates 10-tuple `(tenant, principal, clearance, model, model_gen, dataset, dataset_gen, mutating_lock, epoch, prefix_sha256)`, single-use `kvrec1` VRAM receipts, graceful `VERIFY_ONLY` key rotation, and live token/GDPR `bytearray(32)` zeroization (`INV-PATCH-DRIFT-KVCACHE-28`). | Pure-Python cryptographic KV-cache control plane & VRAM receipt verifier (`gpu_measured: false`); production GPU deployment pairs this guard with `vLLM`/`SGLang` worker hooks hashing real HBM pages. |
| **Zero-Leakage `ctx1` Vault & 41-Engine Sync** | `src/security/confidential_context_broker.py` & `SovereignSwarmOrchestrator.register_runtime_secret` | Session-salted HKDF handles, sink-only detokenization, retired-handle scrub rings, and pre-validated atomic secret blocking across all **41 runtime engines** including `\ufe0f` Variation-Selector & 4-offset Base64 (`INV-CONFIDENTIAL-DAG-MERKLE-17`). | Scrubs Python heap strings and zeroizes mutable `bytearray` keys; immutable CPython `str` objects handed in by external callers remain subject to Python GC collection timing. |
| **OS-Rlimit & PEP 578 Subprocess Sandbox** | `src/runtime/enclave_sandbox.py` & `sandbox_worker_main.py` | Isolated `python3 -I -S -B`, `env={}`, `0o700` jail, POSIX rlimits, PEP 578 syscall/open lockdown, bounded `selectors` pipe cap, and `SIGKILL` cleanup (`INV-TEMPORAL-THRESHOLD-SANDBOX-19`). | Defense-in-depth POSIX + PEP 578 OS process sandbox; hostile multi-tenant public cloud Untrusted C/assembly execution should layer KVM/Firecracker microVMs underneath. |
| **Remote Enclave Quote Verifier (`eq1`)** | `src/security/remote_enclave_attestation.py` (`CryptographicEnclaveAttestationVerifier`) | `tcb_svn`-bound HKDF platform endorsements, `PCR0/1/2`/`MRSIGNER` subset narrowing, production `debug_mode` ban, Shamir-ratcheted `min_tcb_svn`, and workload/actor MITM binding (`INV-ATTEST-CAUSAL-WATERMARK-24`). | Verifies canonical HKDF-endorsed quote envelopes deterministically without external C libraries; cloud vendor X.509 certificate-chain fetching (AMD KDS / Intel PCS) plugs in at the platform-endorsement adapter boundary. |

---

## 8. Key Takeaways & Disproof Conditions

- **Core Takeaway:** Keep raw secrets out of prompts using opaque capability handles, partition every warm GPU KV-cache block by tenant/principal/clearance/lockdown state with single-use VRAM integrity receipts and live GDPR key shredding, jail untrusted Python in `env={}` POSIX-rlimit + PEP 578 sandboxes, and verify remote TEE quotes with ratcheted firmware floors.
- **Disproof Conditions:** These hardware/memory guards fail their own contract if: (a) a Variation-Selector-obfuscated or 1-byte-offset URL-safe Base64 runtime secret passes any of the 41 synchronized orchestrator engines, (b) a `kvrec1` VRAM receipt can be replayed a second time or reused after its owner token or GDPR subject generation is shredded, or (c) sandboxed worker code reads a parent file via `os.chdir("..")` or crashes the parent via a `100 MB` `stdout` flood.
