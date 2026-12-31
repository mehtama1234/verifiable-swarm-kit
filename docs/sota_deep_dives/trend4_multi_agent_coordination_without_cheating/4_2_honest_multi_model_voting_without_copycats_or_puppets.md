# Subtrend 4.2: Getting Honest Answers from Multiple Models Without Copycatting or Puppet Votes

> **Trend 4: Multi-Agent Teamwork Without Double-Charges, Copycat Votes, or Fake Clones**  
> **Plain-English Thesis:** Asking three AI agents to "debate and vote" on a high-stakes decision fails if Agent 2 can peek at Agent 1's answer before speaking, if all three agents are secretly clones spun up by the same operator on the same cloud region and base model, or if a single outlier number drags the group average off a cliff. Honest multi-model consensus requires three mathematical guarantees: **two-phase blinded commit-and-reveal** so every model locks its answer in a sealed cryptographic envelope before any answer is shown, **multi-dimensional Byzantine median clustering** (`2f + 1`) that auto-revokes poisoned or equivocating replicas, and **cost-bonded multi-domain anti-Sybil diversity** enforcing caps across operator org, cloud provider, region, model family, and delegation lineage.

---

## 1. The Exact Problem

Teams building financial risk engines, medical triage routers, or autonomous code-release gates often try to boost reliability by "ensemble voting" across 3 to 5 agents. Without cryptographic ceremony design, ensemble voting breaks in three predictable ways:

1. **Answer Herding, Sycophancy & Front-Running:** In sequential or shared-chat "multi-agent debate," the first confident-sounding model anchors the entire thread—subsequent models copy its answer (`answer herding`), or a malicious peer waits to see two honest votes and strategically places its own vote at the edge of the tolerance band (`front-running`) to skew the final number without looking like an obvious outlier.
2. **Cheap Sybil Puppet Committees & Whale Capture:** Creating 10 "independent" agent IDs costs one `for` loop if identity is free. Even when stake deposits are required, one well-funded operator (`whale`) can register 2 out of 5 agents holding `85%` of total bonded stake—or delegate 4 child identities from one root token, or run 5 agents that all call the *exact same fine-tuned model family in `us-east-1`*—producing correlated single-point failure disguised as a diverse committee.
3. **Framing Honest Agents During Slashing:** If a system automatically bans ("slashes") any agent whose revealed answer mismatches its sealed commitment—or slashes any agent accused of voting twice—a network attacker who submits an *unsigned* garbage reveal under an honest agent's name, or replays an honest agent's *single* legitimate vote as "slashing evidence," can trick a naive coordinator into banning the honest replicas until quorum collapses!

---

## 2. Why It Is Hard

Turning multi-model voting into a Byzantine-fault-tolerant (BFT), collusion-resistant protocol faces four non-obvious mathematical and security traps:

1. **High-Dimensional Numerical Consensus (Why 1D Clustering Fails in 3D/4D):** Suppose 5 models output a 3-number risk vector `(credit_limit, fraud_bps, margin_bps)` with tolerances `(100, 10, 25)`. Checking pairwise Euclidean distance—or checking 1D agreement one axis at a time without finding a *joint* subset—can accept inconsistent vectors or falsely accuse an honest replica of being an outlier! By **Helly's Theorem for $L_\infty$ boxes**, finding an exact maximum-agreement cluster of size $\ge 2f + 1$ whose pairwise differences fit inside tolerances on *every* dimension simultaneously requires intersecting axis-aligned tolerance intervals cleanly.
2. **Zero-Framing Commit-and-Reveal Wrapper Authentication:** In Phase A (`commit`), each replica signs `SHA256(domain || ceremony_id || replica_id || blinding_nonce || canonical_output)`. In Phase C (`reveal`), the replica submits `(blinding_nonce, candidate_output)`. If those reveal fields themselves are not signed by the replica's isolated HKDF subkey (`vsk-reveal-nonce-v1`), a man-in-the-middle can flip one bit of `blinding_nonce` in transit and frame the honest replica for a "bait-and-switch" slash!
3. **Post-Issuance Whale Top-Ups Skewing Stake Concentration:** Suppose a 5-agent committee passes a `max_domain_concentration_bps = 4,000` (`40%`) check when a quorum proof is minted, and 2 seconds later—*before* the proof is consumed by a critical tool—one operator tops up its agent's bonded stake 10× so that operator now controls `82%` of committee weight. Unless concentration caps are **re-evaluated live at proof consumption** across *both* headcount and stake weight, post-issuance whale capture slips right through.
4. **Preventing Fallback to Unblinded Front-Running After Failed Ceremonies:** If a commit-and-reveal round fails to reach quorum, allowing callers to reuse the same `reveal_challenge_nonce` in a second round—after everyone already saw the revealed answers—destroys blindness completely.

---

## 3. SOTA Research & Approaches (2024–2026)

| Consensus Layer | Plain-English Mechanism | Foundational & 2024–2026 Precedents | Cheating / Failure Mode Stopped |
| :--- | :--- | :--- | :--- |
| **1. Zero-Framing Two-Phase Blinded Commit-and-Reveal** | **Phase A:** Replicas submit HKDF-signed `SHA-256` commitments blinded with 256-bit random nonces. **Phase B:** Coordinator freezes an immutable RFC 6962 Merkle root of all commits (blocking late stragglers). **Phase C:** Replicas submit HKDF-signed reveals; wrapper signatures are verified *before* any bait-and-switch slash; failed rounds unconditionally burn the ceremony nonce. | Blum (1983) coin-flipping / cryptographic commit-reveal; mechanism-design anti-herding; `CommitRevealAntiCollusionCoordinator`. | Eliminates LLM answer herding, sycophancy, last-mover front-running, and MITM honest-replica framing. |
| **2. `2f + 1` Helly $L_\infty$ Multi-Dimensional Semantic Quorum** | Require $\ge 2f + 1$ authenticated proposals from invited replicas; auto-revoke any replica sending two conflicting outputs (`equivocation`) or multi-encoded prompt worms; compute exact maximal diameter-bounded clusters via 1D-bitmask Helly intersection; and synthesize the coordinate-wise BFT integer median. | Lamport, Shostak & Pease (**Byzantine Generals**, 1982); Helly $L_\infty$ agreement; `ByzantineSemanticQuorumVerifier`. | Tolerates up to $f$ arbitrarily wrong, poisoned, or strategic-outlier models without skewing the median or false-slashing honest peers. |
| **3. Zero-Float Cost-Bonded Multi-Domain Anti-Sybil Diversity** | Permanently pin every agent ID to immutable `(operator_org_id, cloud_provider_id, region_zone_id, model_family_id, lineage_root_hash)` with positive integer micro-stake escrow. Require pairwise unique delegation `lineage_root_hash`es, minimum distinct counts per axis, and live `<= max_domain_concentration_bps` across **both headcount and stake weight**. | Douceur (**Sybil Attack**, 2002); multi-cloud/multi-family correlated-fault tolerance; `ByzantineAntiSybilDiversityGuard`. | Stops free puppet clones, shared-parent delegation puppets, single-cloud/single-model monocultures, and whale stake capture. |
| **4. Conflicting-Evidence Equivocation Slashing & Org Quarantine** | Slash stake via signed evidence *only* when presented with **two distinct, validly signed attestations** from the same agent for the same `(proposal_id, challenge_nonce)` that diverge in `artifact_sha256` or `verdict` (with pair-replay deduplication); auto-quarantine + sibling-revoke any `operator_org_id` hitting `org_collusion_quarantine_strikes`. | Proof-of-Stake double-sign slashing (Ethereum Casper FFG equivocation proofs); Phase 22 anti-framing audit. | Makes it cryptographically impossible to frame an honest single-voting agent while swiftly quarantining colluding Sybil org clusters. |

---

## 4. Startup & Industry Landscape — Who Plays Here & Where Gaps Remain

| Category | Notable Startups & Incumbents (2025–2026) | What They Do Well | Where Gaps Still Remain |
| :--- | :--- | :--- | :--- |
| **Multi-Model Routers & LLM Judges** | **Martian**, **Not Diamond**, **OpenRouter**, **Portkey**, **Patronus AI**, **Galileo** | Routing prompts to the best price/performance model family and running secondary model evaluations. | Commercial routers pick *one* model or average unblinded scores—they do not run cryptographic two-phase commit-and-reveal ceremonies or Helly $L_\infty$ Byzantine medians. |
| **Decentralized / Verifiable Inference Networks** | **Ritual**, **Bittensor**, **Gensyn**, **EigenLayer (AVS)**, **Cortensor** | Economic staking and slashing incentives across distributed independent compute operators. | Heavy blockchain consensus latency (seconds to minutes) and token volatility make public chains impractical for sub-50ms internal enterprise microservices—which benefit instead from lightweight zero-float integer micro-stake registries. |
| **Multi-Agent Debate & Orchestration** | **AutoGen / AG2**, **CrewAI**, **ChatDev**, **Camel-AI** | Multi-turn natural-language brainstorming across diverse role prompts. | Shared-context natural-language chat maximizes sycophancy and herding unless answers are locked independently prior to reveal. |

---

## 5. What Actually Works vs. Hype & Proxy-Gap

### What Actually Works (Caught Real Bugs in Our Phase 13, 15 & 22 Audits)
1. **3D/4D Helly Sub-Box Miss Causing False Honest-Replica Revocation (Phase 13 Red-Team):** In 1D or 2D, greedy pairwise distance checks find clusters easily; in 3D and 4D tolerance spaces, our Red-Team constructed 5 honest-plus-Byzantine vectors where a greedy seed check missed the true 3-of-5 maximal diameter box and falsely recorded an outlier strike against an honest replica! Switching to exact 1D-interval bitmask Helly intersection (`_find_maximal_diameter_clusters`) guaranteed exact multi-dimensional consensus.
2. **Unsigned Reveal Wrapper Honest-Replica Framing (Phase 15 Red-Team):** Our Red-Team intercepted an honest replica's Phase-C reveal and swapped `blinding_nonce_hex`, attempting to trigger permanent `bait-and-switch` slashing against the honest agent. Requiring an HKDF signature over `vsk-reveal-nonce-v1:<blinding_nonce_hex>` verified *before* any slashing logic ran turned framing attempts into harmless rejected packets.
3. **Single-Vote Framing & Post-Issuance Whale Top-Up (Phase 22 Audit):** Requiring two mathematically conflicting signed attestations (`att_a` vs. `att_b`) to slash via external evidence—and blocking post-registration provenance morphing while re-checking live stake concentration bps at proof consumption—eliminated both framing and late whale capture.

### Where the Hype Breaks Down
- **"Three Agents Running `gpt-4o` with Different System Prompts Give You Consensus":** Three system prompts on the same model weights in the same AWS availability zone fail identically on the exact same adversarial input and go offline simultaneously during the exact same regional outage. Diversity requires independent model families, independent regions/clouds, and independent delegation roots.

---

## 6. Open Frontier Challenges (What Still Needs to Be Solved)

1. **Semantic Equivalence Clustering Over Free-Form Structured Plans:** Helly $L_\infty$ clustering is exact for discrete labels and multi-dimensional numeric vectors (risk scores, dollar limits, physical bounds). Extending non-jailbreakable BFT clustering to free-form AST code patches or multi-step JSON plans requires canonical graph-isomorphism normalization rather than brittle string matching.
2. **Detecting Real-World Shell-Company Sybil Operators:** Cryptographic diversity guards enforce distinct `operator_org_id`, `cloud_provider_id`, `region_zone_id`, and `model_family_id` attestations—but verifying that two separate legal entities (`Org-A` and `Org-B`) are not secretly owned by the same beneficial human owner still requires out-of-band KYB/hardware-certificate onboarding.
3. **Adaptive Quorum Sizing Under Partial Cloud Outages:** When one major cloud provider experiences a regional outage, dynamically shifting quorum selection to remaining independent clouds/models without weakening the `2f + 1` concentration cap requires pre-provisioned standby diversity pools.

---

## 7. What We Built & Measured Results (With Honesty Boundaries)

Measured directly in `/home/antigravity/verifiable-swarm-kit` (`v14.0.0`):

| Consensus Engine | Implementation Module | Measured Result (`v14.0.0`) | Explicit Honesty Boundary |
| :--- | :--- | :--- | :--- |
| **Zero-Framing Commit-and-Reveal Ceremony** | `src/security/commit_reveal_ceremony.py` (`CommitRevealAntiCollusionCoordinator`) | Blinded `SHA-256` Phase-A commits, RFC 6962 Phase-B Merkle freeze, pre-slash HKDF reveal-wrapper verification, and seamless bridge into BFT semantic consensus (`INV-IFC-COMMIT-DRR-20`). | Guarantees zero front-running across protocol messages; assumes replicas do not collude out-of-band over a private side phone line prior to Phase A. |
| **`2f + 1` Multi-Dimensional Semantic Quorum** | `src/runtime/semantic_quorum_verifier.py` (`ByzantineSemanticQuorumVerifier`) | Exact 1D-to-4D+ Helly $L_\infty$ maximal diameter clustering, coordinate-wise BFT integer median, invited-only round isolation, and automatic poison/equivocation revocation (`INV-CONSENSUS-LEASE-PQC-18`). | Exact over categorical strings/enums and multi-dimensional integer/fixed-point fields; free-text prose must be projected into structured decision fields first. |
| **Cost-Bonded Multi-Domain Anti-Sybil Guard** | `src/runtime/anti_sybil_diversity_guard.py` (`ByzantineAntiSybilDiversityGuard`) | 100% zero-float micro-stake escrow, permanent 5-axis provenance binding, live headcount + stake-weight concentration caps, conflicting-attestation slashing, and Shamir org rehabilitation (`INV-LINEAGE-SYBIL-CONFORMANCE-27`). | Enforces cryptographic & staked provenance attributes attested at registration; real-world corporate KYB verification is an upstream onboarding input. |

---

## 8. Key Takeaways & Disproof Conditions

- **Core Takeaway:** Never let voting models see each other's answers before committing: seal commitments in an RFC 6962 Merkle tree first, verify reveal signatures before slashing, aggregate numeric vectors with exact multi-dimensional Byzantine medians, and require every voting committee to prove multi-cloud, multi-model, and stake-bounded operator diversity.
- **Disproof Conditions:** These consensus guards fail their own contract if: (a) an unauthenticated MITM tampering with a Phase-C reveal packet causes an honest replica to be slashed, (b) a committee where one `model_family_id` or whale stake exceeds `max_domain_concentration_bps` passes `verify_anti_sybil_quorum_proof`, or (c) submitting a single non-conflicting honest vote triggers `slash_equivocating_evidence`.
