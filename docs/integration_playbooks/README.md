# Production Integration Playbooks & Interactive Red-Team Simulator Hub

> **From Architecture Thesis to Day-1 Production Wiring:** Use this hub to test live multi-stage attacks in your browser, wire zero-dependency Python `3.12` capability guards into existing MCP servers and agent frameworks in an afternoon, and execute a measurable `30-60-90` day enterprise rollout across engineering, security, and board audit committees.

---

## Start Here by Role

| Role | Primary Resource | What You Get Immediately |
| :--- | :--- | :--- |
| **Hands-On Demo (All Roles)** | [**Break the Swarm — Interactive Live Simulator**](../simulator/break_the_swarm_live_simulator.html) | Self-contained Zero-CDN browser lab with **7 playable real-world exploits** (Worlds `1–7`), physical gate toggle switches (`BLOCKED + SEALED` vs. `BREACHED`), animated `7`-stage SVG pipeline, and live `SHA-256` Merkle audit receipts. |
| **Staff / Platform / AI Engineers** | [**Day-1 Engineering Cookbook: MCP, LangGraph, Agent SDKs & Coding Agents**](day1_mcp_langgraph_and_agent_sdk_wiring.md) | Copy-pasteable Python `3.12` zero-dependency patterns for **(a)** MCP JSON-RPC `2.0` servers, **(b)** LangGraph parallel state graphs, **(c)** OpenAI / Google ADK / Anthropic tool loops, and **(d)** `Claude Code` / `Cursor` / `Antigravity` / GitHub Actions CI gates. |
| **CISOs, VPs of Engineering & Board Risk Committees** | [**CISO & Engineering 30-60-90 Day Rollout Playbook**](ciso_and_engineering_30_60_90_day_rollout.md) | Sequenced `30-60-90` day execution plan (`80%` blast-radius cut in `30` days via `4` foundational controls), measurable board KPIs, and a **10-Question Vendor & Internal Architecture Audit Scorecard**. |
| **Architects, Researchers & Keynote Speakers** | [**7-Trend SOTA Research & Visual Keynote Library**](../sota_deep_dives/README.md) | Complete plain-English research briefs across all `7` engineering worlds paired with Zero-CDN Coffee & Cream keynote slide decks ([Flagship Visionary Keynote](../keynote_decks/flagship_visionary_keynote_verifiable_ai_swarms.html) · [Interactive Keynote Suite Hub](../keynote_decks/all_25_keynotes_interactive_hub.html)). |

---

## Direct Map Across the 7 Engineering Worlds

Every scenario in the [Interactive Live Simulator](../simulator/break_the_swarm_live_simulator.html) maps directly to copy-pasteable wiring in the [Day-1 Engineering Cookbook](day1_mcp_langgraph_and_agent_sdk_wiring.md), phased milestones in the [30-60-90 Day Rollout Playbook](ciso_and_engineering_30_60_90_day_rollout.md), and full literature & startup benchmarks in the **7-Trend SOTA Library**:

### 1. World 1 — Stopping AI Agents from Writing Security Flaws & Backdoors
- **Simulator Scenario 1:** Hidden Bidirectional Unicode Patch + Forged Base64 Token Padding
- **Production Controls:** [`PolicyEngine`](../../src/security/policy.py), [`CryptographicCodePatchConfinementGuard`](../../src/security/autonomous_code_patch_guard.py), [`scripts/policy_gate.py`](../../scripts/policy_gate.py), [`scripts/proof_bundle_gate.py`](../../scripts/proof_bundle_gate.py), [`scripts/vsk_cli.py`](../../scripts/vsk_cli.py)
- **SOTA Deep Dives:**
  - [`1.1` Why AI Must Never Invent Login, Encryption, or Permission Code](../sota_deep_dives/trend1_stopping_ai_written_security_flaws/1_1_why_ai_must_never_invent_auth_or_crypto.md)
  - [`1.2` Separating the Builder, the Tester, and the Attacker](../sota_deep_dives/trend1_stopping_ai_written_security_flaws/1_2_separating_builder_tester_and_attacker.md)
  - [`1.3` Catching Hidden Tricks in AI-Written Code Patches](../sota_deep_dives/trend1_stopping_ai_written_security_flaws/1_3_catching_hidden_tricks_in_ai_code_patches.md)

### 2. World 2 — Surviving "Bankrupt-the-Wallet" Traffic & Runaway Agent Loops
- **Simulator Scenario 2:** `40`-Thread Sponge Reasoning Burst + `HTTP 429` Kill-Switch Starvation
- **Production Controls:** [`WalletShield`](../../src/guards/wallet_shield.py), [`ZeroFloatTokenVelocityGovernor`](../../src/guards/token_velocity_backpressure_guard.py), [`ByzantineFairSwarmScheduler`](../../src/runtime/fair_swarm_scheduler.py), [`ZeroFloatTrajectoryGoalDriftSentinel`](../../src/guards/agentic_goal_drift_sentinel.py)
- **SOTA Deep Dives:**
  - [`2.1` Stopping "Bankrupt-the-Wallet" Attacks That Use Valid API Calls](../sota_deep_dives/trend2_wallet_attacks_and_runaway_loops/2_1_stopping_bankrupt_the_wallet_api_attacks.md)
  - [`2.2` Fair Queues, Slowloris Defense & Dedicated 15% Emergency Lanes](../sota_deep_dives/trend2_wallet_attacks_and_runaway_loops/2_2_fair_queues_slowloris_and_emergency_lanes.md)
  - [`2.3` Keeping Long-Horizon Agents on Mission Without Gaming the Scorecard](../sota_deep_dives/trend2_wallet_attacks_and_runaway_loops/2_3_keeping_long_horizon_agents_on_mission.md)

### 3. World 3 — Locking Down Prompts, Tools, Models & Shared GPU Memory
- **Simulator Scenario 3:** Zero-Click Poisoned Refund PDF (`EchoLeak`-Style) + Shared GPU Prompt-Cache Timing Leak
- **Production Controls:** [`CryptographicPromptBoundaryGuard`](../../src/security/prompt_boundary_guard.py), [`ConfidentialContextBroker`](../../src/security/confidential_context_broker.py), [`ToolSupplyChainAttestationRegistry`](../../src/security/tool_supply_chain_guard.py), [`CryptographicModelRoutingGuard`](../../src/security/model_routing_attestation_guard.py), [`CryptographicKvCacheIsolationGuard`](../../src/security/kv_cache_isolation_guard.py)
- **SOTA Deep Dives:**
  - [`3.1` Keeping Untrusted Documents from Hijacking Agent Actions](../sota_deep_dives/trend3_prompts_tools_models_and_gpu_memory/3_1_keeping_untrusted_documents_from_hijacking_actions.md)
  - [`3.2` Stopping Poisoned Tools, Quiet Model Downgrades & Bad Data](../sota_deep_dives/trend3_prompts_tools_models_and_gpu_memory/3_2_stopping_poisoned_tools_model_downgrades_and_bad_data.md)
  - [`3.3` Preventing Memory Leaks Between Customers on Shared AI Hardware](../sota_deep_dives/trend3_prompts_tools_models_and_gpu_memory/3_3_preventing_memory_leaks_on_shared_ai_hardware.md)

### 4. World 4 — Multi-Agent Teamwork Without Double-Charges, Copycat Votes, or Fake Clones
- **Simulator Scenario 4:** `35`-Second Paused Zombie Worker Double-Refund + Copycat Model Vote
- **Production Controls:** [`FencingTokenLeaseCoordinator`](../../src/runtime/distributed_lease_guard.py), [`FencedResourceStateStore`](../../src/runtime/distributed_lease_guard.py), [`IdempotentSideEffectOutbox`](../../src/resilience/idempotent_effect_outbox.py), [`VerifiableSpeculativeDagEngine`](../../src/runtime/verifiable_dag_engine.py), [`CommitRevealAntiCollusionCoordinator`](../../src/security/commit_reveal_ceremony.py), [`ByzantineAntiSybilDiversityGuard`](../../src/runtime/anti_sybil_diversity_guard.py)
- **SOTA Deep Dives:**
  - [`4.1` Stopping Parallel Agents from Overwriting Each Other or Double-Charging](../sota_deep_dives/trend4_multi_agent_coordination_without_cheating/4_1_stopping_split_brain_overwrites_and_double_charges.md)
  - [`4.2` Honest Multi-Model Voting Without Copycats or Puppet Clones](../sota_deep_dives/trend4_multi_agent_coordination_without_cheating/4_2_honest_multi_model_voting_without_copycats_or_puppets.md)
  - [`4.3` Verifying Outsourced Agent Work & True Cause-and-Effect Message Order](../sota_deep_dives/trend4_multi_agent_coordination_without_cheating/4_3_verifying_outsourced_work_and_causal_message_order.md)

### 5. World 5 — Patient Attackers, Safe Self-Healing & Survivable Outages
- **Simulator Scenario 5:** Poisoned Crash-Log Hot-Patch Hijack + Snapshot Restore Reviving a Banned Key
- **Production Controls:** [`CanaryTripwireRegistry`](../../src/telemetry/audit_chain.py), [`RuntimeCanaryDriftSentinel`](../../src/resilience/canary_drift_sentinel.py), [`OfflineIncidentTriager`](../../src/resilience/offline_triage.py), [`CounterexampleImmunitySynthesizer`](../../src/resilience/immunity_synthesizer.py), [`VerifiableStateSnapshotEngine`](../../src/resilience/verifiable_state_recovery.py)
- **SOTA Deep Dives:**
  - [`5.1` Catching Patient Attackers Who Wait Months Before Moving](../sota_deep_dives/trend5_patient_attackers_and_safe_self_healing/5_1_catching_patient_attackers_who_wait_months.md)
  - [`5.2` Self-Healing Without Letting AI Hot-Patch Live Production](../sota_deep_dives/trend5_patient_attackers_and_safe_self_healing/5_2_self_healing_without_hot_patching_production.md)
  - [`5.3` Recovering from Crashes & Outages Without Reviving Banned Keys](../sota_deep_dives/trend5_patient_attackers_and_safe_self_healing/5_3_recovering_from_outages_without_reviving_banned_keys.md)

### 6. World 6 — Proving Deletion, Privacy, Source Quotes & Post-Quantum Custody
- **Simulator Scenario 6:** Mixed-Case Deleted-User Cache Resurrection + `$14.00 -> $14,000` Quote Flip
- **Production Controls:** [`CryptographicErasureLifecycleGuard`](../../src/security/cryptographic_erasure_guard.py), [`CryptographicCitationLineageVerifier`](../../src/security/provenance_citation_verifier.py), [`ZeroFloatPrivacyBudgetAccountant`](../../src/telemetry/privacy_budget_accountant.py), [`HashBasedPostQuantumAnchor`](../../src/security/pqc_hash_anchor.py), [`ThresholdCustodyCeremonyBroker`](../../src/security/threshold_custody.py)
- **SOTA Deep Dives:**
  - [`6.1` Proving User Data Is Truly Erased Across Databases, Datasets & Caches](../sota_deep_dives/trend6_proving_deletion_privacy_and_compliance/6_1_proving_user_data_is_truly_erased_everywhere.md)
  - [`6.2` Sharing Analytics, Citations & Audits Without Leaking Raw Records](../sota_deep_dives/trend6_proving_deletion_privacy_and_compliance/6_2_sharing_analytics_citations_and_audits_without_leaking_data.md)
  - [`6.3` Post-Quantum Hash Signatures & Splitting Emergency Keys](../sota_deep_dives/trend6_proving_deletion_privacy_and_compliance/6_3_post_quantum_signatures_and_splitting_emergency_keys.md)

### 7. World 7 — Multimodal Browser Agents, Agent-to-Agent Commerce & Physical Safety Envelopes
- **Simulator Scenario 7:** `1%`-Opacity Browser Clickjack Overlay + Price-Anchored A2A Deal + Out-of-Envelope Actuator Command
- **Production Controls:** [`CryptographicIntentOriginGuard`](../../src/security/intent_origin_guard.py), [`HumanEscalationGate`](../../src/security/human_approval_gate.py), [`SovereignMcpJsonRpcAdapter`](../../src/runtime/mcp_http_adapter.py), [`SovereignHttpWebhookGuard`](../../src/runtime/mcp_http_adapter.py)
- **SOTA Deep Dives:**
  - [`7.1` Stopping Browser, Screen & Multimodal Computer-Use Hijacks](../sota_deep_dives/trend7_multimodal_browser_commerce_and_physical_safety/7_1_stopping_browser_screen_and_multimodal_hijacks.md)
  - [`7.2` Verifiable Agent-to-Agent Commerce, Escrow & Bounded Liability](../sota_deep_dives/trend7_multimodal_browser_commerce_and_physical_safety/7_2_verifiable_agent_to_agent_commerce_escrow_and_liability.md)
  - [`7.3` Cyber-Physical & Critical Infrastructure Simplex Safety Envelopes](../sota_deep_dives/trend7_multimodal_browser_commerce_and_physical_safety/7_3_cyber_physical_and_infrastructure_safety_envelopes.md)

---

## One-Command Offline Verification

From the repository root, run the deterministic verification CLI before deploying any integration:

```bash
python3 scripts/vsk_cli.py verify --repo .
```
