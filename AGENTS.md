# AGENTS.md — Verifiable Swarm Engineering Rules

All AI agents and contributors working in this repository MUST follow these rules:

## 1. Protected Surfaces, Unbypassable Mediation & Sub-Swarm Attenuation
- **Never author custom cryptography or bespoke auth protocols.** Use standard library/vetted primitives (`hmac.compare_digest`, RFC 5869 HKDF via [`CryptoAgileKeyRing`](src/security/crypto_agility.py), OS/cloud KMS, OIDC/WebAuthn SDKs) and route all agent tool invocations through [`ZeroTrustExecutionGateway`](src/runtime/secure_gateway.py).
- Subagent spawning MUST attenuate scopes, TTLs, and carved budgets monotonically via [`AttenuatedDelegationAuthority`](src/runtime/swarm_consensus.py); irreversible/high-blast-radius operations require anti-rubber-stamp human step-up authorization via [`HumanEscalationGate`](src/security/human_approval_gate.py); agents sign quorum statements with isolated HKDF subkeys via [`AgentIdentityBroker`](src/security/agent_identity.py); and critical releases require 3-role BFT quorum attestations via [`VerificationQuorumGate`](src/runtime/swarm_consensus.py), [`verify_release_quorum.py`](scripts/verify_release_quorum.py), and [`HermeticReleaseBundleAttester`](src/security/release_attester.py).
- Changes under `src/security/`, `src/runtime/`, `src/telemetry/`, `.github/workflows/`, or `scripts/*_gate.py` are **protected surfaces** attested by [`GovernanceProvenanceVerifier`](src/security/provenance.py) and require explicit human architectural review.

## 2. Mandatory Denial-of-Wallet, Dynamic IFC Taint Lattices, Commit-Reveal Anti-Collusion Ceremonies, Fair DRR Scheduling, LTL Temporal Sequence Monitors, Shamir Threshold Custody, OS Enclave Sandboxes, Fencing Leases, Semantic BFT Quorum, PQC Anchors, Confidential Context, Speculative Saga DAGs, Merkle Transparency, Pinned Egress, Memory Taint Barriers, Shadow Postconditions, MCP/HTTP Guard & Durable Audit
- Every metered, information-flow-governed, multi-agent voting, multi-tenant queued, multi-step stateful protocol, break-glass custodial, untrusted-compute, distributed-state, multi-model consensus, confidential-data, multi-step workflow, outbound network, cross-org federated/MCP, HTTP webhook, shared-memory, or LLM/agent operation MUST enforce [`DynamicIfcFlowGuard`](src/security/ifc_taint_lattice.py), [`CommitRevealAntiCollusionCoordinator`](src/security/commit_reveal_ceremony.py), [`ByzantineFairSwarmScheduler`](src/runtime/fair_swarm_scheduler.py), [`TemporalSequenceMonitor`](src/runtime/temporal_ltl_monitor.py), [`ThresholdCustodyCeremonyBroker`](src/security/threshold_custody.py), [`HermeticSubprocessSandbox`](src/runtime/enclave_sandbox.py), [`FencingTokenLeaseCoordinator`](src/runtime/distributed_lease_guard.py) & [`FencedResourceStateStore`](src/runtime/distributed_lease_guard.py), [`ByzantineSemanticQuorumVerifier`](src/runtime/semantic_quorum_verifier.py), [`HashBasedPostQuantumAnchor`](src/security/pqc_hash_anchor.py), [`ConfidentialContextBroker`](src/security/confidential_context_broker.py), [`VerifiableSpeculativeDagEngine`](src/runtime/verifiable_dag_engine.py), [`VerifiableMerkleTransparencyLog`](src/telemetry/merkle_transparency.py) & [`SplitViewWitnessGossip`](src/telemetry/merkle_transparency.py), [`SovereignMcpJsonRpcAdapter`](src/runtime/mcp_http_adapter.py) / [`SovereignHttpWebhookGuard`](src/runtime/mcp_http_adapter.py), [`SovereignSwarmOrchestrator`](src/runtime/sovereign_swarm_orchestrator.py), [`LiveShadowInvariantVerifier`](src/runtime/shadow_verifier.py), [`DurableAppendOnlyAuditSink`](src/telemetry/durable_sink.py), [`WalletShield`](src/guards/wallet_shield.py), [`BoundedAgentLoop`](src/guards/wallet_shield.py), [`UntrustedOutputFirewall`](src/security/ai_firewall.py), [`ZeroTrustEgressBroker`](src/security/egress_broker.py), [`FederatedSwarmTrustBroker`](src/security/federated_handshake.py), [`ZeroTrustMemoryGuard`](src/security/memory_guard.py), [`RuntimeCanaryDriftSentinel`](src/resilience/canary_drift_sentinel.py), and [`SelfHealingCoordinator`](src/resilience/containment.py).
- Self-healing and post-incident investigation must use deterministic containment/fallbacks, reverse-topological saga compensation, [`DeterministicForensicReplayer`](src/telemetry/forensic_replay.py) (`READ_ONLY_FORENSIC_REPLAY`), sanitized [`OfflineIncidentTriager`](src/resilience/offline_triage.py) (`OFFLINE_STAGING_ONLY`) bundles, and [`CounterexampleImmunitySynthesizer`](src/resilience/immunity_synthesizer.py) BFT-attested staging regression contracts—never hot-patching unverified AI code into live production.

## 3. Parallel Verification, CODEOWNERS Governance, Supply-Chain Hardening & Mechanical Proof-Bundle Gate
- Do not merge feature code evaluated only by the agent that wrote it; `.github/CODEOWNERS` enforces owner review across all protected directories and manifests.
- Every `.py` module under `src/` and `scripts/` must be tracked in [`PROOF_BUNDLE.json`](PROOF_BUNDLE.json) with live, disjoint Invariant Verifier and Adversarial Red-Team test references. Verify all fifteen checks pass before proposing changes:
  1. `python3 scripts/policy_gate.py src scripts tests`
  2. `python3 scripts/supply_chain_gate.py .`
  3. `python3 scripts/proof_bundle_gate.py PROOF_BUNDLE.json .`
  4. `python3 scripts/run_chaos_drift_hunt.py --seeds 1,7,42,2026,9999 --steps 250`
  5. `python3 scripts/verify_release_quorum.py --self-test`
  6. `python3 scripts/run_reference_swarm_demo.py --self-test`
  7. `python3 scripts/scaffold_verifiable_project.py --self-test`
  8. `python3 scripts/run_north_star_v2_demo.py --self-test`
  9. `python3 scripts/verify_sovereign_capstone.py --self-test`
  10. `python3 scripts/run_north_star_v3_demo.py --self-test`
  11. `python3 scripts/run_north_star_v4_demo.py --self-test`
  12. `python3 scripts/run_north_star_v5_demo.py --self-test`
  13. `python3 scripts/run_north_star_v6_demo.py --self-test`
  14. `python3 scripts/vsk_cli.py verify`
  15. `python3 -m unittest discover -s tests -v`
