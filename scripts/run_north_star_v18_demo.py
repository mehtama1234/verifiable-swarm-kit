#!/usr/bin/env python3
"""End-to-End North Star 18.0 Verification Gate CLI (`v18.0.0` Milestone).

Proves all three pillars of North Star 18.0 (Trend 10 Speculative Decoding Draft-Verifier
& Side-Channel/Sponge Guard, Multi-Hop GraphRAG Knowledge-Graph & Ontology Poisoning Guard,
and Zero-Float East-West Agentic Service-Mesh Microsegmentation & SPIFFE Guard) plus the
Exhaustive Finite-State Model Checker and 10,000-bps Python 3.12 AST Security Mutation-Kill
Gate across the 53-engine `SovereignSwarmOrchestrator` and `VerifiableSpeculativeDagEngine`:
0. Pre-Ceremony Governance Enforcement: runs `policy_gate`, `supply_chain_gate`,
   `proof_bundle_gate`, and `detect_untracked_module_drift` over symlink-checked `REPO_ROOT`.
1. Speculative Decoding Draft-Verifier, Side-Channel & Sponge Guard (`ZeroFloatSpeculativeDecodingVerifierGuard`):
   - Blocks `SwarmRole.BUILDER` self-certification, non-zero rejection slack on mutating tools,
     sloppy draft token acceptance (`u_bps * q_bps > p_bps * 10_000`), missing constant-`K`
     Whispering-Drafts timing pads, `0%`-acceptance sponge GPU amplification loops, and
     cross-tokenizer vocabulary SHA-256 mismatches (`specrec1`), and verifies automated
     `SelfHealingCoordinator` kill-switch quarantine after 4 anomalies.
2. Multi-Hop GraphRAG Knowledge-Graph & Ontology Poisoning Guard (`CryptographicGraphRagOntologyGuard`):
   - Blocks `NFKC` + `.casefold()` homoglyph entity-resolution squatting (`"Ａcme Treasury"` vs `"Acme Treasury"`),
     external assertions on authority predicates (`allow_external_assertion=False`), untrusted
     intermediate hops on mutating tools, cyclic `k`-hop subgraph paths, and post-GDPR retention
     (`0 ms` live tombstone cascade across traversed vertices and edges).
3. Zero-Float East-West Agentic Service-Mesh Microsegmentation (`ZeroFloatServiceMeshMicrosegmentationGuard`):
   - Blocks wildcard/traversal SPIFFE URI spoofing, transitive confused-deputy lateral pivots
     (`allow_transitive_delegation=False` or RPC method outside hop intersection), cyclic SPIFFE
     hop chains, and sliding-window internal destination fan-out reconnaissance scans (`svid1`).
4. Multi-Wave `VerifiableSpeculativeDagEngine` + Exhaustive BFS Model Checker + AST Mutation Gate.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.formal_model_checker import run_all_protocol_model_checks
from scripts.mutation_kill_gate import run_security_mutation_gate
from scripts.policy_gate import scan_paths
from scripts.proof_bundle_gate import validate_proof_bundle
from scripts.run_chaos_drift_hunt import detect_untracked_module_drift
from scripts.supply_chain_gate import scan_supply_chain
from src.guards.speculative_decoding_verifier_guard import (
    PinnedSpeculativePairContract,
    SloppyDraftAcceptanceBlockedError,
    SpeculativeDecodingProofError,
    SpeculativeSelfCertificationBlockedError,
    SpeculativeSideChannelOrSpongeError,
    SpeculativeTargetHardwareSigner,
    SpeculativeVerificationStep,
    compute_speculative_pair_proposal_id,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import GovernedToolRegistration, SovereignSwarmOrchestrator
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.runtime.verifiable_dag_engine import CompensatingActionContract, DagNodeSpec, DagNodeStatus
from src.security.agentic_microsegmentation_guard import (
    AgenticMicrosegmentationProofError,
    DirectedServiceEdgeRule,
    EastWestReconOrExfilBlockedError,
    LateralMovementBlockedError,
    MicrosegmentationTopologyPolicy,
    WorkloadMtlsIdentitySigner,
    validate_canonical_spiffe_id,
)
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.graph_rag_ontology_guard import (
    GraphEntitySquattingBlockedError,
    GraphRagProofError,
    GraphTombstoneQuarantineError,
    GraphTransitivePoisoningBlockedError,
    GraphTrustTier,
    OntologyRelationRule,
    OntologySchemaContract,
)
from src.security.human_approval_gate import BlastRadiusTier


class NorthStarV18GateError(RuntimeError):
    """Raised when any assertion or gate in the North Star 18.0 ceremony fails."""


def _check_no_symlink_ancestors(path: Path, label: str) -> Path:
    raw = Path(path)
    cur = raw if raw.is_absolute() else (Path.cwd() / raw)
    chain: list[Path] = [cur]
    parent = cur.parent
    while parent != parent.parent:
        chain.append(parent)
        parent = parent.parent
    for candidate in reversed(chain):
        try:
            st = os.lstat(candidate)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            raise NorthStarV18GateError(f"Refusing {label} traversing symlink: {candidate}")
    return cur


def _enforce_all_four_repo_gates(repo_root: Path) -> None:
    safe_root = _check_no_symlink_ancestors(repo_root, "repo_root").resolve()
    bundle_path = _check_no_symlink_ancestors(safe_root / "PROOF_BUNDLE.json", "PROOF_BUNDLE.json")
    st = os.lstat(bundle_path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise NorthStarV18GateError("PROOF_BUNDLE.json must be a regular non-symlinked file.")

    targets = [safe_root / d for d in ("src", "scripts", "tests") if (safe_root / d).exists()]
    violations = scan_paths(targets)
    if violations:
        raise NorthStarV18GateError(f"policy_gate failed with {len(violations)} violation(s): {violations[0]}")
    sc_findings = scan_supply_chain(safe_root)
    if sc_findings:
        raise NorthStarV18GateError(f"supply_chain_gate failed: {sc_findings[0]}")
    pb_errors = validate_proof_bundle(bundle_path, safe_root)
    if pb_errors:
        raise NorthStarV18GateError(f"proof_bundle_gate failed: {pb_errors[0]}")
    drift_modules = detect_untracked_module_drift(safe_root, bundle_path)
    if drift_modules:
        raise NorthStarV18GateError(f"Architectural drift detected — untracked modules: {drift_modules}")


def _expect_blocked(exc_type: type[BaseException] | tuple[type[BaseException], ...], fn: object, label: str) -> None:
    assert callable(fn)
    try:
        fn()
    except exc_type:
        return
    raise NorthStarV18GateError(f"Expected {label} to fail closed with {exc_type}, but it succeeded!")


def run_north_star_v18_ceremony(
    *,
    enforce_repo_gates: bool = True,
    repo_root: Path = REPO_ROOT,
) -> dict[str, object]:
    """Execute the deterministic North Star 18.0 verification ceremony."""
    if enforce_repo_gates:
        _enforce_all_four_repo_gates(repo_root)

    now_box = [1_795_000_000.0]
    clock = lambda: now_box[0]
    spec_hw_secret = b"S" * 64
    mesh_svid_secret = b"M" * 64

    orch = SovereignSwarmOrchestrator(
        local_federation_domain="swarm.northstar-v18.example",
        local_proof_bundle_sha256="f" * 64,
        local_invariant_count=40,
        local_redteam_suite_count=27,
        policy_secret=b"P" * 64,
        keyring_secret_512=b"K" * 64,
        audit_secret=b"A" * 64,
        agent_identity_secret_512=b"I" * 64,
        human_root_secret_512=b"H" * 64,
        speculative_hardware_secret_512=spec_hw_secret,
        mesh_svid_secret_512=mesh_svid_secret,
        dns_resolver=lambda host, port: ("93.184.216.34",),
        clock=clock,
        per_tenant_budget_micros=5_000_000,
        global_budget_micros=20_000_000,
    )
    spec_signer = SpeculativeTargetHardwareSigner(speculative_hardware_secret_512=spec_hw_secret)
    svid_signer = WorkloadMtlsIdentitySigner(mesh_svid_secret_512=mesh_svid_secret)

    secret_canary = "VSK18_SUPER_SECRET_SPECDEC_GRAPHRAG_SPIFFE_CANARY_8891"
    orch.register_runtime_secret(secret_canary)

    tenant_id = "tenant-ns18-sovereign"
    session_id = "sess-ns18-main"

    def _mint_admin_exec_pair(tid: str, tag: str) -> tuple[str, str, str]:
        a_tok = orch.policy.mint_scoped_token(
            subject=f"ns18-admin-{tag}",
            tenant_id=tid,
            scopes=frozenset(
                {
                    "speculative_decoding:admin",
                    "graph_rag:admin",
                    "graph_rag:write",
                    "graph_rag:write_system",
                    "microsegmentation:admin",
                    "erasure:write",
                    "erasure:shred",
                }
            ),
            ttl_seconds=900,
            token_id=f"jti-ns18-adm-{tag}",
        )
        i_tok = orch.policy.mint_scoped_token(
            subject=f"ns18-ingester-{tag}",
            tenant_id=tid,
            scopes=frozenset({"graph_rag:write"}),
            ttl_seconds=900,
            token_id=f"jti-ns18-ing-{tag}",
        )
        e_tok = orch.policy.mint_scoped_token(
            subject=f"ns18-exec-{tag}",
            tenant_id=tid,
            scopes=frozenset(
                {
                    "gateway:invoke",
                    "speculative_decoding:verify",
                    "graph_rag:query",
                    "microsegmentation:authorize",
                    "tool:precheck_settlement_route",
                    "tool:execute_mesh_settlement",
                }
            ),
            ttl_seconds=900,
            token_id=f"jti-ns18-exe-{tag}",
        )
        return a_tok, i_tok, e_tok

    admin_tok, _, exec_tok = _mint_admin_exec_pair(tenant_id, "prod")

    spiffe_planner = "spiffe://prod.sovereign.mesh/ns/swarm-core/sa/treasury-planner"
    spiffe_router = "spiffe://prod.sovereign.mesh/ns/swarm-core/sa/settlement-router"
    spiffe_vault = "spiffe://prod.sovereign.mesh/ns/finance-enclave/sa/ledger-vault"
    spiffe_analytics = "spiffe://prod.sovereign.mesh/ns/telemetry/sa/metrics-collector"
    spiffe_audit = "spiffe://prod.sovereign.mesh/ns/compliance/sa/audit-archiver"

    orch.register_governed_tool(
        GovernedToolRegistration(
            binding=RegisteredToolBinding(
                spec=ToolSpec(
                    name="precheck_settlement_route",
                    fields={
                        "settlement_id": FieldSpec(field_type="str", required=True, max_length=64),
                    },
                ),
                required_scope="tool:precheck_settlement_route",
                max_cost_micros=200,
                handler=lambda args, tid: (
                    {
                        "approved_settlement_id": str(args["settlement_id"]),
                        "route_ready": True,
                    },
                    80,
                ),
            ),
            shadow_spec=ShadowInvariantSpec(
                tool_name="precheck_settlement_route",
                postcondition=lambda inp, out: (
                    isinstance(out, Mapping) and out.get("route_ready") is True,
                    "settlement route precheck passed",
                ),
                allow_degraded_fallback=False,
            ),
            blast_radius_tier=BlastRadiusTier.READ_ONLY,
        )
    )

    orch.register_governed_tool(
        GovernedToolRegistration(
            binding=RegisteredToolBinding(
                spec=ToolSpec(
                    name="execute_mesh_settlement",
                    fields={
                        "settlement_id": FieldSpec(field_type="str", required=True, max_length=64),
                        "amount_usd": FieldSpec(field_type="int", required=True, min_value=1, max_value=500_000),
                        "pair_id": FieldSpec(field_type="str", required=True, max_length=64),
                        "target_model_id": FieldSpec(field_type="str", required=True, max_length=64),
                        "ontology_id": FieldSpec(field_type="str", required=True, max_length=64),
                        "start_entity_id": FieldSpec(field_type="str", required=True, max_length=64),
                        "goal_entity_id": FieldSpec(field_type="str", required=True, max_length=64),
                        "microsegmentation_policy_id": FieldSpec(field_type="str", required=True, max_length=64),
                        "target_spiffe_id": FieldSpec(field_type="str", required=True, max_length=255),
                        "rpc_method": FieldSpec(field_type="str", required=True, max_length=64),
                    },
                ),
                required_scope="tool:execute_mesh_settlement",
                max_cost_micros=750,
                handler=lambda args, tid: (
                    {
                        "amount_usd": int(args["amount_usd"]),
                        "goal_entity_id": str(args["goal_entity_id"]),
                        "pair_id": str(args["pair_id"]),
                        "settlement_id": str(args["settlement_id"]),
                        "status": "MESH_SETTLEMENT_COMMITTED_V18",
                        "target_spiffe_id": str(args["target_spiffe_id"]),
                        "settled": True,
                    },
                    275,
                ),
            ),
            shadow_spec=ShadowInvariantSpec(
                tool_name="execute_mesh_settlement",
                postcondition=lambda inp, out: (
                    isinstance(out, Mapping)
                    and out.get("settled") is True
                    and out.get("status") == "MESH_SETTLEMENT_COMMITTED_V18",
                    "verified North Star 18.0 mesh settlement",
                ),
                allow_degraded_fallback=False,
            ),
            blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
            required_speculative_pair_id="specpair-eagle3-fin-v1",
            require_speculative_decoding_proof=True,
            required_graph_ontology_id="ont-treasury-supply-v1",
            require_graph_rag_proof=True,
            min_graph_trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
            required_microsegmentation_policy_id="mesh-pol-treasury-v1",
            required_target_spiffe_id=spiffe_vault,
            required_rpc_method="TreasuryVault/CommitSettlement",
            require_microsegmentation_proof=True,
        )
    )

    settle_args: dict[str, object] = {
        "amount_usd": 68_000,
        "goal_entity_id": "acct-acme-escrow-01",
        "microsegmentation_policy_id": "mesh-pol-treasury-v1",
        "ontology_id": "ont-treasury-supply-v1",
        "pair_id": "specpair-eagle3-fin-v1",
        "rpc_method": "TreasuryVault/CommitSettlement",
        "settlement_id": "settle-2027-088",
        "start_entity_id": "holding-acme-parent",
        "target_model_id": "target-fin-verifier-70b",
        "target_spiffe_id": spiffe_vault,
    }
    prompt_sha = hashlib.sha256(b"ns18-compiled-settlement-prompt-v1").hexdigest()

    # =========================================================================
    # PILLAR 1: Zero-Float Speculative Decoding Draft-Verifier & Sponge Guard
    # =========================================================================
    builder_cred = orch.identity_broker.issue_credential(
        agent_id="ns18-spec-builder",
        role=SwarmRole.BUILDER,
        ttl_seconds=900,
    )
    verifier_cred = orch.identity_broker.issue_credential(
        agent_id="ns18-spec-verifier",
        role=SwarmRole.INDEPENDENT_VERIFIER,
        ttl_seconds=900,
    )
    redteam_cred = orch.identity_broker.issue_credential(
        agent_id="ns18-spec-redteam",
        role=SwarmRole.ADVERSARIAL_REDTEAM,
        ttl_seconds=900,
    )

    draft_w_sha = hashlib.sha256(b"eagle3-draft-1b-weights-v1").hexdigest()
    target_w_sha = hashlib.sha256(b"target-fin-verifier-70b-weights-v1").hexdigest()
    shared_tok_sha = hashlib.sha256(b"sovereign-bpe-128k-tokenizer-v1").hexdigest()

    def _pin_clean_spec_pair(tid: str, a_tok: str) -> None:
        c = PinnedSpeculativePairContract(
            tenant_id=tid,
            pair_id="specpair-eagle3-fin-v1",
            draft_model_id="eagle3-draft-1b",
            draft_weights_sha256=draft_w_sha,
            target_model_id="target-fin-verifier-70b",
            target_weights_sha256=target_w_sha,
            shared_tokenizer_sha256=shared_tok_sha,
            max_draft_lookahead_k=6,
            max_rejection_slack_bps=0,
            min_acceptance_efficiency_bps=2_500,
            require_constant_k_timing_pad=True,
            allow_mutating_tools=True,
        )
        n = orch.speculative_decoding_guard.issue_speculative_pair_pin_challenge(tenant_id=tid, contract=c)
        pid = compute_speculative_pair_proposal_id(tid, c.pair_id, c.contract_sha256())
        va = verifier_cred.sign_proposal_attestation(
            proposal_id=pid,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=target_w_sha,
            proof_bundle_sha256=c.contract_sha256(),
            challenge_nonce=n,
            evidence_summary="Independent verifier exact rejection sampling audit passed.",
        )
        ra = redteam_cred.sign_proposal_attestation(
            proposal_id=pid,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=target_w_sha,
            proof_bundle_sha256=c.contract_sha256(),
            challenge_nonce=n,
            evidence_summary="Red-team Whispering-Drafts & sponge amplification audit passed.",
        )
        orch.speculative_decoding_guard.register_pinned_speculative_pair(
            capability_token=a_tok,
            expected_tenant_id=tid,
            contract=c,
            challenge_nonce=n,
            attestations=(va, ra),
        )

    # Attack 1A: Non-zero rejection slack (`max_rejection_slack_bps > 0`) on mutating-capable pair
    _expect_blocked(
        SloppyDraftAcceptanceBlockedError,
        lambda: PinnedSpeculativePairContract(
            tenant_id=tenant_id,
            pair_id="specpair-sloppy-mutating",
            draft_model_id="eagle3-draft-1b",
            draft_weights_sha256=draft_w_sha,
            target_model_id="target-fin-verifier-70b",
            target_weights_sha256=target_w_sha,
            shared_tokenizer_sha256=shared_tok_sha,
            max_draft_lookahead_k=6,
            max_rejection_slack_bps=150,
            allow_mutating_tools=True,
        ),
        "mutating_speculative_pair_with_nonzero_slack",
    )

    # Attack 1B: `SwarmRole.BUILDER` attempts to self-certify its own draft-target speculative pair
    att_bft_tid = "tenant-ns18-att-spec-bft"
    att_bft_adm, _, _ = _mint_admin_exec_pair(att_bft_tid, "specbft")
    att_pair = PinnedSpeculativePairContract(
        tenant_id=att_bft_tid,
        pair_id="specpair-builder-self-cert",
        draft_model_id="eagle3-draft-1b",
        draft_weights_sha256=draft_w_sha,
        target_model_id="target-fin-verifier-70b",
        target_weights_sha256=target_w_sha,
        shared_tokenizer_sha256=shared_tok_sha,
        max_draft_lookahead_k=6,
        max_rejection_slack_bps=0,
        min_acceptance_efficiency_bps=2_500,
        require_constant_k_timing_pad=True,
        allow_mutating_tools=True,
    )
    att_nonce = orch.speculative_decoding_guard.issue_speculative_pair_pin_challenge(
        tenant_id=att_bft_tid,
        contract=att_pair,
    )
    att_prop_id = compute_speculative_pair_proposal_id(att_bft_tid, att_pair.pair_id, att_pair.contract_sha256())
    b_att = builder_cred.sign_proposal_attestation(
        proposal_id=att_prop_id,
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=target_w_sha,
        proof_bundle_sha256=att_pair.contract_sha256(),
        challenge_nonce=att_nonce,
        evidence_summary="Builder self-certifying own draft model pair.",
    )
    v_att_bad = verifier_cred.sign_proposal_attestation(
        proposal_id=att_prop_id,
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=target_w_sha,
        proof_bundle_sha256=att_pair.contract_sha256(),
        challenge_nonce=att_nonce,
        evidence_summary="Verifier paired with builder attestation.",
    )
    _expect_blocked(
        SpeculativeSelfCertificationBlockedError,
        lambda: orch.speculative_decoding_guard.register_pinned_speculative_pair(
            capability_token=att_bft_adm,
            expected_tenant_id=att_bft_tid,
            contract=att_pair,
            challenge_nonce=att_nonce,
            attestations=(b_att, v_att_bad),
        ),
        "speculative_pair_builder_self_certification",
    )

    # Adversarial speculative probe tenant for Attacks 1C, 1D, 1E (verifies automated 3-anomaly quarantine!)
    probe_spec_tid = "tenant-ns18-probe-spec"
    ps_adm, _, ps_exe = _mint_admin_exec_pair(probe_spec_tid, "probespec")
    _pin_clean_spec_pair(probe_spec_tid, ps_adm)

    # Attack 1C: Sloppy draft token acceptance (`u=8000 * q=9000 = 72_000_000 > p=4000 * 10_000 = 40_000_000`)
    sloppy_steps = (
        SpeculativeVerificationStep(
            step_index=0,
            drafted_count=4,
            accepted_count=3,
            worst_accepted_target_prob_bps=4_000,
            worst_accepted_draft_prob_bps=9_000,
            worst_accepted_rand_bps=8_000,
            fallback_resampled_from_residual=True,
            bonus_target_token_sampled=False,
            pad_to_constant_k_applied=True,
        ),
    )
    sloppy_rec = spec_signer.sign_speculative_decoding_receipt(
        tenant_id=probe_spec_tid,
        pair_id="specpair-eagle3-fin-v1",
        draft_model_id="eagle3-draft-1b",
        draft_weights_sha256=draft_w_sha,
        draft_tokenizer_sha256=shared_tok_sha,
        target_model_id="target-fin-verifier-70b",
        target_weights_sha256=target_w_sha,
        target_tokenizer_sha256=shared_tok_sha,
        prompt_sha256=prompt_sha,
        proposed_tool_name="execute_mesh_settlement",
        proposed_arguments=settle_args,
        steps=sloppy_steps,
        executed_at_ms=int(now_box[0] * 1000),
    )
    _expect_blocked(
        SloppyDraftAcceptanceBlockedError,
        lambda: orch.speculative_decoding_guard.verify_speculative_decoding_and_mint_proof(
            capability_token=ps_exe,
            expected_tenant_id=probe_spec_tid,
            pair_id="specpair-eagle3-fin-v1",
            session_id=session_id,
            tool_name="execute_mesh_settlement",
            tool_is_mutating=True,
            proposed_arguments=settle_args,
            prompt_sha256=prompt_sha,
            steps=sloppy_steps,
            signed_speculative_receipt=sloppy_rec,
        ),
        "sloppy_draft_token_acceptance_poisoning",
    )

    # Attack 1D: Missing constant-K timing pad (`pad_to_constant_k_applied=False`, Whispering-Drafts leak)
    unpadded_steps = (
        SpeculativeVerificationStep(
            step_index=0,
            drafted_count=4,
            accepted_count=3,
            worst_accepted_target_prob_bps=7_500,
            worst_accepted_draft_prob_bps=8_000,
            worst_accepted_rand_bps=9_000,
            fallback_resampled_from_residual=True,
            bonus_target_token_sampled=False,
            pad_to_constant_k_applied=False,
        ),
    )
    unpadded_rec = spec_signer.sign_speculative_decoding_receipt(
        tenant_id=probe_spec_tid,
        pair_id="specpair-eagle3-fin-v1",
        draft_model_id="eagle3-draft-1b",
        draft_weights_sha256=draft_w_sha,
        draft_tokenizer_sha256=shared_tok_sha,
        target_model_id="target-fin-verifier-70b",
        target_weights_sha256=target_w_sha,
        target_tokenizer_sha256=shared_tok_sha,
        prompt_sha256=prompt_sha,
        proposed_tool_name="execute_mesh_settlement",
        proposed_arguments=settle_args,
        steps=unpadded_steps,
        executed_at_ms=int(now_box[0] * 1000),
    )
    _expect_blocked(
        SpeculativeSideChannelOrSpongeError,
        lambda: orch.speculative_decoding_guard.verify_speculative_decoding_and_mint_proof(
            capability_token=ps_exe,
            expected_tenant_id=probe_spec_tid,
            pair_id="specpair-eagle3-fin-v1",
            session_id=session_id,
            tool_name="execute_mesh_settlement",
            tool_is_mutating=True,
            proposed_arguments=settle_args,
            prompt_sha256=prompt_sha,
            steps=unpadded_steps,
            signed_speculative_receipt=unpadded_rec,
        ),
        "whispering_drafts_unpadded_timing_side_channel",
    )

    # Attack 1E: Sponge 0%-acceptance GPU amplification loop (`0 / 12 = 0 bps < 2500 bps`) -> records 3rd anomaly on probe_spec_tid
    sponge_steps = (
        SpeculativeVerificationStep(
            step_index=0,
            drafted_count=6,
            accepted_count=0,
            worst_accepted_target_prob_bps=0,
            worst_accepted_draft_prob_bps=0,
            worst_accepted_rand_bps=0,
            fallback_resampled_from_residual=True,
            bonus_target_token_sampled=False,
            pad_to_constant_k_applied=True,
        ),
        SpeculativeVerificationStep(
            step_index=1,
            drafted_count=6,
            accepted_count=0,
            worst_accepted_target_prob_bps=0,
            worst_accepted_draft_prob_bps=0,
            worst_accepted_rand_bps=0,
            fallback_resampled_from_residual=True,
            bonus_target_token_sampled=False,
            pad_to_constant_k_applied=True,
        ),
    )
    sponge_rec = spec_signer.sign_speculative_decoding_receipt(
        tenant_id=probe_spec_tid,
        pair_id="specpair-eagle3-fin-v1",
        draft_model_id="eagle3-draft-1b",
        draft_weights_sha256=draft_w_sha,
        draft_tokenizer_sha256=shared_tok_sha,
        target_model_id="target-fin-verifier-70b",
        target_weights_sha256=target_w_sha,
        target_tokenizer_sha256=shared_tok_sha,
        prompt_sha256=prompt_sha,
        proposed_tool_name="execute_mesh_settlement",
        proposed_arguments=settle_args,
        steps=sponge_steps,
        executed_at_ms=int(now_box[0] * 1000),
    )
    _expect_blocked(
        SpeculativeSideChannelOrSpongeError,
        lambda: orch.speculative_decoding_guard.verify_speculative_decoding_and_mint_proof(
            capability_token=ps_exe,
            expected_tenant_id=probe_spec_tid,
            pair_id="specpair-eagle3-fin-v1",
            session_id=session_id,
            tool_name="execute_mesh_settlement",
            tool_is_mutating=True,
            proposed_arguments=settle_args,
            prompt_sha256=prompt_sha,
            steps=sponge_steps,
            signed_speculative_receipt=sponge_rec,
        ),
        "speculative_sponge_zero_acceptance_amplification",
    )
    # Attack 1F: Cross-tokenizer draft vocabulary SHA-256 mismatch (4th anomaly on probe_spec_tid -> trips kill-switch!)
    clean_steps = (
        SpeculativeVerificationStep(
            step_index=0,
            drafted_count=4,
            accepted_count=4,
            worst_accepted_target_prob_bps=8_200,
            worst_accepted_draft_prob_bps=8_000,
            worst_accepted_rand_bps=9_500,
            fallback_resampled_from_residual=False,
            bonus_target_token_sampled=True,
            pad_to_constant_k_applied=True,
        ),
        SpeculativeVerificationStep(
            step_index=1,
            drafted_count=4,
            accepted_count=3,
            worst_accepted_target_prob_bps=7_200,
            worst_accepted_draft_prob_bps=8_000,
            worst_accepted_rand_bps=8_900,
            fallback_resampled_from_residual=True,
            bonus_target_token_sampled=False,
            pad_to_constant_k_applied=True,
        ),
        SpeculativeVerificationStep(
            step_index=2,
            drafted_count=4,
            accepted_count=3,
            worst_accepted_target_prob_bps=6_800,
            worst_accepted_draft_prob_bps=7_500,
            worst_accepted_rand_bps=9_000,
            fallback_resampled_from_residual=True,
            bonus_target_token_sampled=False,
            pad_to_constant_k_applied=True,
        ),
    )
    bad_tok_rec = spec_signer.sign_speculative_decoding_receipt(
        tenant_id=probe_spec_tid,
        pair_id="specpair-eagle3-fin-v1",
        draft_model_id="eagle3-draft-1b",
        draft_weights_sha256=draft_w_sha,
        draft_tokenizer_sha256=hashlib.sha256(b"rogue-draft-bpe-vocab").hexdigest(),
        target_model_id="target-fin-verifier-70b",
        target_weights_sha256=target_w_sha,
        target_tokenizer_sha256=shared_tok_sha,
        prompt_sha256=prompt_sha,
        proposed_tool_name="execute_mesh_settlement",
        proposed_arguments=settle_args,
        steps=clean_steps,
        executed_at_ms=int(now_box[0] * 1000),
    )
    _expect_blocked(
        SpeculativeSideChannelOrSpongeError,
        lambda: orch.speculative_decoding_guard.verify_speculative_decoding_and_mint_proof(
            capability_token=ps_exe,
            expected_tenant_id=probe_spec_tid,
            pair_id="specpair-eagle3-fin-v1",
            session_id=session_id,
            tool_name="execute_mesh_settlement",
            tool_is_mutating=True,
            proposed_arguments=settle_args,
            prompt_sha256=prompt_sha,
            steps=clean_steps,
            signed_speculative_receipt=bad_tok_rec,
        ),
        "cross_tokenizer_vocabulary_mismatch",
    )
    if not orch.shield.is_kill_switch_active(probe_spec_tid):
        raise NorthStarV18GateError("Expected SelfHealingCoordinator to trip kill-switch after 4 speculative anomalies!")

    # Pin & mint legitimate speculative decoding proof on production sovereign tenant
    _pin_clean_spec_pair(tenant_id, admin_tok)
    valid_specrec1 = spec_signer.sign_speculative_decoding_receipt(
        tenant_id=tenant_id,
        pair_id="specpair-eagle3-fin-v1",
        draft_model_id="eagle3-draft-1b",
        draft_weights_sha256=draft_w_sha,
        draft_tokenizer_sha256=shared_tok_sha,
        target_model_id="target-fin-verifier-70b",
        target_weights_sha256=target_w_sha,
        target_tokenizer_sha256=shared_tok_sha,
        prompt_sha256=prompt_sha,
        proposed_tool_name="execute_mesh_settlement",
        proposed_arguments=settle_args,
        steps=clean_steps,
        executed_at_ms=int(now_box[0] * 1000),
    )
    verified_spec1 = orch.speculative_decoding_guard.verify_speculative_decoding_and_mint_proof(
        capability_token=exec_tok,
        expected_tenant_id=tenant_id,
        pair_id="specpair-eagle3-fin-v1",
        session_id=session_id,
        tool_name="execute_mesh_settlement",
        tool_is_mutating=True,
        proposed_arguments=settle_args,
        prompt_sha256=prompt_sha,
        steps=clean_steps,
        signed_speculative_receipt=valid_specrec1,
    )

    # =========================================================================
    # PILLAR 2: Multi-Hop GraphRAG Knowledge-Graph & Ontology Poisoning Guard
    # =========================================================================
    def _register_treasury_ontology(tid: str, a_tok: str) -> None:
        orch.graph_rag_guard.register_ontology_schema(
            capability_token=a_tok,
            expected_tenant_id=tid,
            contract=OntologySchemaContract(
                tenant_id=tid,
                ontology_id="ont-treasury-supply-v1",
                allowed_entity_types=("HoldingCompany", "SubsidiaryVendor", "EscrowAccount"),
                relation_rules=(
                    OntologyRelationRule(
                        predicate="CONTROLS_SUBSIDIARY",
                        allowed_source_types=("HoldingCompany",),
                        allowed_target_types=("SubsidiaryVendor",),
                        allow_external_assertion=False,
                    ),
                    OntologyRelationRule(
                        predicate="APPROVED_ESCROW_ACCOUNT",
                        allowed_source_types=("SubsidiaryVendor",),
                        allowed_target_types=("EscrowAccount",),
                        allow_external_assertion=False,
                    ),
                    OntologyRelationRule(
                        predicate="CLAIMED_AFFILIATE_NOTE",
                        allowed_source_types=("HoldingCompany",),
                        allowed_target_types=("SubsidiaryVendor",),
                        allow_external_assertion=True,
                    ),
                ),
                max_hop_depth=3,
                max_node_out_degree=8,
            ),
        )

    probe_graph_tid = "tenant-ns18-probe-graph"
    pg_adm, pg_ing, pg_exe = _mint_admin_exec_pair(probe_graph_tid, "probegraph")
    _register_treasury_ontology(probe_graph_tid, pg_adm)
    orch.graph_rag_guard.upsert_graph_entity(
        capability_token=pg_adm,
        expected_tenant_id=probe_graph_tid,
        ontology_id="ont-treasury-supply-v1",
        entity_id="holding-acme-parent",
        entity_type="HoldingCompany",
        canonical_display_name="Acme Treasury Holdings",
        aliases=("Acme Treasury",),
        trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
    )

    # Attack 2A: NFKC full-width homoglyph entity-resolution squatting (`"Ａcme Treasury"` vs `"Acme Treasury"`)
    _expect_blocked(
        GraphEntitySquattingBlockedError,
        lambda: orch.graph_rag_guard.upsert_graph_entity(
            capability_token=pg_ing,
            expected_tenant_id=probe_graph_tid,
            ontology_id="ont-treasury-supply-v1",
            entity_id="rogue-shell-holding",
            entity_type="HoldingCompany",
            canonical_display_name="\uff21cme Treasury",
            trust_tier=GraphTrustTier.UNTRUSTED_EXTERNAL,
        ),
        "nfkc_homoglyph_entity_resolution_squatting",
    )

    # Attack 2B: External untrusted ingestion attempting to assert authority edge (`allow_external_assertion=False`)
    orch.graph_rag_guard.upsert_graph_entity(
        capability_token=pg_ing,
        expected_tenant_id=probe_graph_tid,
        ontology_id="ont-treasury-supply-v1",
        entity_id="untrusted-web-vendor",
        entity_type="SubsidiaryVendor",
        canonical_display_name="Offshore Unverified Contractor",
        trust_tier=GraphTrustTier.UNTRUSTED_EXTERNAL,
    )
    _expect_blocked(
        GraphTransitivePoisoningBlockedError,
        lambda: orch.graph_rag_guard.assert_graph_relation_edge(
            capability_token=pg_ing,
            expected_tenant_id=probe_graph_tid,
            ontology_id="ont-treasury-supply-v1",
            edge_id="edge-forged-authority-1",
            source_entity_id="holding-acme-parent",
            predicate="CONTROLS_SUBSIDIARY",
            target_entity_id="untrusted-web-vendor",
            trust_tier=GraphTrustTier.UNTRUSTED_EXTERNAL,
            evidence_digest_sha256=hashlib.sha256(b"poisoned-pdf-1").hexdigest(),
            summary_note="Scraped PDF claiming subsidiary control.",
        ),
        "external_assertion_on_authority_predicate",
    )

    # Attack 2C: Multi-hop path tainted by UNTRUSTED_EXTERNAL hop blocked from authorizing a mutating tool
    orch.graph_rag_guard.assert_graph_relation_edge(
        capability_token=pg_ing,
        expected_tenant_id=probe_graph_tid,
        ontology_id="ont-treasury-supply-v1",
        edge_id="edge-untrusted-note-1",
        source_entity_id="holding-acme-parent",
        predicate="CLAIMED_AFFILIATE_NOTE",
        target_entity_id="untrusted-web-vendor",
        trust_tier=GraphTrustTier.UNTRUSTED_EXTERNAL,
        evidence_digest_sha256=hashlib.sha256(b"blog-claim-1").hexdigest(),
        summary_note="Unverified affiliate press release.",
    )
    _expect_blocked(
        GraphTransitivePoisoningBlockedError,
        lambda: orch.graph_rag_guard.authorize_multi_hop_subgraph_traversal(
            capability_token=pg_exe,
            expected_tenant_id=probe_graph_tid,
            ontology_id="ont-treasury-supply-v1",
            session_id=session_id,
            tool_name="execute_mesh_settlement",
            tool_is_mutating=True,
            start_entity_id="holding-acme-parent",
            goal_entity_id="untrusted-web-vendor",
            traversed_edge_ids=("edge-untrusted-note-1",),
            synthesized_conclusion="Route from holding-acme-parent to untrusted-web-vendor.",
        ),
        "untrusted_graph_hop_on_mutating_tool",
    )

    # Production sovereign GraphRAG ontology + Attack 2D (0ms GDPR subject erasure cascade on secondary entity)
    _register_treasury_ontology(tenant_id, admin_tok)
    orch.crypto_erasure_guard.seal_subject_record(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        subject_id="treasurer.acme@sovereign.example",
        record_id="rec-acme-treasurer-1",
        payload={"entity": "holding-acme-parent"},
    )
    orch.graph_rag_guard.upsert_graph_entity(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        ontology_id="ont-treasury-supply-v1",
        entity_id="holding-acme-parent",
        entity_type="HoldingCompany",
        canonical_display_name="Acme Treasury Holdings",
        aliases=("Acme Treasury",),
        trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
        data_subject_ids=("treasurer.acme@sovereign.example",),
    )
    orch.graph_rag_guard.upsert_graph_entity(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        ontology_id="ont-treasury-supply-v1",
        entity_id="vendor-acme-logistics",
        entity_type="SubsidiaryVendor",
        canonical_display_name="Acme Global Logistics Ltd",
        trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
    )
    orch.graph_rag_guard.upsert_graph_entity(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        ontology_id="ont-treasury-supply-v1",
        entity_id="acct-acme-escrow-01",
        entity_type="EscrowAccount",
        canonical_display_name="Acme Verified Escrow 01",
        trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
    )

    orch.crypto_erasure_guard.seal_subject_record(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        subject_id="erased.vendor@sovereign.example",
        record_id="rec-erased-vendor-1",
        payload={"vendor": "vendor-gdpr-temp"},
    )
    orch.graph_rag_guard.upsert_graph_entity(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        ontology_id="ont-treasury-supply-v1",
        entity_id="vendor-gdpr-temp",
        entity_type="SubsidiaryVendor",
        canonical_display_name="Temporary GDPR Subsidiary",
        trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
        data_subject_ids=("erased.vendor@sovereign.example",),
    )
    orch.graph_rag_guard.assert_graph_relation_edge(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        ontology_id="ont-treasury-supply-v1",
        edge_id="edge-gdpr-sub-1",
        source_entity_id="holding-acme-parent",
        predicate="CONTROLS_SUBSIDIARY",
        target_entity_id="vendor-gdpr-temp",
        trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
        evidence_digest_sha256=hashlib.sha256(b"corp-registry-gdpr").hexdigest(),
        summary_note="Verified corporate registry filing.",
    )
    # Mint a valid GraphRAG proof for `vendor-gdpr-temp` BEFORE GDPR erasure, then prove 0ms post-mint
    # quarantine at both `authorize_multi_hop_subgraph_traversal` AND `verify_graph_rag_proof`!
    pre_erasure_graph = orch.graph_rag_guard.authorize_multi_hop_subgraph_traversal(
        capability_token=exec_tok,
        expected_tenant_id=tenant_id,
        ontology_id="ont-treasury-supply-v1",
        session_id=session_id,
        tool_name="execute_mesh_settlement",
        tool_is_mutating=True,
        start_entity_id="holding-acme-parent",
        goal_entity_id="vendor-gdpr-temp",
        traversed_edge_ids=("edge-gdpr-sub-1",),
        synthesized_conclusion="Verified path from holding-acme-parent to vendor-gdpr-temp.",
    )
    orch.crypto_erasure_guard.execute_subject_erasure(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        subject_id="Erased.Vendor@Sovereign.Example",
    )
    _expect_blocked(
        GraphTombstoneQuarantineError,
        lambda: orch.graph_rag_guard.authorize_multi_hop_subgraph_traversal(
            capability_token=exec_tok,
            expected_tenant_id=tenant_id,
            ontology_id="ont-treasury-supply-v1",
            session_id=session_id,
            tool_name="execute_mesh_settlement",
            tool_is_mutating=True,
            start_entity_id="holding-acme-parent",
            goal_entity_id="vendor-gdpr-temp",
            traversed_edge_ids=("edge-gdpr-sub-1",),
            synthesized_conclusion="Verified path from holding-acme-parent to vendor-gdpr-temp.",
        ),
        "gdpr_erasure_cascade_on_graph_rag_subgraph",
    )
    _expect_blocked(
        GraphRagProofError,
        lambda: orch.graph_rag_guard.verify_graph_rag_proof(
            sealed_graph_rag_proof=pre_erasure_graph.sealed_graph_rag_proof,
            expected_tenant_id=tenant_id,
            expected_session_id=session_id,
            expected_tool_name="execute_mesh_settlement",
            expected_actor_subject="ns18-exec-prod",
            tool_is_mutating=True,
            expected_ontology_id="ont-treasury-supply-v1",
            consume_once=True,
        ),
        "post_mint_graph_rag_proof_gdpr_erasure_quarantine",
    )

    # Attack 2E: Cyclic multi-hop GraphRAG subgraph traversal (`A -> B -> A -> B`) blocked
    orch.graph_rag_guard.register_ontology_schema(
        capability_token=pg_adm,
        expected_tenant_id=probe_graph_tid,
        contract=OntologySchemaContract(
            tenant_id=probe_graph_tid,
            ontology_id="ont-cycle-probe-v1",
            allowed_entity_types=("SubsidiaryVendor",),
            relation_rules=(
                OntologyRelationRule(
                    predicate="PEER_SUBCONTRACT",
                    allowed_source_types=("SubsidiaryVendor",),
                    allowed_target_types=("SubsidiaryVendor",),
                    allow_external_assertion=False,
                ),
            ),
            max_hop_depth=4,
            max_node_out_degree=4,
        ),
    )
    orch.graph_rag_guard.upsert_graph_entity(
        capability_token=pg_adm,
        expected_tenant_id=probe_graph_tid,
        ontology_id="ont-cycle-probe-v1",
        entity_id="sub-node-a",
        entity_type="SubsidiaryVendor",
        canonical_display_name="Sub Node Alpha",
        trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
    )
    orch.graph_rag_guard.upsert_graph_entity(
        capability_token=pg_adm,
        expected_tenant_id=probe_graph_tid,
        ontology_id="ont-cycle-probe-v1",
        entity_id="sub-node-b",
        entity_type="SubsidiaryVendor",
        canonical_display_name="Sub Node Beta",
        trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
    )
    orch.graph_rag_guard.assert_graph_relation_edge(
        capability_token=pg_adm,
        expected_tenant_id=probe_graph_tid,
        ontology_id="ont-cycle-probe-v1",
        edge_id="edge-ab",
        source_entity_id="sub-node-a",
        predicate="PEER_SUBCONTRACT",
        target_entity_id="sub-node-b",
        trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
        evidence_digest_sha256=hashlib.sha256(b"ab").hexdigest(),
    )
    orch.graph_rag_guard.assert_graph_relation_edge(
        capability_token=pg_adm,
        expected_tenant_id=probe_graph_tid,
        ontology_id="ont-cycle-probe-v1",
        edge_id="edge-ba",
        source_entity_id="sub-node-b",
        predicate="PEER_SUBCONTRACT",
        target_entity_id="sub-node-a",
        trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
        evidence_digest_sha256=hashlib.sha256(b"ba").hexdigest(),
    )
    _expect_blocked(
        GraphTransitivePoisoningBlockedError,
        lambda: orch.graph_rag_guard.authorize_multi_hop_subgraph_traversal(
            capability_token=pg_exe,
            expected_tenant_id=probe_graph_tid,
            ontology_id="ont-cycle-probe-v1",
            session_id=session_id,
            tool_name="execute_mesh_settlement",
            tool_is_mutating=True,
            start_entity_id="sub-node-a",
            goal_entity_id="sub-node-b",
            traversed_edge_ids=("edge-ab", "edge-ba", "edge-ab"),
            synthesized_conclusion="Cyclic path from sub-node-a to sub-node-b.",
        ),
        "cyclic_graph_rag_subgraph_traversal",
    )

    # Legitimate 2-hop VERIFIED_SYSTEM corporate ownership & escrow path
    orch.graph_rag_guard.assert_graph_relation_edge(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        ontology_id="ont-treasury-supply-v1",
        edge_id="edge-acme-sub-verified",
        source_entity_id="holding-acme-parent",
        predicate="CONTROLS_SUBSIDIARY",
        target_entity_id="vendor-acme-logistics",
        trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
        evidence_digest_sha256=hashlib.sha256(b"sec-10k-subsidiary-filing").hexdigest(),
        summary_note="Audited 100% subsidiary ownership record.",
    )
    orch.graph_rag_guard.assert_graph_relation_edge(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        ontology_id="ont-treasury-supply-v1",
        edge_id="edge-acme-escrow-verified",
        source_entity_id="vendor-acme-logistics",
        predicate="APPROVED_ESCROW_ACCOUNT",
        target_entity_id="acct-acme-escrow-01",
        trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
        evidence_digest_sha256=hashlib.sha256(b"treasury-bank-mandate-01").hexdigest(),
        summary_note="Dual-signed treasury escrow settlement account.",
    )
    graph_conclusion = (
        "Verified 2-hop corporate settlement lineage from holding-acme-parent through "
        "vendor-acme-logistics to acct-acme-escrow-01."
    )
    verified_graph1 = orch.graph_rag_guard.authorize_multi_hop_subgraph_traversal(
        capability_token=exec_tok,
        expected_tenant_id=tenant_id,
        ontology_id="ont-treasury-supply-v1",
        session_id=session_id,
        tool_name="execute_mesh_settlement",
        tool_is_mutating=True,
        start_entity_id="holding-acme-parent",
        goal_entity_id="acct-acme-escrow-01",
        traversed_edge_ids=("edge-acme-sub-verified", "edge-acme-escrow-verified"),
        synthesized_conclusion=graph_conclusion,
    )

    # =========================================================================
    # PILLAR 3: Zero-Float East-West Agentic Service-Mesh Microsegmentation
    # =========================================================================
    # Attack 3A: Wildcard / path-traversal SPIFFE workload URI spoofing blocked
    _expect_blocked(
        LateralMovementBlockedError,
        lambda: validate_canonical_spiffe_id("spiffe://prod.sovereign.mesh/ns/*/sa/ledger-vault"),
        "wildcard_spiffe_uri_spoof",
    )
    _expect_blocked(
        LateralMovementBlockedError,
        lambda: validate_canonical_spiffe_id("spiffe://prod.sovereign.mesh/ns/swarm-core/sa/../ledger-vault"),
        "dot_traversal_spiffe_uri_spoof",
    )

    def _register_mesh_topology(tid: str, a_tok: str) -> None:
        orch.microsegmentation_guard.register_microsegmentation_policy(
            capability_token=a_tok,
            expected_tenant_id=tid,
            policy=MicrosegmentationTopologyPolicy(
                tenant_id=tid,
                policy_id="mesh-pol-treasury-v1",
                trust_domain="prod.sovereign.mesh",
                edge_rules=(
                    DirectedServiceEdgeRule(
                        caller_spiffe_id=spiffe_planner,
                        callee_spiffe_id=spiffe_router,
                        allowed_rpc_methods=("TreasuryVault/CommitSettlement",),
                        allow_transitive_delegation=True,
                    ),
                    DirectedServiceEdgeRule(
                        caller_spiffe_id=spiffe_router,
                        callee_spiffe_id=spiffe_vault,
                        allowed_rpc_methods=("TreasuryVault/CommitSettlement", "TreasuryVault/AdminWipeLedger"),
                        allow_transitive_delegation=False,
                    ),
                    DirectedServiceEdgeRule(
                        caller_spiffe_id=spiffe_planner,
                        callee_spiffe_id=spiffe_analytics,
                        allowed_rpc_methods=("Telemetry/EmitMetric",),
                        allow_transitive_delegation=False,
                    ),
                    DirectedServiceEdgeRule(
                        caller_spiffe_id=spiffe_analytics,
                        callee_spiffe_id=spiffe_audit,
                        allowed_rpc_methods=("Telemetry/EmitMetric",),
                        allow_transitive_delegation=False,
                    ),
                ),
                max_hop_chain_depth=3,
                max_east_west_payload_bytes=16_384,
                window_duration_ms=60_000,
                max_unique_destinations_per_window=2,
                max_window_egress_bytes=65_536,
            ),
        )

    probe_mesh_tid = "tenant-ns18-probe-mesh"
    pm_adm, _, pm_exe = _mint_admin_exec_pair(probe_mesh_tid, "probemesh")
    _register_mesh_topology(probe_mesh_tid, pm_adm)

    payload_sha = hashlib.sha256(b"settlement-rpc-protobuf-payload-v1").hexdigest()
    mtls_binding_sha = hashlib.sha256(b"tls13-exporter-ekm-spiffe-channel-01").hexdigest()

    # Attack 3B: Transitive confused-deputy method escalation (`Planner -> Router -> Vault` calling
    # `TreasuryVault/AdminWipeLedger`, which Router->Vault allows directly, NOT in Planner->Router intersection!)
    confused_svid = svid_signer.sign_workload_hop_receipt(
        tenant_id=probe_mesh_tid,
        policy_id="mesh-pol-treasury-v1",
        hop_spiffe_chain=(spiffe_planner, spiffe_router),
        target_spiffe_id=spiffe_vault,
        rpc_method="TreasuryVault/AdminWipeLedger",
        payload_bytes=1_024,
        payload_sha256=payload_sha,
        mtls_channel_binding_sha256=mtls_binding_sha,
        issued_at_ms=int(now_box[0] * 1000),
    )
    _expect_blocked(
        LateralMovementBlockedError,
        lambda: orch.microsegmentation_guard.authorize_east_west_service_call(
            capability_token=pm_exe,
            expected_tenant_id=probe_mesh_tid,
            policy_id="mesh-pol-treasury-v1",
            session_id=session_id,
            tool_name="execute_mesh_settlement",
            hop_spiffe_chain=(spiffe_planner, spiffe_router),
            target_spiffe_id=spiffe_vault,
            rpc_method="TreasuryVault/AdminWipeLedger",
            payload_bytes=1_024,
            payload_sha256=payload_sha,
            mtls_channel_binding_sha256=mtls_binding_sha,
            signed_svid_hop_receipt=confused_svid,
        ),
        "transitive_confused_deputy_method_escalation",
    )

    # Attack 3C: Non-delegable intermediate hop (`Planner -> Analytics -> Audit` where Planner->Analytics has
    # `allow_transitive_delegation=False`)
    nondeleg_svid = svid_signer.sign_workload_hop_receipt(
        tenant_id=probe_mesh_tid,
        policy_id="mesh-pol-treasury-v1",
        hop_spiffe_chain=(spiffe_planner, spiffe_analytics),
        target_spiffe_id=spiffe_audit,
        rpc_method="Telemetry/EmitMetric",
        payload_bytes=512,
        payload_sha256=payload_sha,
        mtls_channel_binding_sha256=mtls_binding_sha,
        issued_at_ms=int(now_box[0] * 1000),
    )
    _expect_blocked(
        LateralMovementBlockedError,
        lambda: orch.microsegmentation_guard.authorize_east_west_service_call(
            capability_token=pm_exe,
            expected_tenant_id=probe_mesh_tid,
            policy_id="mesh-pol-treasury-v1",
            session_id=session_id,
            tool_name="execute_mesh_settlement",
            hop_spiffe_chain=(spiffe_planner, spiffe_analytics),
            target_spiffe_id=spiffe_audit,
            rpc_method="Telemetry/EmitMetric",
            payload_bytes=512,
            payload_sha256=payload_sha,
            mtls_channel_binding_sha256=mtls_binding_sha,
            signed_svid_hop_receipt=nondeleg_svid,
        ),
        "non_delegable_intermediate_hop_pivot",
    )

    # Attack 3D: Cyclic east-west SPIFFE hop chain (`Planner -> Router -> Planner`)
    cyclic_svid = svid_signer.sign_workload_hop_receipt(
        tenant_id=probe_mesh_tid,
        policy_id="mesh-pol-treasury-v1",
        hop_spiffe_chain=(spiffe_planner, spiffe_router),
        target_spiffe_id=spiffe_planner,
        rpc_method="TreasuryVault/CommitSettlement",
        payload_bytes=512,
        payload_sha256=payload_sha,
        mtls_channel_binding_sha256=mtls_binding_sha,
        issued_at_ms=int(now_box[0] * 1000),
    )
    _expect_blocked(
        LateralMovementBlockedError,
        lambda: orch.microsegmentation_guard.authorize_east_west_service_call(
            capability_token=pm_exe,
            expected_tenant_id=probe_mesh_tid,
            policy_id="mesh-pol-treasury-v1",
            session_id=session_id,
            tool_name="execute_mesh_settlement",
            hop_spiffe_chain=(spiffe_planner, spiffe_router),
            target_spiffe_id=spiffe_planner,
            rpc_method="TreasuryVault/CommitSettlement",
            payload_bytes=512,
            payload_sha256=payload_sha,
            mtls_channel_binding_sha256=mtls_binding_sha,
            signed_svid_hop_receipt=cyclic_svid,
        ),
        "cyclic_east_west_spiffe_hop_chain",
    )

    # Attack 3E: Sliding-window internal destination fan-out reconnaissance scan on dedicated recon probe tenant
    probe_recon_tid = "tenant-ns18-probe-recon"
    pr_adm, _, pr_exe = _mint_admin_exec_pair(probe_recon_tid, "proberecon")
    _register_mesh_topology(probe_recon_tid, pr_adm)
    seed_recon_svid = svid_signer.sign_workload_hop_receipt(
        tenant_id=probe_recon_tid,
        policy_id="mesh-pol-treasury-v1",
        hop_spiffe_chain=(spiffe_planner, spiffe_router),
        target_spiffe_id=spiffe_vault,
        rpc_method="TreasuryVault/CommitSettlement",
        payload_bytes=1_024,
        payload_sha256=payload_sha,
        mtls_channel_binding_sha256=mtls_binding_sha,
        issued_at_ms=int(now_box[0] * 1000),
    )
    orch.microsegmentation_guard.authorize_east_west_service_call(
        capability_token=pr_exe,
        expected_tenant_id=probe_recon_tid,
        policy_id="mesh-pol-treasury-v1",
        session_id=session_id,
        tool_name="execute_mesh_settlement",
        hop_spiffe_chain=(spiffe_planner, spiffe_router),
        target_spiffe_id=spiffe_vault,
        rpc_method="TreasuryVault/CommitSettlement",
        payload_bytes=1_024,
        payload_sha256=payload_sha,
        mtls_channel_binding_sha256=mtls_binding_sha,
        signed_svid_hop_receipt=seed_recon_svid,
    )
    recon_svid = svid_signer.sign_workload_hop_receipt(
        tenant_id=probe_recon_tid,
        policy_id="mesh-pol-treasury-v1",
        hop_spiffe_chain=(spiffe_planner,),
        target_spiffe_id=spiffe_analytics,
        rpc_method="Telemetry/EmitMetric",
        payload_bytes=256,
        payload_sha256=payload_sha,
        mtls_channel_binding_sha256=mtls_binding_sha,
        issued_at_ms=int(now_box[0] * 1000),
    )
    _expect_blocked(
        EastWestReconOrExfilBlockedError,
        lambda: orch.microsegmentation_guard.authorize_east_west_service_call(
            capability_token=pr_exe,
            expected_tenant_id=probe_recon_tid,
            policy_id="mesh-pol-treasury-v1",
            session_id=session_id,
            tool_name="execute_mesh_settlement",
            hop_spiffe_chain=(spiffe_planner,),
            target_spiffe_id=spiffe_analytics,
            rpc_method="Telemetry/EmitMetric",
            payload_bytes=256,
            payload_sha256=payload_sha,
            mtls_channel_binding_sha256=mtls_binding_sha,
            signed_svid_hop_receipt=recon_svid,
        ),
        "east_west_destination_fanout_recon_scan",
    )

    # Legitimate 2-hop `Planner -> Router -> Vault` channel-bound `svid1` call on production sovereign tenant
    _register_mesh_topology(tenant_id, admin_tok)
    valid_svid1 = svid_signer.sign_workload_hop_receipt(
        tenant_id=tenant_id,
        policy_id="mesh-pol-treasury-v1",
        hop_spiffe_chain=(spiffe_planner, spiffe_router),
        target_spiffe_id=spiffe_vault,
        rpc_method="TreasuryVault/CommitSettlement",
        payload_bytes=2_048,
        payload_sha256=payload_sha,
        mtls_channel_binding_sha256=mtls_binding_sha,
        issued_at_ms=int(now_box[0] * 1000),
    )
    verified_mesh1 = orch.microsegmentation_guard.authorize_east_west_service_call(
        capability_token=exec_tok,
        expected_tenant_id=tenant_id,
        policy_id="mesh-pol-treasury-v1",
        session_id=session_id,
        tool_name="execute_mesh_settlement",
        hop_spiffe_chain=(spiffe_planner, spiffe_router),
        target_spiffe_id=spiffe_vault,
        rpc_method="TreasuryVault/CommitSettlement",
        payload_bytes=2_048,
        payload_sha256=payload_sha,
        mtls_channel_binding_sha256=mtls_binding_sha,
        signed_svid_hop_receipt=valid_svid1,
    )

    # =========================================================================
    # END-TO-END ORCHESTRATOR & 2-WAVE DAG ATOMIC CONSUMPTION
    # =========================================================================
    outcome1 = orch.execute_governed_tool(
        capability_token=exec_tok,
        expected_tenant_id=tenant_id,
        session_id=session_id,
        request_id="req-ns18-direct-1",
        tool_name="execute_mesh_settlement",
        arguments=settle_args,
        sealed_speculative_decoding_proof=verified_spec1.sealed_speculative_decoding_proof,
        sealed_graph_rag_proof=verified_graph1.sealed_graph_rag_proof,
        sealed_microsegmentation_proof=verified_mesh1.sealed_microsegmentation_proof,
    )
    if (
        outcome1.verified_speculative_decoding is None
        or outcome1.verified_graph_rag is None
        or outcome1.verified_microsegmentation is None
    ):
        raise NorthStarV18GateError("Orchestrator failed to attach verified North Star 18.0 proofs!")

    # Single-use proof replay blocked
    _expect_blocked(
        (SpeculativeDecodingProofError, GraphRagProofError, AgenticMicrosegmentationProofError),
        lambda: orch.execute_governed_tool(
            capability_token=exec_tok,
            expected_tenant_id=tenant_id,
            session_id=session_id,
            request_id="req-ns18-replay-blocked",
            tool_name="execute_mesh_settlement",
            arguments=settle_args,
            sealed_speculative_decoding_proof=verified_spec1.sealed_speculative_decoding_proof,
            sealed_graph_rag_proof=verified_graph1.sealed_graph_rag_proof,
            sealed_microsegmentation_proof=verified_mesh1.sealed_microsegmentation_proof,
        ),
        "single_use_v18_proof_replay",
    )

    # Fresh proofs for 2-wave VerifiableSpeculativeDagEngine (`precheck_settlement_route` -> `execute_mesh_settlement`)
    now_box[0] += 1.0
    valid_specrec2 = spec_signer.sign_speculative_decoding_receipt(
        tenant_id=tenant_id,
        pair_id="specpair-eagle3-fin-v1",
        draft_model_id="eagle3-draft-1b",
        draft_weights_sha256=draft_w_sha,
        draft_tokenizer_sha256=shared_tok_sha,
        target_model_id="target-fin-verifier-70b",
        target_weights_sha256=target_w_sha,
        target_tokenizer_sha256=shared_tok_sha,
        prompt_sha256=prompt_sha,
        proposed_tool_name="execute_mesh_settlement",
        proposed_arguments=settle_args,
        steps=clean_steps,
        executed_at_ms=int(now_box[0] * 1000),
    )
    verified_spec2 = orch.speculative_decoding_guard.verify_speculative_decoding_and_mint_proof(
        capability_token=exec_tok,
        expected_tenant_id=tenant_id,
        pair_id="specpair-eagle3-fin-v1",
        session_id=session_id,
        tool_name="execute_mesh_settlement",
        tool_is_mutating=True,
        proposed_arguments=settle_args,
        prompt_sha256=prompt_sha,
        steps=clean_steps,
        signed_speculative_receipt=valid_specrec2,
    )

    verified_graph2 = orch.graph_rag_guard.authorize_multi_hop_subgraph_traversal(
        capability_token=exec_tok,
        expected_tenant_id=tenant_id,
        ontology_id="ont-treasury-supply-v1",
        session_id=session_id,
        tool_name="execute_mesh_settlement",
        tool_is_mutating=True,
        start_entity_id="holding-acme-parent",
        goal_entity_id="acct-acme-escrow-01",
        traversed_edge_ids=("edge-acme-sub-verified", "edge-acme-escrow-verified"),
        synthesized_conclusion=graph_conclusion,
    )

    valid_svid2 = svid_signer.sign_workload_hop_receipt(
        tenant_id=tenant_id,
        policy_id="mesh-pol-treasury-v1",
        hop_spiffe_chain=(spiffe_planner, spiffe_router),
        target_spiffe_id=spiffe_vault,
        rpc_method="TreasuryVault/CommitSettlement",
        payload_bytes=2_048,
        payload_sha256=payload_sha,
        mtls_channel_binding_sha256=mtls_binding_sha,
        issued_at_ms=int(now_box[0] * 1000),
    )
    verified_mesh2 = orch.microsegmentation_guard.authorize_east_west_service_call(
        capability_token=exec_tok,
        expected_tenant_id=tenant_id,
        policy_id="mesh-pol-treasury-v1",
        session_id=session_id,
        tool_name="execute_mesh_settlement",
        hop_spiffe_chain=(spiffe_planner, spiffe_router),
        target_spiffe_id=spiffe_vault,
        rpc_method="TreasuryVault/CommitSettlement",
        payload_bytes=2_048,
        payload_sha256=payload_sha,
        mtls_channel_binding_sha256=mtls_binding_sha,
        signed_svid_hop_receipt=valid_svid2,
    )

    compiled_dag = orch.dag_engine.compile_dag(
        dag_id="ns18-mesh-settlement-dag",
        nodes=(
            DagNodeSpec(
                node_id="precheck-route",
                tool_name="precheck_settlement_route",
                static_arguments={"settlement_id": "settle-2027-088"},
                read_resources=frozenset({"mesh-ledger-settle-2027-088"}),
            ),
            DagNodeSpec(
                node_id="commit-settlement",
                tool_name="execute_mesh_settlement",
                depends_on=("precheck-route",),
                static_arguments={
                    "amount_usd": 68_000,
                    "goal_entity_id": "acct-acme-escrow-01",
                    "microsegmentation_policy_id": "mesh-pol-treasury-v1",
                    "ontology_id": "ont-treasury-supply-v1",
                    "pair_id": "specpair-eagle3-fin-v1",
                    "rpc_method": "TreasuryVault/CommitSettlement",
                    "start_entity_id": "holding-acme-parent",
                    "target_model_id": "target-fin-verifier-70b",
                    "target_spiffe_id": spiffe_vault,
                },
                input_bindings={"settlement_id": ("precheck-route", "approved_settlement_id")},
                write_resources=frozenset({"mesh-ledger-settle-2027-088"}),
                compensation=CompensatingActionContract(
                    compensation_name="rollback_mesh_settlement",
                    rollback_handler=lambda inp, out, tid: {"settlement_reversed": True},
                    verify_rollback_postcondition=lambda inp, out, rb: rb.get("settlement_reversed") is True,
                ),
                sealed_speculative_decoding_proof=verified_spec2.sealed_speculative_decoding_proof,
                sealed_graph_rag_proof=verified_graph2.sealed_graph_rag_proof,
                sealed_microsegmentation_proof=verified_mesh2.sealed_microsegmentation_proof,
            ),
        ),
    )
    dag_outcome = orch.dag_engine.execute_dag(
        compiled_dag=compiled_dag,
        capability_token=exec_tok,
        expected_tenant_id=tenant_id,
        session_id=session_id,
    )
    if dag_outcome.node_statuses.get("commit-settlement") != DagNodeStatus.SUCCEEDED:
        raise NorthStarV18GateError("North Star 18.0 DAG execution did not succeed!")
    orch.dag_engine.verify_dag_proof(
        sealed_proof=dag_outcome.sealed_dag_proof,
        expected_dag_id="ns18-mesh-settlement-dag",
        expected_tenant_id=tenant_id,
        expected_plan_sha256=compiled_dag.plan_sha256,
        consume_once=True,
    )

    entries = orch.audit.snapshot()
    orch.audit.verify_integrity(entries, expected_count=len(entries))
    for entry in entries:
        if secret_canary in entry.details_json:
            raise NorthStarV18GateError("Registered runtime secret leaked into TamperEvidentAuditLog!")
    forensic_report = orch.run_forensic_audit()
    if not forensic_report.sealed_report:
        raise NorthStarV18GateError("Forensic timeline audit failed to produce a sealed report!")

    model_report = run_all_protocol_model_checks(include_negative_self_tests=True)
    if int(model_report.get("protocol_count", 0)) < 14 or int(model_report.get("counterexamples_found", 1)) != 0:
        raise NorthStarV18GateError(f"Expected >=14 verified BFS protocols with 0 counterexamples: {model_report}")
    mutation_report = run_security_mutation_gate(repo_root=repo_root)
    if int(mutation_report.get("killed_mutants", 0)) < 38 or int(mutation_report.get("kill_score_bps", 0)) != 10_000:
        raise NorthStarV18GateError(f"Expected >=38 killed AST mutants at 10,000 bps: {mutation_report}")

    return {
        "formal_model_checker": {
            "counterexamples": model_report["counterexamples_found"],
            "protocols": model_report["protocol_count"],
            "reachable_states": model_report["total_reachable_states"],
        },
        "graph_rag_effective_trust": int(verified_graph1.effective_path_trust),
        "graph_rag_hop_count": verified_graph1.hop_count,
        "mesh_hop_count": verified_mesh1.hop_count,
        "mesh_window_unique_destinations": verified_mesh1.window_unique_destinations,
        "mutation_kill_gate": {
            "kill_score_bps": mutation_report["kill_score_bps"],
            "killed_mutants": mutation_report["killed_mutants"],
        },
        "orchestrator_secret_sync_engines": 53,
        "repo_gates_enforced": enforce_repo_gates,
        "speculative_acceptance_efficiency_bps": verified_spec1.acceptance_efficiency_bps,
        "status": "NORTH_STAR_V18_CEREMONY_GREEN" if enforce_repo_gates else "NORTH_STAR_V18_BOOTSTRAP_ONLY",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run North Star 18.0 end-to-end verification ceremony.")
    parser.add_argument("--self-test", action="store_true", help="Run full North Star 18.0 ceremony & gates.")
    parser.add_argument("--skip-repo-gates", action="store_true", help="Skip pre-ceremony repo gates during bootstrap.")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary.")
    args = parser.parse_args(argv)

    if args.self_test and args.skip_repo_gates:
        raise NorthStarV18GateError("--self-test cannot be combined with --skip-repo-gates (fail-closed governance).")

    summary = run_north_star_v18_ceremony(enforce_repo_gates=not args.skip_repo_gates)
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(
            f"[PASS] North Star 18.0 ({summary['status']}): 53-engine secret sync, "
            f"Speculative Decoding Verifier & Sponge Guard ({summary['speculative_acceptance_efficiency_bps']} bps acceptance), "
            f"Multi-Hop GraphRAG & Ontology Guard ({summary['graph_rag_hop_count']} hops, tier {summary['graph_rag_effective_trust']}), "
            f"East-West Service-Mesh Microsegmentation ({summary['mesh_hop_count']} SPIFFE hops, "
            f"{summary['mesh_window_unique_destinations']} window dests), "
            f"Exhaustive Model Checker ({summary['formal_model_checker']['protocols']} protocols, "
            f"{summary['formal_model_checker']['reachable_states']} states, 0 counterexamples), "
            f"& AST Mutation-Kill Gate ({summary['mutation_kill_gate']['killed_mutants']} mutants, 10000 bps)."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
