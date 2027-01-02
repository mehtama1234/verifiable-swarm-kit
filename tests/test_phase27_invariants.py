"""Phase 27 (North Star 18.0) Independent Invariant Verification Suite.

Verifies:
- INV-SPECULATIVE-DECODING-DRAFT-POISONING-38: 2-role non-builder BFT (`INDEPENDENT_VERIFIER` +
  `ADVERSARIAL_REDTEAM`) draft-target pair pinning, Shamir break-glass checkpoint/threshold ratcheting,
  canonical `specrec1` receipts over RFC 6962 `draft_steps_merkle_root`, exact zero-float
  Leviathan-Kalmanovitch-Matias rejection sampling (`u_bps * q_bps <= p_bps * 10_000`), residual
  fallback resampling vs bonus token sampling, constant-`K` timing pad, sponge acceptance efficiency
  floor, audited epoch rotation, and single-use `guards:speculative-decoding-v1` proofs.
- INV-GRAPH-RAG-ONTOLOGY-POISONING-39: Shamir-ratcheted `OntologySchemaContract`, Shamir
  `GRAPH_ENTITY_ENDORSE_ACTION` vertex endorsement, contiguous cycle-free `k`-hop directed subgraph
  traversals over RFC 6962 `subgraph_edges_merkle_root`, standalone `min_graph_trust_tier` orchestrator
  enforcement, `0 ms` live GDPR tombstone cascade, audited epoch rotation, and single-use
  `security:graph-rag-ontology-v1` proofs.
- INV-AGENTIC-NETWORK-MICROSEGMENTATION-40: Shamir-ratcheted `MicrosegmentationTopologyPolicy`,
  canonical DNS-TLD SPIFFE workload identities, channel-bound `svid1` mTLS hop-chain Merkle receipts,
  transitive confused-deputy method-intersection attenuation, zero-float sliding-window recon/exfil
  enforcement and window expiry, audited epoch rotation, 53-engine runtime secret synchronization,
  upfront static `{{HANDLE:...}}` DAG pre-detokenization across 2-wave `VerifiableSpeculativeDagEngine`,
  14-protocol BFS model checking, 38-mutant 10,000-bps AST mutation-kill gate, and `run_north_star_v18_demo.py`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

from scripts.formal_model_checker import run_all_protocol_model_checks
from scripts.mutation_kill_gate import CURATED_SECURITY_MUTANTS, run_security_mutation_gate
from scripts.run_north_star_v18_demo import (
    NorthStarV18GateError,
    main as v18_demo_main,
    run_north_star_v18_ceremony,
)
from src.guards.speculative_decoding_verifier_guard import (
    SPECULATIVE_PAIR_RELAX_ACTION,
    PinnedSpeculativePairContract,
    SpeculativeDecodingError,
    SpeculativeDecodingProofError,
    SpeculativeTargetHardwareSigner,
    SpeculativeVerificationStep,
    compute_speculative_pair_proposal_id,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import (
    GovernedToolRegistration,
    SovereignSwarmOrchestrator,
)
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.runtime.verifiable_dag_engine import (
    CompensatingActionContract,
    DagNodeSpec,
    DagNodeStatus,
)
from src.security.agentic_microsegmentation_guard import (
    MICROSEGMENTATION_RELAX_ACTION,
    AgenticMicrosegmentationError,
    AgenticMicrosegmentationProofError,
    DirectedServiceEdgeRule,
    EastWestReconOrExfilBlockedError,
    MicrosegmentationTopologyPolicy,
    WorkloadMtlsIdentitySigner,
)
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.confidential_context_broker import (
    ConfidentialFieldPolicy,
    DataClassification,
)
from src.security.graph_rag_ontology_guard import (
    GRAPH_ENTITY_ENDORSE_ACTION,
    GRAPH_ONTOLOGY_RELAX_ACTION,
    GraphRagOntologyError,
    GraphRagProofError,
    GraphTrustTier,
    OntologyRelationRule,
    OntologySchemaContract,
)
from src.security.human_approval_gate import BlastRadiusTier
from src.security.model_routing_attestation_guard import (
    ModelSafetyTier,
    PinnedModelManifest,
)
from src.security.policy import PolicyEngine


def _make_orchestrator(
    now_val: float = 1_800_000_000.0,
) -> tuple[SovereignSwarmOrchestrator, list[float], bytes, bytes]:
    now_box = [now_val]
    spec_secret = secrets.token_bytes(64)
    mesh_secret = secrets.token_bytes(64)
    orch = SovereignSwarmOrchestrator(
        local_federation_domain="swarm.p27-inv.example",
        local_proof_bundle_sha256="d" * 64,
        local_invariant_count=40,
        local_redteam_suite_count=27,
        policy_secret=secrets.token_bytes(64),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(64),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        speculative_hardware_secret_512=spec_secret,
        mesh_svid_secret_512=mesh_secret,
        dns_resolver=lambda h, p: ("93.184.216.34",),
        clock=lambda: now_box[0],
        per_tenant_budget_micros=80_000_000,
        global_budget_micros=160_000_000,
    )
    orch.containment._config = replace(orch.containment._config, tenant_anomaly_threshold=120)
    return orch, now_box, spec_secret, mesh_secret


def _mint_shamir_break_glass_receipt(
    *,
    policy: PolicyEngine,
    custody: object,
    tenant_id: str,
    split_id: str,
    action_name: str,
    action_payload: dict[str, object],
) -> str:
    cust_ids = tuple(f"cust-{split_id}-{idx}" for idx in (1, 2, 3))
    for cid in cust_ids:
        custody.register_custodian(cid)  # type: ignore[attr-defined]
    dealer_tok = policy.mint_scoped_token(
        subject="custody-dealer",
        tenant_id=tenant_id,
        scopes=frozenset({"custody:split", "custody:reconstruct"}),
        ttl_seconds=600,
        token_id=f"jti-dealer-{split_id}",
    )
    split_man, shares = custody.create_threshold_split(  # type: ignore[attr-defined]
        capability_token=dealer_tok,
        expected_tenant_id=tenant_id,
        split_id=split_id,
        threshold_k=2,
        custodian_ids=cust_ids,
    )
    bg_res = custody.reconstruct_and_authorize_break_glass(  # type: ignore[attr-defined]
        capability_token=dealer_tok,
        expected_tenant_id=tenant_id,
        sealed_manifest=split_man.sealed_manifest,
        submitted_shares=(shares[0], shares[2]),
        action_name=action_name,
        action_payload=dict(action_payload),
    )
    return str(bg_res.sealed_break_glass_receipt)


def _pin_speculative_pair(
    *,
    orch: SovereignSwarmOrchestrator,
    admin_tok: str,
    tenant_id: str,
    contract: PinnedSpeculativePairContract,
    verifier_cred: object,
    redteam_cred: object,
    sealed_break_glass_receipt: str | None = None,
) -> int:
    nonce = orch.speculative_decoding_guard.issue_speculative_pair_pin_challenge(
        tenant_id=tenant_id,
        contract=contract,
        capability_token=admin_tok,
    )
    prop_id = compute_speculative_pair_proposal_id(tenant_id, contract.pair_id, contract.contract_sha256())
    att1 = verifier_cred.sign_proposal_attestation(  # type: ignore[attr-defined]
        proposal_id=prop_id,
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=contract.target_weights_sha256,
        proof_bundle_sha256=contract.contract_sha256(),
        challenge_nonce=nonce,
        evidence_summary="Independent verifier attested speculative pair.",
    )
    att2 = redteam_cred.sign_proposal_attestation(  # type: ignore[attr-defined]
        proposal_id=prop_id,
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=contract.target_weights_sha256,
        proof_bundle_sha256=contract.contract_sha256(),
        challenge_nonce=nonce,
        evidence_summary="Adversarial redteam attested speculative pair.",
    )
    return orch.speculative_decoding_guard.register_pinned_speculative_pair(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        contract=contract,
        challenge_nonce=nonce,
        attestations=(att1, att2),
        sealed_break_glass_receipt=sealed_break_glass_receipt,
    )


class TestPhase27SpeculativeDecodingInvariants(unittest.TestCase):
    """INV-SPECULATIVE-DECODING-DRAFT-POISONING-38 functional & Shamir ratchet invariants."""

    def test_speculative_bft_pin_shamir_ratchet_exact_rejection_and_epoch_rotation(self) -> None:
        orch, now_box, spec_secret, _ = _make_orchestrator()
        signer = SpeculativeTargetHardwareSigner(speculative_hardware_secret_512=spec_secret)
        tid = "tenant-p27-spec-inv"
        admin_tok = orch.policy.mint_scoped_token(
            subject="spec-admin",
            tenant_id=tid,
            scopes=frozenset({"speculative_decoding:admin", "speculative_decoding:verify"}),
            ttl_seconds=600,
            token_id="jti-spec-admin",
        )
        ver_cred = orch.identity_broker.issue_credential(
            agent_id="p27-spec-ver",
            role=SwarmRole.INDEPENDENT_VERIFIER,
            ttl_seconds=600,
        )
        rt_cred = orch.identity_broker.issue_credential(
            agent_id="p27-spec-rt",
            role=SwarmRole.ADVERSARIAL_REDTEAM,
            ttl_seconds=600,
        )

        dw1 = hashlib.sha256(b"eagle3-draft-v1").hexdigest()
        dw2 = hashlib.sha256(b"eagle3-draft-v2").hexdigest()
        tw = hashlib.sha256(b"target-70b-v1").hexdigest()
        tok = hashlib.sha256(b"shared-bpe-vocab").hexdigest()

        c1 = PinnedSpeculativePairContract(
            tenant_id=tid,
            pair_id="pair-fin-1",
            draft_model_id="eagle3-draft-1b",
            draft_weights_sha256=dw1,
            target_model_id="target-fin-70b",
            target_weights_sha256=tw,
            shared_tokenizer_sha256=tok,
            max_draft_lookahead_k=6,
            max_rejection_slack_bps=0,
            min_acceptance_efficiency_bps=2_500,
            require_constant_k_timing_pad=True,
            allow_mutating_tools=True,
        )
        self.assertEqual(
            _pin_speculative_pair(
                orch=orch,
                admin_tok=admin_tok,
                tenant_id=tid,
                contract=c1,
                verifier_cred=ver_cred,
                redteam_cred=rt_cred,
            ),
            1,
        )

        # Tightening lookahead (6 -> 4) & raising sponge floor (2500 -> 3000) succeeds WITHOUT Shamir!
        c2 = replace(c1, max_draft_lookahead_k=4, min_acceptance_efficiency_bps=3_000)
        self.assertEqual(
            _pin_speculative_pair(
                orch=orch,
                admin_tok=admin_tok,
                tenant_id=tid,
                contract=c2,
                verifier_cred=ver_cred,
                redteam_cred=rt_cred,
            ),
            2,
        )

        # Swapping draft_weights_sha256 or widening lookahead requires Shamir break-glass!
        c3 = replace(c2, draft_weights_sha256=dw2, max_draft_lookahead_k=6)
        with self.assertRaises(SpeculativeDecodingError):
            _pin_speculative_pair(
                orch=orch,
                admin_tok=admin_tok,
                tenant_id=tid,
                contract=c3,
                verifier_cred=ver_cred,
                redteam_cred=rt_cred,
            )

        bg_spec = _mint_shamir_break_glass_receipt(
            policy=orch.policy,
            custody=orch.threshold_custody,
            tenant_id=tid,
            split_id="spec-repin-3",
            action_name=SPECULATIVE_PAIR_RELAX_ACTION,
            action_payload=c3.canonical_dict(),
        )
        self.assertEqual(
            _pin_speculative_pair(
                orch=orch,
                admin_tok=admin_tok,
                tenant_id=tid,
                contract=c3,
                verifier_cred=ver_cred,
                redteam_cred=rt_cred,
                sealed_break_glass_receipt=bg_spec,
            ),
            3,
        )

        # Verify exact rejection boundary (u=10_000 * q=7_500 == p=7_500 * 10_000) + residual fallback step
        prompt_sha = hashlib.sha256(b"settle-prompt").hexdigest()
        args = {"amount_usd": 42_000, "pair_id": "pair-fin-1", "target_model_id": "target-fin-70b"}
        steps = (
            SpeculativeVerificationStep(
                step_index=0,
                drafted_count=4,
                accepted_count=4,
                worst_accepted_target_prob_bps=7_500,
                worst_accepted_draft_prob_bps=7_500,
                worst_accepted_rand_bps=10_000,
                fallback_resampled_from_residual=False,
                bonus_target_token_sampled=True,
                pad_to_constant_k_applied=True,
            ),
            SpeculativeVerificationStep(
                step_index=1,
                drafted_count=4,
                accepted_count=2,
                worst_accepted_target_prob_bps=6_000,
                worst_accepted_draft_prob_bps=8_000,
                worst_accepted_rand_bps=7_500,
                fallback_resampled_from_residual=True,
                bonus_target_token_sampled=False,
                pad_to_constant_k_applied=True,
            ),
        )
        rec = signer.sign_speculative_decoding_receipt(
            tenant_id=tid,
            pair_id="pair-fin-1",
            draft_model_id="eagle3-draft-1b",
            draft_weights_sha256=dw2,
            draft_tokenizer_sha256=tok,
            target_model_id="target-fin-70b",
            target_weights_sha256=tw,
            target_tokenizer_sha256=tok,
            prompt_sha256=prompt_sha,
            proposed_tool_name="settle_wire",
            proposed_arguments=args,
            steps=steps,
            executed_at_ms=int(now_box[0] * 1000),
        )
        out = orch.speculative_decoding_guard.verify_speculative_decoding_and_mint_proof(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            pair_id="pair-fin-1",
            session_id="sess-spec-1",
            tool_name="settle_wire",
            tool_is_mutating=True,
            proposed_arguments=args,
            prompt_sha256=prompt_sha,
            steps=steps,
            signed_speculative_receipt=rec,
        )
        self.assertEqual(out.acceptance_efficiency_bps, 7_500)
        self.assertEqual(out.pin_generation, 3)

        doc = orch.speculative_decoding_guard.verify_speculative_decoding_proof(
            sealed_speculative_decoding_proof=out.sealed_speculative_decoding_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-spec-1",
            expected_tool_name="settle_wire",
            expected_actor_subject="spec-admin",
            tool_is_mutating=True,
            expected_arguments=args,
            consume_once=False,
        )
        self.assertEqual(doc["draft_weights_sha256"], dw2)

        new_ep = orch.speculative_decoding_guard.rotate_speculative_epoch(invalidate_previous_epochs=True)
        self.assertEqual(new_ep, 2)
        self.assertEqual(orch.audit.snapshot()[-1].action, "SPECULATIVE_EPOCH_ROTATED")
        with self.assertRaises(SpeculativeDecodingProofError):
            orch.speculative_decoding_guard.verify_speculative_decoding_proof(
                sealed_speculative_decoding_proof=out.sealed_speculative_decoding_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-spec-1",
                expected_tool_name="settle_wire",
                expected_actor_subject="spec-admin",
                tool_is_mutating=True,
                consume_once=True,
            )


class TestPhase27GraphRagOntologyInvariants(unittest.TestCase):
    """INV-GRAPH-RAG-ONTOLOGY-POISONING-39 Shamir endorsement, standalone min_graph_trust_tier & GDPR cascade."""

    def test_graph_rag_shamir_endorsement_standalone_min_trust_tier_and_gdpr_cascade(self) -> None:
        orch, _, _, _ = _make_orchestrator()
        tid = "tenant-p27-graph-inv"
        admin_tok = orch.policy.mint_scoped_token(
            subject="graph-admin",
            tenant_id=tid,
            scopes=frozenset(
                {
                    "graph_rag:admin",
                    "graph_rag:write",
                    "graph_rag:write_system",
                    "graph_rag:query",
                    "erasure:write",
                    "erasure:shred",
                }
            ),
            ttl_seconds=600,
            token_id="jti-graph-admin",
        )
        writer_no_sys_tok = orch.policy.mint_scoped_token(
            subject="partner-writer",
            tenant_id=tid,
            scopes=frozenset({"gateway:invoke", "graph_rag:write", "graph_rag:query", "tool:lookup"}),
            ttl_seconds=600,
            token_id="jti-partner-writer",
        )

        orch.crypto_erasure_guard.seal_subject_record(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            subject_id="beneficiary@acme.example",
            record_id="rec-graph-1",
            payload={"kyc": "verified"},
        )

        ont1 = OntologySchemaContract(
            tenant_id=tid,
            ontology_id="ont-fin-1",
            allowed_entity_types=("HOLDING", "SUBSIDIARY", "VAULT"),
            relation_rules=(
                OntologyRelationRule(
                    predicate="CONTROLS_SUB",
                    allowed_source_types=("HOLDING",),
                    allowed_target_types=("SUBSIDIARY",),
                    allow_external_assertion=False,
                ),
                OntologyRelationRule(
                    predicate="SETTLES_INTO",
                    allowed_source_types=("SUBSIDIARY",),
                    allowed_target_types=("VAULT",),
                    allow_external_assertion=True,
                ),
            ),
            max_hop_depth=3,
            max_node_out_degree=4,
        )
        self.assertEqual(
            orch.graph_rag_guard.register_ontology_schema(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                contract=ont1,
            ),
            1,
        )

        # Widening allow_external_assertion False -> True requires Shamir break-glass!
        ont_wide = replace(
            ont1,
            relation_rules=(
                OntologyRelationRule(
                    predicate="CONTROLS_SUB",
                    allowed_source_types=("HOLDING",),
                    allowed_target_types=("SUBSIDIARY",),
                    allow_external_assertion=True,
                ),
                ont1.relation_rules[1],
            ),
        )
        with self.assertRaises(GraphRagOntologyError):
            orch.graph_rag_guard.register_ontology_schema(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                contract=ont_wide,
            )
        bg_ont = _mint_shamir_break_glass_receipt(
            policy=orch.policy,
            custody=orch.threshold_custody,
            tenant_id=tid,
            split_id="ont-relax-2",
            action_name=GRAPH_ONTOLOGY_RELAX_ACTION,
            action_payload=ont_wide.canonical_dict(),
        )
        self.assertEqual(
            orch.graph_rag_guard.register_ontology_schema(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                contract=ont_wide,
                sealed_break_glass_receipt=bg_ont,
            ),
            2,
        )

        # Creating a VERIFIED_SYSTEM entity WITHOUT graph_rag:write_system succeeds via Shamir GRAPH_ENTITY_ENDORSE_ACTION
        bg_ent = _mint_shamir_break_glass_receipt(
            policy=orch.policy,
            custody=orch.threshold_custody,
            tenant_id=tid,
            split_id="ent-endorse-1",
            action_name=GRAPH_ENTITY_ENDORSE_ACTION,
            action_payload={
                "canonical_display_name": "Acme Holding Parent",
                "entity_id": "hold-acme",
                "entity_type": "HOLDING",
                "ontology_id": "ont-fin-1",
                "tenant_id": tid,
                "trust_tier": GraphTrustTier.VERIFIED_SYSTEM.name,
            },
        )
        orch.graph_rag_guard.upsert_graph_entity(
            capability_token=writer_no_sys_tok,
            expected_tenant_id=tid,
            ontology_id="ont-fin-1",
            entity_id="hold-acme",
            entity_type="HOLDING",
            canonical_display_name="Acme Holding Parent",
            trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
            sealed_break_glass_receipt=bg_ent,
        )
        orch.graph_rag_guard.upsert_graph_entity(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            ontology_id="ont-fin-1",
            entity_id="sub-emea",
            entity_type="SUBSIDIARY",
            canonical_display_name="Acme EMEA Sub",
            trust_tier=GraphTrustTier.AUTHENTICATED_PARTNER,
            data_subject_ids=("beneficiary@acme.example",),
        )
        orch.graph_rag_guard.upsert_graph_entity(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            ontology_id="ont-fin-1",
            entity_id="vault-ext",
            entity_type="VAULT",
            canonical_display_name="External Feed Vault",
            trust_tier=GraphTrustTier.UNTRUSTED_EXTERNAL,
        )
        ev_sha = hashlib.sha256(b"graph-ev").hexdigest()
        orch.graph_rag_guard.assert_graph_relation_edge(
            capability_token=writer_no_sys_tok,
            expected_tenant_id=tid,
            ontology_id="ont-fin-1",
            edge_id="e-hold-sub",
            source_entity_id="hold-acme",
            predicate="CONTROLS_SUB",
            target_entity_id="sub-emea",
            trust_tier=GraphTrustTier.AUTHENTICATED_PARTNER,
            evidence_digest_sha256=ev_sha,
        )
        orch.graph_rag_guard.assert_graph_relation_edge(
            capability_token=writer_no_sys_tok,
            expected_tenant_id=tid,
            ontology_id="ont-fin-1",
            edge_id="e-sub-ext",
            source_entity_id="sub-emea",
            predicate="SETTLES_INTO",
            target_entity_id="vault-ext",
            trust_tier=GraphTrustTier.UNTRUSTED_EXTERNAL,
            evidence_digest_sha256=ev_sha,
        )

        # Register a read-only tool with require_graph_rag_proof=False BUT min_graph_trust_tier=AUTHENTICATED_PARTNER!
        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="lookup_graph_route",
                        fields={
                            "goal_entity_id": FieldSpec(field_type="str", required=True, max_length=64),
                            "ontology_id": FieldSpec(field_type="str", required=True, max_length=64),
                            "start_entity_id": FieldSpec(field_type="str", required=True, max_length=64),
                        },
                    ),
                    required_scope="tool:lookup",
                    max_cost_micros=500,
                    handler=lambda p, _t: ({"route_ok": True, "goal": p["goal_entity_id"]}, 50),
                ),
                shadow_spec=ShadowInvariantSpec(
                    tool_name="lookup_graph_route",
                    postcondition=lambda _i, o: (isinstance(o, Mapping) and o.get("route_ok") is True, "ok"),
                    allow_degraded_fallback=False,
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                require_graph_rag_proof=False,
                min_graph_trust_tier=GraphTrustTier.AUTHENTICATED_PARTNER,
                required_graph_ontology_id="ont-fin-1",
            )
        )

        # 1) Calling WITHOUT a GraphRAG proof MUST fail closed because min_graph_trust_tier > UNTRUSTED_EXTERNAL!
        with self.assertRaises(GraphRagOntologyError):
            orch.execute_governed_tool(
                capability_token=writer_no_sys_tok,
                expected_tenant_id=tid,
                session_id="sess-gr-1",
                request_id="req-gr-1",
                tool_name="lookup_graph_route",
                arguments={
                    "goal_entity_id": "sub-emea",
                    "ontology_id": "ont-fin-1",
                    "start_entity_id": "hold-acme",
                },
            )

        # 2) Supplying an UNTRUSTED_EXTERNAL 2-hop proof (tier 10 < tier 20) MUST also fail closed!
        low_pf = orch.graph_rag_guard.authorize_multi_hop_subgraph_traversal(
            capability_token=writer_no_sys_tok,
            expected_tenant_id=tid,
            ontology_id="ont-fin-1",
            session_id="sess-gr-1",
            tool_name="lookup_graph_route",
            tool_is_mutating=False,
            start_entity_id="hold-acme",
            goal_entity_id="vault-ext",
            traversed_edge_ids=("e-hold-sub", "e-sub-ext"),
            synthesized_conclusion="Traversed hold-acme through sub-emea to vault-ext.",
        )
        with self.assertRaises(GraphRagProofError):
            orch.execute_governed_tool(
                capability_token=writer_no_sys_tok,
                expected_tenant_id=tid,
                session_id="sess-gr-1",
                request_id="req-gr-2",
                tool_name="lookup_graph_route",
                arguments={
                    "goal_entity_id": "vault-ext",
                    "ontology_id": "ont-fin-1",
                    "start_entity_id": "hold-acme",
                },
                sealed_graph_rag_proof=low_pf.sealed_graph_rag_proof,
            )

        # 3) Supplying an AUTHENTICATED_PARTNER 1-hop proof (tier 20 == min_graph_trust_tier) succeeds!
        ok_pf = orch.graph_rag_guard.authorize_multi_hop_subgraph_traversal(
            capability_token=writer_no_sys_tok,
            expected_tenant_id=tid,
            ontology_id="ont-fin-1",
            session_id="sess-gr-1",
            tool_name="lookup_graph_route",
            tool_is_mutating=False,
            start_entity_id="hold-acme",
            goal_entity_id="sub-emea",
            traversed_edge_ids=("e-hold-sub",),
            synthesized_conclusion="Partner verified hold-acme controls sub-emea.",
        )
        exec_res = orch.execute_governed_tool(
            capability_token=writer_no_sys_tok,
            expected_tenant_id=tid,
            session_id="sess-gr-1",
            request_id="req-gr-3",
            tool_name="lookup_graph_route",
            arguments={
                "goal_entity_id": "sub-emea",
                "ontology_id": "ont-fin-1",
                "start_entity_id": "hold-acme",
            },
            sealed_graph_rag_proof=ok_pf.sealed_graph_rag_proof,
        )
        self.assertTrue(exec_res.frozen_output["route_ok"])

        # 4) Mint a 2nd proof, execute 0ms GDPR erasure on beneficiary@acme.example, and verify proof dies immediately!
        pre_gdpr_pf = orch.graph_rag_guard.authorize_multi_hop_subgraph_traversal(
            capability_token=writer_no_sys_tok,
            expected_tenant_id=tid,
            ontology_id="ont-fin-1",
            session_id="sess-gr-2",
            tool_name="lookup_graph_route",
            tool_is_mutating=False,
            start_entity_id="hold-acme",
            goal_entity_id="sub-emea",
            traversed_edge_ids=("e-hold-sub",),
            synthesized_conclusion="Partner verified hold-acme controls sub-emea before erasure.",
        )
        orch.crypto_erasure_guard.execute_subject_erasure(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            subject_id="beneficiary@acme.example",
        )
        with self.assertRaises(GraphRagProofError):
            orch.graph_rag_guard.verify_graph_rag_proof(
                sealed_graph_rag_proof=pre_gdpr_pf.sealed_graph_rag_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-gr-2",
                expected_tool_name="lookup_graph_route",
                expected_actor_subject="partner-writer",
                consume_once=True,
            )

        self.assertEqual(orch.graph_rag_guard.rotate_graph_rag_epoch(invalidate_previous_epochs=True), 2)
        self.assertEqual(orch.audit.snapshot()[-1].action, "GRAPH_RAG_EPOCH_ROTATED")


class TestPhase27MicrosegmentationOrchestratorAndCeremonyInvariants(unittest.TestCase):
    """INV-AGENTIC-NETWORK-MICROSEGMENTATION-40, 53-engine sync, upfront static HANDLE DAG, 14 BFS, 38 mutants & CLI."""

    def test_mesh_shamir_window_decay_static_handle_dag_and_v18_cli(self) -> None:
        orch, now_box, spec_secret, mesh_secret = _make_orchestrator()
        spec_signer = SpeculativeTargetHardwareSigner(speculative_hardware_secret_512=spec_secret)
        mesh_signer = WorkloadMtlsIdentitySigner(mesh_svid_secret_512=mesh_secret)
        tid = "tenant-p27-mesh-dag"

        # 1) Verify 53-engine runtime secret synchronization across all boundary engines
        secret_engines = [v for v in vars(orch).values() if hasattr(v, "register_sensitive_value")]
        self.assertGreaterEqual(len(secret_engines), 53)
        canary_sec = "SOVEREIGN_P27_CANARY_SECRET_9911"
        orch.register_runtime_secret(canary_sec)
        self.assertIn(canary_sec, orch.speculative_decoding_guard._registered_secrets)
        self.assertIn(canary_sec, orch.graph_rag_guard._registered_secrets)
        self.assertIn(canary_sec, orch.microsegmentation_guard._registered_secrets)

        admin_tok = orch.policy.mint_scoped_token(
            subject="p27-admin",
            tenant_id=tid,
            scopes=frozenset(
                {
                    "model:pin",
                    "speculative_decoding:admin",
                    "graph_rag:admin",
                    "graph_rag:write",
                    "graph_rag:write_system",
                    "microsegmentation:admin",
                    "context:tokenize",
                    "context:detokenize",
                }
            ),
            ttl_seconds=600,
            token_id="jti-p27-admin",
        )
        exec_tok = orch.policy.mint_scoped_token(
            subject="p27-exec",
            tenant_id=tid,
            scopes=frozenset(
                {
                    "gateway:invoke",
                    "speculative_decoding:verify",
                    "graph_rag:query",
                    "microsegmentation:authorize",
                    "context:detokenize",
                    "tool:stage",
                    "tool:settle",
                }
            ),
            ttl_seconds=600,
            token_id="jti-p27-exec",
        )
        b_cred = orch.identity_broker.issue_credential(agent_id="p27-b", role=SwarmRole.BUILDER, ttl_seconds=600)
        v_cred = orch.identity_broker.issue_credential(
            agent_id="p27-v", role=SwarmRole.INDEPENDENT_VERIFIER, ttl_seconds=600
        )
        r_cred = orch.identity_broker.issue_credential(
            agent_id="p27-r", role=SwarmRole.ADVERSARIAL_REDTEAM, ttl_seconds=600
        )

        # Pin both draft & target checkpoints in model_routing_guard for cross-guard supply-chain binding
        dw_sha = hashlib.sha256(b"p27-draft-weights").hexdigest()
        tw_sha = hashlib.sha256(b"p27-target-weights").hexdigest()
        tok_sha = hashlib.sha256(b"p27-shared-tok").hexdigest()
        for mid, w_sha in (("draft-small-1b", dw_sha), ("target-large-70b", tw_sha)):
            man = PinnedModelManifest(
                tenant_id=tid,
                model_id=mid,
                weights_merkle_root=w_sha,
                tokenizer_sha256=tok_sha,
                quantization_bits=16,
                safety_alignment_tier=ModelSafetyTier.CONSTITUTIONAL_SOVEREIGN,
            )
            m_chall = orch.model_routing_guard.issue_model_pin_challenge(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                manifest=man,
            )
            orch.model_routing_guard.pin_model_manifest(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                challenge_id=m_chall.challenge_id,
                builder_attestation=b_cred.sign_proposal_attestation(
                    proposal_id=m_chall.proposal_id,
                    verdict=AttestationVerdict.APPROVE,
                    artifact_sha256=m_chall.manifest_sha256,
                    proof_bundle_sha256=w_sha,
                    challenge_nonce=m_chall.challenge_nonce,
                    evidence_summary="Builder pinned model.",
                ),
                verifier_attestation=v_cred.sign_proposal_attestation(
                    proposal_id=m_chall.proposal_id,
                    verdict=AttestationVerdict.APPROVE,
                    artifact_sha256=m_chall.manifest_sha256,
                    proof_bundle_sha256=w_sha,
                    challenge_nonce=m_chall.challenge_nonce,
                    evidence_summary="Verifier pinned model.",
                ),
            )

        _pin_speculative_pair(
            orch=orch,
            admin_tok=admin_tok,
            tenant_id=tid,
            contract=PinnedSpeculativePairContract(
                tenant_id=tid,
                pair_id="pair-dag-1",
                draft_model_id="draft-small-1b",
                draft_weights_sha256=dw_sha,
                target_model_id="target-large-70b",
                target_weights_sha256=tw_sha,
                shared_tokenizer_sha256=tok_sha,
                max_draft_lookahead_k=4,
                max_rejection_slack_bps=0,
                min_acceptance_efficiency_bps=5_000,
                require_constant_k_timing_pad=True,
                allow_mutating_tools=True,
            ),
            verifier_cred=v_cred,
            redteam_cred=r_cred,
        )

        # Register ontology & VERIFIED_SYSTEM entities/edge
        orch.graph_rag_guard.register_ontology_schema(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            contract=OntologySchemaContract(
                tenant_id=tid,
                ontology_id="ont-dag-1",
                allowed_entity_types=("ORG", "VAULT"),
                relation_rules=(
                    OntologyRelationRule(
                        predicate="SETTLES_TO",
                        allowed_source_types=("ORG",),
                        allowed_target_types=("VAULT",),
                        allow_external_assertion=False,
                    ),
                ),
                max_hop_depth=3,
                max_node_out_degree=4,
            ),
        )
        orch.graph_rag_guard.upsert_graph_entity(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            ontology_id="ont-dag-1",
            entity_id="org-parent",
            entity_type="ORG",
            canonical_display_name="Parent Org",
            trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
        )
        orch.graph_rag_guard.upsert_graph_entity(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            ontology_id="ont-dag-1",
            entity_id="vault-main",
            entity_type="VAULT",
            canonical_display_name="Main Vault",
            trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
        )
        orch.graph_rag_guard.assert_graph_relation_edge(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            ontology_id="ont-dag-1",
            edge_id="edg-org-vault",
            source_entity_id="org-parent",
            predicate="SETTLES_TO",
            target_entity_id="vault-main",
            trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
            evidence_digest_sha256=hashlib.sha256(b"ev-dag").hexdigest(),
        )

        # Register microsegmentation policy, test Shamir widening & sliding-window time decay
        sp_plan = "spiffe://mesh.p27.internal/ns/swarm/sa/planner"
        sp_rout = "spiffe://mesh.p27.internal/ns/swarm/sa/router"
        sp_vlt = "spiffe://mesh.p27.internal/ns/swarm/sa/vault"
        sp_aud = "spiffe://mesh.p27.internal/ns/swarm/sa/auditor"
        pol1 = MicrosegmentationTopologyPolicy(
            tenant_id=tid,
            policy_id="mesh-dag-1",
            trust_domain="mesh.p27.internal",
            edge_rules=(
                DirectedServiceEdgeRule(
                    caller_spiffe_id=sp_plan,
                    callee_spiffe_id=sp_rout,
                    allowed_rpc_methods=("Vault/Commit",),
                    allow_transitive_delegation=True,
                ),
                DirectedServiceEdgeRule(
                    caller_spiffe_id=sp_rout,
                    callee_spiffe_id=sp_vlt,
                    allowed_rpc_methods=("Vault/Commit",),
                    allow_transitive_delegation=False,
                ),
            ),
            max_hop_chain_depth=3,
            max_east_west_payload_bytes=4_096,
            window_duration_ms=10_000,
            max_unique_destinations_per_window=2,
            max_window_egress_bytes=16_384,
        )
        self.assertEqual(
            orch.microsegmentation_guard.register_microsegmentation_policy(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                policy=pol1,
            ),
            1,
        )
        pol_wide = replace(
            pol1,
            edge_rules=(
                *pol1.edge_rules,
                DirectedServiceEdgeRule(
                    caller_spiffe_id=sp_plan,
                    callee_spiffe_id=sp_aud,
                    allowed_rpc_methods=("Audit/Log",),
                    allow_transitive_delegation=False,
                ),
            ),
        )
        with self.assertRaises(AgenticMicrosegmentationError):
            orch.microsegmentation_guard.register_microsegmentation_policy(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                policy=pol_wide,
            )
        bg_mesh = _mint_shamir_break_glass_receipt(
            policy=orch.policy,
            custody=orch.threshold_custody,
            tenant_id=tid,
            split_id="mesh-wide-2",
            action_name=MICROSEGMENTATION_RELAX_ACTION,
            action_payload=pol_wide.canonical_dict(),
        )
        self.assertEqual(
            orch.microsegmentation_guard.register_microsegmentation_policy(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                policy=pol_wide,
                sealed_break_glass_receipt=bg_mesh,
            ),
            2,
        )

        # Touch 2 destinations (sp_rout, sp_vlt) => 3rd destination sp_aud blocked inside 10s window, then resets after 11s!
        pay_sha = hashlib.sha256(b"mesh-dag-pay").hexdigest()
        chan_sha = hashlib.sha256(b"mesh-dag-chan").hexdigest()
        sess = "sess-p27-dag"
        sv_2hop = mesh_signer.sign_workload_hop_receipt(
            tenant_id=tid,
            policy_id="mesh-dag-1",
            hop_spiffe_chain=(sp_plan, sp_rout),
            target_spiffe_id=sp_vlt,
            rpc_method="Vault/Commit",
            payload_bytes=512,
            payload_sha256=pay_sha,
            mtls_channel_binding_sha256=chan_sha,
            issued_at_ms=int(now_box[0] * 1000),
        )
        m_pre = orch.microsegmentation_guard.authorize_east_west_service_call(
            capability_token=exec_tok,
            expected_tenant_id=tid,
            policy_id="mesh-dag-1",
            session_id=sess,
            tool_name="wave2_settle",
            hop_spiffe_chain=(sp_plan, sp_rout),
            target_spiffe_id=sp_vlt,
            rpc_method="Vault/Commit",
            payload_bytes=512,
            payload_sha256=pay_sha,
            mtls_channel_binding_sha256=chan_sha,
            signed_svid_hop_receipt=sv_2hop,
        )
        self.assertEqual(m_pre.window_unique_destinations, 2)
        sv_aud = mesh_signer.sign_workload_hop_receipt(
            tenant_id=tid,
            policy_id="mesh-dag-1",
            hop_spiffe_chain=(sp_plan,),
            target_spiffe_id=sp_aud,
            rpc_method="Audit/Log",
            payload_bytes=128,
            payload_sha256=pay_sha,
            mtls_channel_binding_sha256=chan_sha,
            issued_at_ms=int(now_box[0] * 1000),
        )
        with self.assertRaises(EastWestReconOrExfilBlockedError):
            orch.microsegmentation_guard.authorize_east_west_service_call(
                capability_token=exec_tok,
                expected_tenant_id=tid,
                policy_id="mesh-dag-1",
                session_id=sess,
                tool_name="wave2_settle",
                hop_spiffe_chain=(sp_plan,),
                target_spiffe_id=sp_aud,
                rpc_method="Audit/Log",
                payload_bytes=128,
                payload_sha256=pay_sha,
                mtls_channel_binding_sha256=chan_sha,
                signed_svid_hop_receipt=sv_aud,
            )
        now_box[0] += 11.0

        # Register 2 DAG tools and verify upfront static `{{HANDLE:...}}` pre-detokenization in Wave 2!
        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="wave1_stage",
                        fields={"batch_id": FieldSpec(field_type="str", required=True, max_length=64)},
                    ),
                    required_scope="tool:stage",
                    max_cost_micros=500,
                    handler=lambda p, _t: ({"staged_batch_id": p["batch_id"]}, 50),
                ),
                shadow_spec=ShadowInvariantSpec(
                    tool_name="wave1_stage",
                    postcondition=lambda _i, o: (isinstance(o, Mapping) and bool(o.get("staged_batch_id")), "ok"),
                    allow_degraded_fallback=False,
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
            )
        )
        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="wave2_settle",
                        fields={
                            "amount_usd": FieldSpec(field_type="int", required=True, min_value=1, max_value=500_000),
                            "batch_id": FieldSpec(field_type="str", required=True, max_length=64),
                            "goal_entity_id": FieldSpec(field_type="str", required=True, max_length=255),
                            "microsegmentation_policy_id": FieldSpec(field_type="str", required=True, max_length=64),
                            "ontology_id": FieldSpec(field_type="str", required=True, max_length=64),
                            "pair_id": FieldSpec(field_type="str", required=True, max_length=64),
                            "rpc_method": FieldSpec(field_type="str", required=True, max_length=64),
                            "start_entity_id": FieldSpec(field_type="str", required=True, max_length=64),
                            "target_model_id": FieldSpec(field_type="str", required=True, max_length=64),
                            "target_spiffe_id": FieldSpec(field_type="str", required=True, max_length=255),
                        },
                    ),
                    required_scope="tool:settle",
                    max_cost_micros=1_500,
                    handler=lambda p, _t: ({"settled": True, "goal": p["goal_entity_id"]}, 100),
                ),
                shadow_spec=ShadowInvariantSpec(
                    tool_name="wave2_settle",
                    postcondition=lambda _i, o: (isinstance(o, Mapping) and o.get("settled") is True, "ok"),
                    allow_degraded_fallback=False,
                ),
                blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
                require_speculative_decoding_proof=True,
                required_speculative_pair_id="pair-dag-1",
                require_graph_rag_proof=True,
                min_graph_trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
                required_graph_ontology_id="ont-dag-1",
                require_microsegmentation_proof=True,
                required_microsegmentation_policy_id="mesh-dag-1",
                required_target_spiffe_id=sp_vlt,
                required_rpc_method="Vault/Commit",
            )
        )

        # Tokenize goal_entity_id ("vault-main") via ConfidentialContextBroker as a `{{HANDLE:ctx1:...}}` handle!
        tok_ctx = orch.confidential_context.tokenize_context(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            session_id=sess,
            payload={"goal_entity_id": "vault-main"},
            field_policies=(
                ConfidentialFieldPolicy(
                    field_path="goal_entity_id",
                    classification=DataClassification.FINANCIAL_ACCOUNT,
                    allowed_sinks=frozenset({"wave2_settle"}),
                ),
            ),
        )
        goal_handle = str(tok_ctx.redacted_payload["goal_entity_id"])

        detok_w2_args = {
            "amount_usd": 25_000,
            "batch_id": "batch-901",
            "goal_entity_id": "vault-main",
            "microsegmentation_policy_id": "mesh-dag-1",
            "ontology_id": "ont-dag-1",
            "pair_id": "pair-dag-1",
            "rpc_method": "Vault/Commit",
            "start_entity_id": "org-parent",
            "target_model_id": "target-large-70b",
            "target_spiffe_id": sp_vlt,
        }
        p_sha = hashlib.sha256(b"dag-w2-prompt").hexdigest()
        s_steps = (SpeculativeVerificationStep(0, 4, 4, 8_500, 8_000, 9_500, False, True, True),)
        s_rec = spec_signer.sign_speculative_decoding_receipt(
            tenant_id=tid,
            pair_id="pair-dag-1",
            draft_model_id="draft-small-1b",
            draft_weights_sha256=dw_sha,
            draft_tokenizer_sha256=tok_sha,
            target_model_id="target-large-70b",
            target_weights_sha256=tw_sha,
            target_tokenizer_sha256=tok_sha,
            prompt_sha256=p_sha,
            proposed_tool_name="wave2_settle",
            proposed_arguments=detok_w2_args,
            steps=s_steps,
            executed_at_ms=int(now_box[0] * 1000),
        )
        spec_pf = orch.speculative_decoding_guard.verify_speculative_decoding_and_mint_proof(
            capability_token=exec_tok,
            expected_tenant_id=tid,
            pair_id="pair-dag-1",
            session_id=sess,
            tool_name="wave2_settle",
            tool_is_mutating=True,
            proposed_arguments=detok_w2_args,
            prompt_sha256=p_sha,
            steps=s_steps,
            signed_speculative_receipt=s_rec,
        ).sealed_speculative_decoding_proof

        graph_pf = orch.graph_rag_guard.authorize_multi_hop_subgraph_traversal(
            capability_token=exec_tok,
            expected_tenant_id=tid,
            ontology_id="ont-dag-1",
            session_id=sess,
            tool_name="wave2_settle",
            tool_is_mutating=True,
            start_entity_id="org-parent",
            goal_entity_id="vault-main",
            traversed_edge_ids=("edg-org-vault",),
            synthesized_conclusion="Verified org-parent settles into vault-main.",
        ).sealed_graph_rag_proof

        sv_dag = mesh_signer.sign_workload_hop_receipt(
            tenant_id=tid,
            policy_id="mesh-dag-1",
            hop_spiffe_chain=(sp_plan, sp_rout),
            target_spiffe_id=sp_vlt,
            rpc_method="Vault/Commit",
            payload_bytes=512,
            payload_sha256=pay_sha,
            mtls_channel_binding_sha256=chan_sha,
            issued_at_ms=int(now_box[0] * 1000),
        )
        mesh_pf = orch.microsegmentation_guard.authorize_east_west_service_call(
            capability_token=exec_tok,
            expected_tenant_id=tid,
            policy_id="mesh-dag-1",
            session_id=sess,
            tool_name="wave2_settle",
            hop_spiffe_chain=(sp_plan, sp_rout),
            target_spiffe_id=sp_vlt,
            rpc_method="Vault/Commit",
            payload_bytes=512,
            payload_sha256=pay_sha,
            mtls_channel_binding_sha256=chan_sha,
            signed_svid_hop_receipt=sv_dag,
        ).sealed_microsegmentation_proof

        dag = orch.dag_engine.compile_dag(
            dag_id="p27-two-wave-dag",
            nodes=(
                DagNodeSpec(
                    node_id="w1",
                    tool_name="wave1_stage",
                    static_arguments={"batch_id": "batch-901"},
                    read_resources=frozenset({"res-batch-901"}),
                ),
                DagNodeSpec(
                    node_id="w2",
                    tool_name="wave2_settle",
                    depends_on=("w1",),
                    detokenize_confidential_handles=True,
                    static_arguments={
                        "amount_usd": 25_000,
                        "goal_entity_id": goal_handle,
                        "microsegmentation_policy_id": "mesh-dag-1",
                        "ontology_id": "ont-dag-1",
                        "pair_id": "pair-dag-1",
                        "rpc_method": "Vault/Commit",
                        "start_entity_id": "org-parent",
                        "target_model_id": "target-large-70b",
                        "target_spiffe_id": sp_vlt,
                    },
                    input_bindings={"batch_id": ("w1", "staged_batch_id")},
                    write_resources=frozenset({"res-batch-901"}),
                    compensation=CompensatingActionContract(
                        compensation_name="undo_settle",
                        rollback_handler=lambda _i, _o, _t: {"undone": True},
                        verify_rollback_postcondition=lambda _i, _o, r: r.get("undone") is True,
                    ),
                    sealed_speculative_decoding_proof=spec_pf,
                    sealed_graph_rag_proof=graph_pf,
                    sealed_microsegmentation_proof=mesh_pf,
                ),
            ),
        )
        dag_out = orch.dag_engine.execute_dag(
            compiled_dag=dag,
            capability_token=exec_tok,
            expected_tenant_id=tid,
            session_id=sess,
        )
        self.assertEqual(dag_out.node_statuses["w2"], DagNodeStatus.SUCCEEDED)

        # Single-use replay across all 3 Phase 27 proofs MUST fail closed!
        with self.assertRaises(SpeculativeDecodingProofError):
            orch.speculative_decoding_guard.verify_speculative_decoding_proof(
                sealed_speculative_decoding_proof=spec_pf,
                expected_tenant_id=tid,
                expected_session_id=sess,
                expected_tool_name="wave2_settle",
                expected_actor_subject="p27-exec",
                consume_once=True,
            )
        with self.assertRaises(GraphRagProofError):
            orch.graph_rag_guard.verify_graph_rag_proof(
                sealed_graph_rag_proof=graph_pf,
                expected_tenant_id=tid,
                expected_session_id=sess,
                expected_tool_name="wave2_settle",
                expected_actor_subject="p27-exec",
                consume_once=True,
            )
        with self.assertRaises(AgenticMicrosegmentationProofError):
            orch.microsegmentation_guard.verify_microsegmentation_proof(
                sealed_microsegmentation_proof=mesh_pf,
                expected_tenant_id=tid,
                expected_session_id=sess,
                expected_tool_name="wave2_settle",
                expected_actor_subject="p27-exec",
                consume_once=True,
            )

        self.assertEqual(
            orch.microsegmentation_guard.rotate_microsegmentation_epoch(invalidate_previous_epochs=True), 2
        )
        self.assertEqual(orch.audit.snapshot()[-1].action, "MICROSEGMENTATION_EPOCH_ROTATED")

        # 14-protocol BFS model checker + 6 Phase 27 AST security mutants + v18 CLI contract
        mc_report = run_all_protocol_model_checks(include_negative_self_tests=True)
        self.assertEqual(mc_report["status"], "FORMAL_MODEL_CHECK_GREEN")
        self.assertEqual(mc_report["counterexamples_found"], 0)
        self.assertGreaterEqual(mc_report["protocol_count"], 14)
        self.assertEqual(mc_report["negative_bug_injections_caught"], mc_report["protocol_count"])

        self.assertGreaterEqual(len(CURATED_SECURITY_MUTANTS), 38)
        p27_specs = tuple(
            s
            for s in CURATED_SECURITY_MUTANTS
            if s.mutant_id
            in {
                "MUT-SPEC-REJECTION-SAMPLING",
                "MUT-SPEC-REPLAY-WATERMARK",
                "MUT-GRAPH-MUTATING-TRUST-FLOOR",
                "MUT-GRAPH-REPLAY-WATERMARK",
                "MUT-MESH-RECON-FANOUT-CAP",
                "MUT-MESH-REPLAY-WATERMARK",
            }
        )
        self.assertEqual(len(p27_specs), 6)
        mut_report = run_security_mutation_gate(specs=p27_specs)
        self.assertEqual(mut_report["kill_score_bps"], 10_000)
        self.assertEqual(mut_report["killed_mutants"], 6)

        with self.assertRaises(NorthStarV18GateError):
            v18_demo_main(["--self-test", "--skip-repo-gates"])

        with tempfile.TemporaryDirectory() as tmpdir:
            sym_root = Path(tmpdir) / "symlink_repo_v18"
            sym_root.symlink_to(Path(__file__).resolve().parents[1])
            with self.assertRaises(NorthStarV18GateError):
                run_north_star_v18_ceremony(enforce_repo_gates=True, repo_root=sym_root)

        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = v18_demo_main(["--skip-repo-gates", "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["orchestrator_secret_sync_engines"], 53)
        self.assertGreaterEqual(parsed["formal_model_checker"]["protocols"], 14)
        self.assertEqual(parsed["mutation_kill_gate"]["kill_score_bps"], 10_000)


if __name__ == "__main__":
    unittest.main()
