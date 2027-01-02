"""Phase 27 (North Star 18.0) Adversarial Red-Team Exploit Regression Suite.

Locks down all adversarial exploits across the Separation-of-Powers Independent Verifier &
Adversarial Red-Team audit of Trend 10 (`v18.0.0`):
1. Speculative Decoding Draft-Verifier, Side-Channel & Sponge (`INV-SPECULATIVE-DECODING-DRAFT-POISONING-38`):
   - `SwarmRole.BUILDER` self-certification, single-role BFT bypass, and single-use challenge nonce replay.
   - Mutating non-zero rejection slack (`max_rejection_slack_bps > 0`), zero-probability target token
     acceptance (`worst_accepted_target_prob_bps == 0` when `accepted_count > 0`), and 1-bps sloppy
     rejection-sampling bypass (`u_bps * q_bps > p_bps * 10_000`).
   - Whispering-Drafts unpadded prefix timing side-channel (`pad_to_constant_k_applied=False`), `0%`
     acceptance sponge GPU amplification loop, and cross-tokenizer vocabulary SHA-256 mismatch.
   - Live `draft_weights_sha256` Shamir re-pin & live tightened `max_draft_lookahead_k` invalidating
     already-minted `guards:speculative-decoding-v1` proofs at consumption time.
   - Multi-key JSON argument split-secret exfiltration, late-registered secret rescan, and `8,192`-entry
     bounded eviction watermark replay.
2. Multi-Hop GraphRAG Knowledge-Graph & Ontology (`INV-GRAPH-RAG-ONTOLOGY-POISONING-39`):
   - Fullwidth `NFKC` (`"Ａcme Treasury"`), Cyrillic/Greek homoglyph (`"Асmе Тrеаsury"`), non-Latin
     Unicode (`"東京銀行"` vs `"東京・銀行"`), and all-punctuation (`"---"`) entity-resolution squatting.
   - External assertion on authority predicate (`allow_external_assertion=False`), Biba endpoint trust
     escalation, hub out-degree flood, cyclic `k`-hop subgraph traversal, and ungrounded community-summary
     hallucination.
   - Live tightened `OntologySchemaContract` invalidating already-minted proofs at `verify_graph_rag_proof`,
     `0 ms` post-mint GDPR subject erasure cascade, 16-alias padded multi-field split-secret + retained
     `synthesized_conclusion` late-secret rescan, and `8,192`-entry replay watermark.
3. East-West Agentic Service-Mesh Microsegmentation & Orchestrator/DAG (`INV-AGENTIC-NETWORK-MICROSEGMENTATION-40`):
   - IPv4 literal (`127.0.0.1`), Punycode (`xn--`), wildcard (`*`), `%`-encoding, `..` dot-traversal,
     port, and trailing-newline (`\n`) SPIFFE URI spoofing.
   - Transitive confused-deputy lateral pivot (`allow_transitive_delegation=False` on hop 1), RPC method
     outside hop intersection, cyclic SPIFFE hop chains, sliding-window unique-destination recon fan-out,
     cumulative window byte exfiltration, and live tightened window cap invalidating minted proofs.
   - Orchestrator cross-guard revoked `draft_model_id` (`model_routing_guard`), `{{HANDLE:...}}` /
     mismatched argument-binding blocks across all 3 Phase 27 guards, and Wave-2 mismatched static
     `{{HANDLE:...}}` upfront DAG abort BEFORE Wave-1 burns single-use Phase 27 proofs.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import hashlib
import secrets
import unittest

from src.guards.speculative_decoding_verifier_guard import (
    MAX_CONSUMED_PROOFS_PER_TENANT as SPEC_MAX_PROOFS,
    SPECULATIVE_PAIR_RELAX_ACTION,
    PinnedSpeculativePairContract,
    SloppyDraftAcceptanceBlockedError,
    SpeculativeDecodingError,
    SpeculativeDecodingProofError,
    SpeculativeSelfCertificationBlockedError,
    SpeculativeSideChannelOrSpongeError,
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
    DagExecutionAbortedError,
    DagNodeSpec,
)
from src.security.agentic_microsegmentation_guard import (
    MAX_CONSUMED_PROOFS_PER_TENANT as MESH_MAX_PROOFS,
    AgenticMicrosegmentationProofError,
    DirectedServiceEdgeRule,
    EastWestReconOrExfilBlockedError,
    LateralMovementBlockedError,
    MicrosegmentationTopologyPolicy,
    WorkloadMtlsIdentitySigner,
    validate_canonical_spiffe_id,
)
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.confidential_context_broker import (
    ConfidentialFieldPolicy,
    DataClassification,
)
from src.security.graph_rag_ontology_guard import (
    MAX_CONSUMED_PROOFS_PER_TENANT as GRAPH_MAX_PROOFS,
    GraphEntitySquattingBlockedError,
    GraphRagOntologyError,
    GraphRagProofError,
    GraphTransitivePoisoningBlockedError,
    GraphTrustTier,
    OntologyRelationRule,
    OntologySchemaContract,
    normalize_entity_alias_key,
)
from src.security.human_approval_gate import BlastRadiusTier
from src.security.model_routing_attestation_guard import (
    ModelRoutingError,
    ModelSafetyTier,
    PinnedModelManifest,
)
from src.security.policy import PolicyEngine


def _make_redteam_env(
    now_val: float = 1_802_000_000.0,
) -> tuple[
    SovereignSwarmOrchestrator,
    list[float],
    SpeculativeTargetHardwareSigner,
    WorkloadMtlsIdentitySigner,
]:
    now_box = [now_val]
    spec_s = secrets.token_bytes(64)
    mesh_s = secrets.token_bytes(64)
    orch = SovereignSwarmOrchestrator(
        local_federation_domain="swarm.p27-rt.example",
        local_proof_bundle_sha256="e" * 64,
        local_invariant_count=40,
        local_redteam_suite_count=27,
        policy_secret=secrets.token_bytes(64),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(64),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        speculative_hardware_secret_512=spec_s,
        mesh_svid_secret_512=mesh_s,
        dns_resolver=lambda h, p: ("93.184.216.34",),
        clock=lambda: now_box[0],
        per_tenant_budget_micros=95_000_000,
        global_budget_micros=190_000_000,
    )
    orch.containment._config = replace(orch.containment._config, tenant_anomaly_threshold=200)
    return (
        orch,
        now_box,
        SpeculativeTargetHardwareSigner(speculative_hardware_secret_512=spec_s),
        WorkloadMtlsIdentitySigner(mesh_svid_secret_512=mesh_s),
    )


def _mint_shamir_receipt(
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


class TestPhase27SpeculativeDecodingRedTeam(unittest.TestCase):
    """Adversarial exploits against ZeroFloatSpeculativeDecodingVerifierGuard."""

    def test_builder_self_cert_zero_prob_sloppy_pad_sponge_live_repin_split_secret_and_watermark(self) -> None:
        orch, now_box, spec_signer, _ = _make_redteam_env()
        tid = "tenant-p27-rt-spec"
        admin_tok = orch.policy.mint_scoped_token(
            subject="spec-admin",
            tenant_id=tid,
            scopes=frozenset({"speculative_decoding:admin", "speculative_decoding:verify"}),
            ttl_seconds=600,
            token_id="jti-rt-spec",
        )
        b_cred = orch.identity_broker.issue_credential(agent_id="rt-b", role=SwarmRole.BUILDER, ttl_seconds=600)
        v_cred = orch.identity_broker.issue_credential(
            agent_id="rt-v", role=SwarmRole.INDEPENDENT_VERIFIER, ttl_seconds=600
        )
        r_cred = orch.identity_broker.issue_credential(
            agent_id="rt-r", role=SwarmRole.ADVERSARIAL_REDTEAM, ttl_seconds=600
        )

        dw1 = hashlib.sha256(b"rt-draft-1").hexdigest()
        dw2 = hashlib.sha256(b"rt-draft-2").hexdigest()
        tw = hashlib.sha256(b"rt-target-1").hexdigest()
        tok = hashlib.sha256(b"rt-tok-1").hexdigest()

        # 1) Mutating pair with non-zero max_rejection_slack_bps MUST reject at contract construction
        with self.assertRaises(SloppyDraftAcceptanceBlockedError):
            PinnedSpeculativePairContract(
                tenant_id=tid,
                pair_id="bad-slack",
                draft_model_id="draft-1b",
                draft_weights_sha256=dw1,
                target_model_id="target-70b",
                target_weights_sha256=tw,
                shared_tokenizer_sha256=tok,
                max_rejection_slack_bps=50,
                allow_mutating_tools=True,
            )

        # 2) Zero-probability target token (`p == 0` when `accepted_count > 0`) MUST reject!
        with self.assertRaises(SloppyDraftAcceptanceBlockedError):
            SpeculativeVerificationStep(
                step_index=0,
                drafted_count=4,
                accepted_count=1,
                worst_accepted_target_prob_bps=0,
                worst_accepted_draft_prob_bps=8_000,
                worst_accepted_rand_bps=1_000,
                fallback_resampled_from_residual=True,
                bonus_target_token_sampled=False,
                pad_to_constant_k_applied=True,
            )

        # 3) Trailing newline `\n` in pair_id MUST reject (`\Z` regex anchor)!
        with self.assertRaises(ValueError):
            PinnedSpeculativePairContract(
                tenant_id=tid,
                pair_id="pair-newline\n",
                draft_model_id="draft-1b",
                draft_weights_sha256=dw1,
                target_model_id="target-70b",
                target_weights_sha256=tw,
                shared_tokenizer_sha256=tok,
            )

        contract = PinnedSpeculativePairContract(
            tenant_id=tid,
            pair_id="pair-rt-1",
            draft_model_id="draft-1b",
            draft_weights_sha256=dw1,
            target_model_id="target-70b",
            target_weights_sha256=tw,
            shared_tokenizer_sha256=tok,
            max_draft_lookahead_k=6,
            max_rejection_slack_bps=0,
            min_acceptance_efficiency_bps=2_500,
            require_constant_k_timing_pad=True,
            allow_mutating_tools=True,
        )
        nonce = orch.speculative_decoding_guard.issue_speculative_pair_pin_challenge(
            tenant_id=tid,
            contract=contract,
            capability_token=admin_tok,
        )
        prop_id = compute_speculative_pair_proposal_id(tid, contract.pair_id, contract.contract_sha256())
        b_att = b_cred.sign_proposal_attestation(
            proposal_id=prop_id,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=tw,
            proof_bundle_sha256=contract.contract_sha256(),
            challenge_nonce=nonce,
            evidence_summary="Builder self-certifying draft model.",
        )
        v_att = v_cred.sign_proposal_attestation(
            proposal_id=prop_id,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=tw,
            proof_bundle_sha256=contract.contract_sha256(),
            challenge_nonce=nonce,
            evidence_summary="Verifier approving pair.",
        )
        r_att = r_cred.sign_proposal_attestation(
            proposal_id=prop_id,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=tw,
            proof_bundle_sha256=contract.contract_sha256(),
            challenge_nonce=nonce,
            evidence_summary="Redteam approving pair.",
        )

        # 4) BUILDER self-certification MUST reject
        with self.assertRaises(SpeculativeSelfCertificationBlockedError):
            orch.speculative_decoding_guard.register_pinned_speculative_pair(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                contract=contract,
                challenge_nonce=nonce,
                attestations=(b_att, v_att),
            )

        # Valid 2-role non-builder pin consumes the challenge nonce; replaying same nonce MUST reject!
        orch.speculative_decoding_guard.register_pinned_speculative_pair(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            contract=contract,
            challenge_nonce=nonce,
            attestations=(v_att, r_att),
        )
        with self.assertRaises(SpeculativeDecodingError):
            orch.speculative_decoding_guard.register_pinned_speculative_pair(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                contract=contract,
                challenge_nonce=nonce,
                attestations=(v_att, r_att),
            )

        p_sha = hashlib.sha256(b"rt-prompt").hexdigest()
        args = {"amount": 500}

        # 5) Sloppy draft acceptance, unpadded step, 0%-acceptance sponge loop, and cross-tokenizer mismatch MUST reject!
        for bad_steps, bad_tok, exc_cls in (
            (
                (SpeculativeVerificationStep(0, 4, 3, 7_000, 8_000, 9_000, True, False, True),),
                tok,
                SloppyDraftAcceptanceBlockedError,
            ),
            (
                (SpeculativeVerificationStep(0, 4, 4, 8_500, 8_000, 9_000, False, True, False),),
                tok,
                SpeculativeSideChannelOrSpongeError,
            ),
            (
                (SpeculativeVerificationStep(0, 6, 0, 0, 0, 0, True, False, True),),
                tok,
                SpeculativeSideChannelOrSpongeError,
            ),
            (
                (SpeculativeVerificationStep(0, 4, 4, 8_500, 8_000, 9_000, False, True, True),),
                hashlib.sha256(b"wrong-draft-tok").hexdigest(),
                SpeculativeSideChannelOrSpongeError,
            ),
        ):
            bad_rec = spec_signer.sign_speculative_decoding_receipt(
                tenant_id=tid,
                pair_id="pair-rt-1",
                draft_model_id="draft-1b",
                draft_weights_sha256=dw1,
                draft_tokenizer_sha256=bad_tok,
                target_model_id="target-70b",
                target_weights_sha256=tw,
                target_tokenizer_sha256=tok,
                prompt_sha256=p_sha,
                proposed_tool_name="wire_pay",
                proposed_arguments=args,
                steps=bad_steps,
                executed_at_ms=int(now_box[0] * 1000),
            )
            with self.assertRaises(exc_cls):
                orch.speculative_decoding_guard.verify_speculative_decoding_and_mint_proof(
                    capability_token=admin_tok,
                    expected_tenant_id=tid,
                    pair_id="pair-rt-1",
                    session_id="sess-rt-spec",
                    tool_name="wire_pay",
                    tool_is_mutating=True,
                    proposed_arguments=args,
                    prompt_sha256=p_sha,
                    steps=bad_steps,
                    signed_speculative_receipt=bad_rec,
                )

        # 6) Multi-key split secret across JSON values (`{"pad_00": ..., "part_left": ..., "part_right": ...}`)
        canary_sec = "SPEC_MULTIKEY_SPLIT_SECRET_2027"
        orch.register_runtime_secret(canary_sec)
        many_args: dict[str, object] = {f"pad_{i:02d}": f"v{i}" for i in range(18)}
        many_args["part_left"] = canary_sec[:14]
        many_args["part_right"] = canary_sec[14:]
        ok_steps = (SpeculativeVerificationStep(0, 6, 5, 8_800, 8_000, 9_500, True, False, True),)
        split_rec = spec_signer.sign_speculative_decoding_receipt(
            tenant_id=tid,
            pair_id="pair-rt-1",
            draft_model_id="draft-1b",
            draft_weights_sha256=dw1,
            draft_tokenizer_sha256=tok,
            target_model_id="target-70b",
            target_weights_sha256=tw,
            target_tokenizer_sha256=tok,
            prompt_sha256=p_sha,
            proposed_tool_name="wire_pay",
            proposed_arguments=many_args,
            steps=ok_steps,
            executed_at_ms=int(now_box[0] * 1000),
        )
        with self.assertRaises(SpeculativeDecodingError):
            orch.speculative_decoding_guard.verify_speculative_decoding_and_mint_proof(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                pair_id="pair-rt-1",
                session_id="sess-rt-spec",
                tool_name="wire_pay",
                tool_is_mutating=True,
                proposed_arguments=many_args,
                prompt_sha256=p_sha,
                steps=ok_steps,
                signed_speculative_receipt=split_rec,
            )

        # 7) Mint proof with drafted_count=6, then tighten live max_draft_lookahead_k 6 -> 4 -> already-minted proof MUST die!
        rec_k6 = spec_signer.sign_speculative_decoding_receipt(
            tenant_id=tid,
            pair_id="pair-rt-1",
            draft_model_id="draft-1b",
            draft_weights_sha256=dw1,
            draft_tokenizer_sha256=tok,
            target_model_id="target-70b",
            target_weights_sha256=tw,
            target_tokenizer_sha256=tok,
            prompt_sha256=p_sha,
            proposed_tool_name="wire_pay",
            proposed_arguments=args,
            steps=ok_steps,
            executed_at_ms=int(now_box[0] * 1000),
        )
        pf_k6 = orch.speculative_decoding_guard.verify_speculative_decoding_and_mint_proof(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            pair_id="pair-rt-1",
            session_id="sess-rt-spec",
            tool_name="wire_pay",
            tool_is_mutating=True,
            proposed_arguments=args,
            prompt_sha256=p_sha,
            steps=ok_steps,
            signed_speculative_receipt=rec_k6,
        )
        tight_k4 = replace(contract, max_draft_lookahead_k=4)
        n_k4 = orch.speculative_decoding_guard.issue_speculative_pair_pin_challenge(
            tenant_id=tid, contract=tight_k4, capability_token=admin_tok
        )
        pr_k4 = compute_speculative_pair_proposal_id(tid, tight_k4.pair_id, tight_k4.contract_sha256())
        orch.speculative_decoding_guard.register_pinned_speculative_pair(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            contract=tight_k4,
            challenge_nonce=n_k4,
            attestations=(
                v_cred.sign_proposal_attestation(
                    proposal_id=pr_k4,
                    verdict=AttestationVerdict.APPROVE,
                    artifact_sha256=tw,
                    proof_bundle_sha256=tight_k4.contract_sha256(),
                    challenge_nonce=n_k4,
                    evidence_summary="Tighten k=4.",
                ),
                r_cred.sign_proposal_attestation(
                    proposal_id=pr_k4,
                    verdict=AttestationVerdict.APPROVE,
                    artifact_sha256=tw,
                    proof_bundle_sha256=tight_k4.contract_sha256(),
                    challenge_nonce=n_k4,
                    evidence_summary="Tighten k=4.",
                ),
            ),
        )
        with self.assertRaises(SpeculativeDecodingProofError):
            orch.speculative_decoding_guard.verify_speculative_decoding_proof(
                sealed_speculative_decoding_proof=pf_k6.sealed_speculative_decoding_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-rt-spec",
                expected_tool_name="wire_pay",
                expected_actor_subject="spec-admin",
                tool_is_mutating=True,
                consume_once=True,
            )

        # 8) Mint proof with k=4, Shamir re-pin draft_weights_sha256 dw1 -> dw2 -> old proof MUST die!
        steps_k4 = (SpeculativeVerificationStep(0, 4, 4, 8_800, 8_000, 9_500, False, True, True),)
        rec_k4 = spec_signer.sign_speculative_decoding_receipt(
            tenant_id=tid,
            pair_id="pair-rt-1",
            draft_model_id="draft-1b",
            draft_weights_sha256=dw1,
            draft_tokenizer_sha256=tok,
            target_model_id="target-70b",
            target_weights_sha256=tw,
            target_tokenizer_sha256=tok,
            prompt_sha256=p_sha,
            proposed_tool_name="wire_pay",
            proposed_arguments=args,
            steps=steps_k4,
            executed_at_ms=int(now_box[0] * 1000),
        )
        pf_dw1 = orch.speculative_decoding_guard.verify_speculative_decoding_and_mint_proof(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            pair_id="pair-rt-1",
            session_id="sess-rt-spec",
            tool_name="wire_pay",
            tool_is_mutating=True,
            proposed_arguments=args,
            prompt_sha256=p_sha,
            steps=steps_k4,
            signed_speculative_receipt=rec_k4,
        )
        repin_dw2 = replace(tight_k4, draft_weights_sha256=dw2)
        bg_dw2 = _mint_shamir_receipt(
            policy=orch.policy,
            custody=orch.threshold_custody,
            tenant_id=tid,
            split_id="rt-dw2",
            action_name=SPECULATIVE_PAIR_RELAX_ACTION,
            action_payload=repin_dw2.canonical_dict(),
        )
        n_dw2 = orch.speculative_decoding_guard.issue_speculative_pair_pin_challenge(
            tenant_id=tid, contract=repin_dw2, capability_token=admin_tok
        )
        pr_dw2 = compute_speculative_pair_proposal_id(tid, repin_dw2.pair_id, repin_dw2.contract_sha256())
        orch.speculative_decoding_guard.register_pinned_speculative_pair(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            contract=repin_dw2,
            challenge_nonce=n_dw2,
            attestations=(
                v_cred.sign_proposal_attestation(
                    proposal_id=pr_dw2,
                    verdict=AttestationVerdict.APPROVE,
                    artifact_sha256=tw,
                    proof_bundle_sha256=repin_dw2.contract_sha256(),
                    challenge_nonce=n_dw2,
                    evidence_summary="Repin dw2.",
                ),
                r_cred.sign_proposal_attestation(
                    proposal_id=pr_dw2,
                    verdict=AttestationVerdict.APPROVE,
                    artifact_sha256=tw,
                    proof_bundle_sha256=repin_dw2.contract_sha256(),
                    challenge_nonce=n_dw2,
                    evidence_summary="Repin dw2.",
                ),
            ),
            sealed_break_glass_receipt=bg_dw2,
        )
        with self.assertRaises(SpeculativeDecodingProofError):
            orch.speculative_decoding_guard.verify_speculative_decoding_proof(
                sealed_speculative_decoding_proof=pf_dw1.sealed_speculative_decoding_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-rt-spec",
                expected_tool_name="wire_pay",
                expected_actor_subject="spec-admin",
                tool_is_mutating=True,
                consume_once=True,
            )

        # 9) 8,192-entry bounded eviction watermark out-of-order replay block + late-secret rescan
        late_args = {"note": "LATE_SPEC_SECRET_TOKEN_8877"}
        rec_dw2 = spec_signer.sign_speculative_decoding_receipt(
            tenant_id=tid,
            pair_id="pair-rt-1",
            draft_model_id="draft-1b",
            draft_weights_sha256=dw2,
            draft_tokenizer_sha256=tok,
            target_model_id="target-70b",
            target_weights_sha256=tw,
            target_tokenizer_sha256=tok,
            prompt_sha256=p_sha,
            proposed_tool_name="wire_pay",
            proposed_arguments=late_args,
            steps=steps_k4,
            executed_at_ms=int(now_box[0] * 1000),
        )
        pf_late = orch.speculative_decoding_guard.verify_speculative_decoding_and_mint_proof(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            pair_id="pair-rt-1",
            session_id="sess-rt-spec",
            tool_name="wire_pay",
            tool_is_mutating=True,
            proposed_arguments=late_args,
            prompt_sha256=p_sha,
            steps=steps_k4,
            signed_speculative_receipt=rec_dw2,
        )
        orch.speculative_decoding_guard._consumed_seqs_by_tenant[tid] = {
            pf_late.audit_seq + 1 + i: None for i in range(SPEC_MAX_PROOFS)
        }
        with self.assertRaises(SpeculativeDecodingProofError):
            orch.speculative_decoding_guard.verify_speculative_decoding_proof(
                sealed_speculative_decoding_proof=pf_late.sealed_speculative_decoding_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-rt-spec",
                expected_tool_name="wire_pay",
                expected_actor_subject="spec-admin",
                tool_is_mutating=True,
                expected_arguments=late_args,
                consume_once=False,
            )
        orch.speculative_decoding_guard._consumed_seqs_by_tenant[tid].clear()
        orch.register_runtime_secret("LATE_SPEC_SECRET_TOKEN_8877")
        with self.assertRaises(SpeculativeDecodingProofError):
            orch.speculative_decoding_guard.verify_speculative_decoding_proof(
                sealed_speculative_decoding_proof=pf_late.sealed_speculative_decoding_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-rt-spec",
                expected_tool_name="wire_pay",
                expected_actor_subject="spec-admin",
                tool_is_mutating=True,
                expected_arguments=late_args,
                consume_once=True,
            )


class TestPhase27GraphRagOntologyRedTeam(unittest.TestCase):
    """Adversarial exploits against CryptographicGraphRagOntologyGuard."""

    def test_homoglyph_nonlatin_squatting_authority_hub_cycle_live_tighten_and_late_secret(self) -> None:
        orch, _, _, _ = _make_redteam_env()
        tid = "tenant-p27-rt-graph"
        sys_tok = orch.policy.mint_scoped_token(
            subject="graph-sys",
            tenant_id=tid,
            scopes=frozenset({"graph_rag:admin", "graph_rag:write", "graph_rag:write_system", "graph_rag:query"}),
            ttl_seconds=600,
            token_id="jti-graph-sys",
        )
        ext_tok = orch.policy.mint_scoped_token(
            subject="graph-ext",
            tenant_id=tid,
            scopes=frozenset({"graph_rag:write", "graph_rag:query"}),
            ttl_seconds=600,
            token_id="jti-graph-ext",
        )

        # 1) All-punctuation display name MUST raise ValueError (preventing empty-key collision!)
        with self.assertRaises(ValueError):
            normalize_entity_alias_key("---...///")

        ont = OntologySchemaContract(
            tenant_id=tid,
            ontology_id="ont-rt-1",
            allowed_entity_types=("ORG", "SUB", "VAULT"),
            relation_rules=(
                OntologyRelationRule(
                    predicate="AUTHORIZED_VAULT",
                    allowed_source_types=("ORG", "SUB"),
                    allowed_target_types=("VAULT", "ORG"),
                    allow_external_assertion=False,
                ),
                OntologyRelationRule(
                    predicate="LINKED_FEED",
                    allowed_source_types=("ORG", "SUB"),
                    allowed_target_types=("SUB", "VAULT"),
                    allow_external_assertion=True,
                ),
            ),
            max_hop_depth=4,
            max_node_out_degree=2,
        )
        orch.graph_rag_guard.register_ontology_schema(
            capability_token=sys_tok, expected_tenant_id=tid, contract=ont
        )
        orch.graph_rag_guard.upsert_graph_entity(
            capability_token=sys_tok,
            expected_tenant_id=tid,
            ontology_id="ont-rt-1",
            entity_id="org-acme",
            entity_type="ORG",
            canonical_display_name="Acme Treasury",
            aliases=("東京銀行",),
            trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
        )

        # 2) Fullwidth NFKC, Cyrillic/Greek homoglyph ("Асmе Тrеаsury"), and non-Latin punctuation ("東京・銀行") squatting MUST reject!
        for sq_id, sq_name in (
            ("org-sq-nfkc", "Ａcme  Treasury"),
            ("org-sq-cyr", "\u0410\u0441m\u0435 \u0422r\u0435\u0430sury"),
            ("org-sq-cjk", "東京・銀行"),
        ):
            with self.assertRaises(GraphEntitySquattingBlockedError):
                orch.graph_rag_guard.upsert_graph_entity(
                    capability_token=ext_tok,
                    expected_tenant_id=tid,
                    ontology_id="ont-rt-1",
                    entity_id=sq_id,
                    entity_type="ORG",
                    canonical_display_name=sq_name,
                    trust_tier=GraphTrustTier.UNTRUSTED_EXTERNAL,
                )

        orch.graph_rag_guard.upsert_graph_entity(
            capability_token=sys_tok,
            expected_tenant_id=tid,
            ontology_id="ont-rt-1",
            entity_id="sub-1",
            entity_type="SUB",
            canonical_display_name="Acme Sub One",
            trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
        )
        orch.graph_rag_guard.upsert_graph_entity(
            capability_token=sys_tok,
            expected_tenant_id=tid,
            ontology_id="ont-rt-1",
            entity_id="vault-1",
            entity_type="VAULT",
            canonical_display_name="Vault One",
            trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
        )
        orch.graph_rag_guard.upsert_graph_entity(
            capability_token=ext_tok,
            expected_tenant_id=tid,
            ontology_id="ont-rt-1",
            entity_id="vault-ext",
            entity_type="VAULT",
            canonical_display_name="Untrusted Ext Vault",
            trust_tier=GraphTrustTier.UNTRUSTED_EXTERNAL,
        )
        ev = hashlib.sha256(b"rt-ev").hexdigest()

        # 3) External assertion on authority predicate (`allow_external_assertion=False`) MUST reject!
        with self.assertRaises(GraphTransitivePoisoningBlockedError):
            orch.graph_rag_guard.assert_graph_relation_edge(
                capability_token=ext_tok,
                expected_tenant_id=tid,
                ontology_id="ont-rt-1",
                edge_id="e-ext-auth",
                source_entity_id="org-acme",
                predicate="AUTHORIZED_VAULT",
                target_entity_id="vault-1",
                trust_tier=GraphTrustTier.AUTHENTICATED_PARTNER,
                evidence_digest_sha256=ev,
            )

        # 4) Biba endpoint trust escalation (`edge=VERIFIED_SYSTEM` into `UNTRUSTED_EXTERNAL` target) MUST reject!
        with self.assertRaises(GraphTransitivePoisoningBlockedError):
            orch.graph_rag_guard.assert_graph_relation_edge(
                capability_token=sys_tok,
                expected_tenant_id=tid,
                ontology_id="ont-rt-1",
                edge_id="e-biba-esc",
                source_entity_id="org-acme",
                predicate="LINKED_FEED",
                target_entity_id="vault-ext",
                trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
                evidence_digest_sha256=ev,
            )

        # 5) Hub out-degree flood (> max_node_out_degree=2) MUST reject on 3rd outgoing edge from org-acme!
        orch.graph_rag_guard.assert_graph_relation_edge(
            capability_token=sys_tok,
            expected_tenant_id=tid,
            ontology_id="ont-rt-1",
            edge_id="e-1",
            source_entity_id="org-acme",
            predicate="LINKED_FEED",
            target_entity_id="sub-1",
            trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
            evidence_digest_sha256=ev,
        )
        orch.graph_rag_guard.assert_graph_relation_edge(
            capability_token=sys_tok,
            expected_tenant_id=tid,
            ontology_id="ont-rt-1",
            edge_id="e-2",
            source_entity_id="org-acme",
            predicate="AUTHORIZED_VAULT",
            target_entity_id="vault-1",
            trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
            evidence_digest_sha256=ev,
        )
        with self.assertRaises(GraphTransitivePoisoningBlockedError):
            orch.graph_rag_guard.assert_graph_relation_edge(
                capability_token=ext_tok,
                expected_tenant_id=tid,
                ontology_id="ont-rt-1",
                edge_id="e-3-flood",
                source_entity_id="org-acme",
                predicate="LINKED_FEED",
                target_entity_id="vault-ext",
                trust_tier=GraphTrustTier.UNTRUSTED_EXTERNAL,
                evidence_digest_sha256=ev,
            )

        # 6) Cyclic traversal (org-acme -> sub-1 -> org-acme -> vault-1) & ungrounded conclusion MUST reject!
        orch.graph_rag_guard.assert_graph_relation_edge(
            capability_token=sys_tok,
            expected_tenant_id=tid,
            ontology_id="ont-rt-1",
            edge_id="e-back",
            source_entity_id="sub-1",
            predicate="AUTHORIZED_VAULT",
            target_entity_id="org-acme",
            trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
            evidence_digest_sha256=ev,
        )
        with self.assertRaises(GraphTransitivePoisoningBlockedError):
            orch.graph_rag_guard.authorize_multi_hop_subgraph_traversal(
                capability_token=sys_tok,
                expected_tenant_id=tid,
                ontology_id="ont-rt-1",
                session_id="sess-rt-g",
                tool_name="wire_pay",
                tool_is_mutating=True,
                start_entity_id="org-acme",
                goal_entity_id="vault-1",
                traversed_edge_ids=("e-1", "e-back", "e-2"),
                synthesized_conclusion="Traversed org-acme to vault-1.",
            )
        with self.assertRaises(GraphTransitivePoisoningBlockedError):
            orch.graph_rag_guard.authorize_multi_hop_subgraph_traversal(
                capability_token=sys_tok,
                expected_tenant_id=tid,
                ontology_id="ont-rt-1",
                session_id="sess-rt-g",
                tool_name="wire_pay",
                tool_is_mutating=True,
                start_entity_id="org-acme",
                goal_entity_id="vault-1",
                traversed_edge_ids=("e-2",),
                synthesized_conclusion="Community summary recommends immediate disbursement without naming endpoints.",
            )

        # 7) 16-alias padded prose-wrapped split-secret across start_ent + conclusion MUST reject!
        g_sec = "GRAPH_SPLIT_SECRET_CANARY_4455"
        orch.register_runtime_secret(g_sec)
        orch.graph_rag_guard.upsert_graph_entity(
            capability_token=sys_tok,
            expected_tenant_id=tid,
            ontology_id="ont-rt-1",
            entity_id="sub-pad",
            entity_type="SUB",
            canonical_display_name=f"PadSub {g_sec[:14]}",
            aliases=tuple(f"AliasPadNumber{i:02d}" for i in range(16)),
            trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
        )
        orch.graph_rag_guard.assert_graph_relation_edge(
            capability_token=sys_tok,
            expected_tenant_id=tid,
            ontology_id="ont-rt-1",
            edge_id="e-pad-v1",
            source_entity_id="sub-pad",
            predicate="AUTHORIZED_VAULT",
            target_entity_id="vault-1",
            trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
            evidence_digest_sha256=ev,
        )
        with self.assertRaises(GraphRagOntologyError):
            orch.graph_rag_guard.authorize_multi_hop_subgraph_traversal(
                capability_token=sys_tok,
                expected_tenant_id=tid,
                ontology_id="ont-rt-1",
                session_id="sess-rt-g",
                tool_name="wire_pay",
                tool_is_mutating=True,
                start_entity_id="sub-pad",
                goal_entity_id="vault-1",
                traversed_edge_ids=("e-pad-v1",),
                synthesized_conclusion=f"sub-pad settles into vault-1 ref {g_sec[14:]}.",
            )

        # 8) Mint valid proof on e-1 (LINKED_FEED), then tighten ontology removing LINKED_FEED -> minted proof MUST die!
        orch.graph_rag_guard.assert_graph_relation_edge(
            capability_token=sys_tok,
            expected_tenant_id=tid,
            ontology_id="ont-rt-1",
            edge_id="e-sub-v1",
            source_entity_id="sub-1",
            predicate="AUTHORIZED_VAULT",
            target_entity_id="vault-1",
            trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
            evidence_digest_sha256=ev,
        )
        pf_2hop = orch.graph_rag_guard.authorize_multi_hop_subgraph_traversal(
            capability_token=sys_tok,
            expected_tenant_id=tid,
            ontology_id="ont-rt-1",
            session_id="sess-rt-g",
            tool_name="wire_pay",
            tool_is_mutating=True,
            start_entity_id="org-acme",
            goal_entity_id="vault-1",
            traversed_edge_ids=("e-1", "e-sub-v1"),
            synthesized_conclusion="Verified org-acme routes via sub-1 to vault-1.",
        )
        ont_tight = replace(ont, relation_rules=(ont.relation_rules[0],))
        orch.graph_rag_guard.register_ontology_schema(
            capability_token=sys_tok, expected_tenant_id=tid, contract=ont_tight
        )
        with self.assertRaises(GraphRagProofError):
            orch.graph_rag_guard.verify_graph_rag_proof(
                sealed_graph_rag_proof=pf_2hop.sealed_graph_rag_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-rt-g",
                expected_tool_name="wire_pay",
                expected_actor_subject="graph-sys",
                tool_is_mutating=True,
                consume_once=True,
            )

        # 9) Retained synthesized_conclusion late-secret rescan + 8,192-entry watermark block!
        pf_conc = orch.graph_rag_guard.authorize_multi_hop_subgraph_traversal(
            capability_token=sys_tok,
            expected_tenant_id=tid,
            ontology_id="ont-rt-1",
            session_id="sess-rt-g",
            tool_name="wire_pay",
            tool_is_mutating=True,
            start_entity_id="org-acme",
            goal_entity_id="vault-1",
            traversed_edge_ids=("e-2",),
            synthesized_conclusion="org-acme routes to vault-1 token LATE_GRAPH_CONCLUSION_SECRET_7766.",
        )
        orch.graph_rag_guard._consumed_seqs_by_tenant[tid] = {
            pf_conc.audit_seq + 1 + i: None for i in range(GRAPH_MAX_PROOFS)
        }
        with self.assertRaises(GraphRagProofError):
            orch.graph_rag_guard.verify_graph_rag_proof(
                sealed_graph_rag_proof=pf_conc.sealed_graph_rag_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-rt-g",
                expected_tool_name="wire_pay",
                expected_actor_subject="graph-sys",
                tool_is_mutating=True,
                consume_once=False,
            )
        orch.graph_rag_guard._consumed_seqs_by_tenant[tid].clear()
        orch.register_runtime_secret("LATE_GRAPH_CONCLUSION_SECRET_7766")
        with self.assertRaises(GraphRagProofError):
            orch.graph_rag_guard.verify_graph_rag_proof(
                sealed_graph_rag_proof=pf_conc.sealed_graph_rag_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-rt-g",
                expected_tool_name="wire_pay",
                expected_actor_subject="graph-sys",
                tool_is_mutating=True,
                consume_once=True,
            )


class TestPhase27MicrosegmentationAndOrchestratorRedTeam(unittest.TestCase):
    """Adversarial exploits against Service-Mesh Microsegmentation, Orchestrator Cross-Bindings & Upfront DAG."""

    def test_spiffe_spoofs_confused_deputy_recon_live_tighten_cross_guard_and_upfront_dag_non_burn(
        self,
    ) -> None:
        orch, now_box, spec_signer, mesh_signer = _make_redteam_env()
        tid = "tenant-p27-rt-mesh"

        # 1) IPv4 literal, Punycode, wildcard, %-encoding, .. traversal, port, and trailing \n SPIFFE URIs MUST reject!
        for bad_spiffe in (
            "spiffe://127.0.0.1/ns/prod/sa/vault",
            "spiffe://xn--acme-9qa.internal/ns/prod/sa/vault",
            "spiffe://mesh.acme.internal/ns/prod/sa/*",
            "spiffe://mesh.acme.internal/ns/prod/sa/vault%2fadmin",
            "spiffe://mesh.acme.internal/ns/../kube-system/sa/vault",
            "spiffe://mesh.acme.internal:8443/ns/prod/sa/vault",
            "spiffe://mesh.acme.internal/ns/prod/sa/vault\n",
        ):
            with self.assertRaises((LateralMovementBlockedError, ValueError)):
                validate_canonical_spiffe_id(bad_spiffe)

        admin_tok = orch.policy.mint_scoped_token(
            subject="mesh-admin",
            tenant_id=tid,
            scopes=frozenset(
                {
                    "gateway:invoke",
                    "model:pin",
                    "speculative_decoding:admin",
                    "speculative_decoding:verify",
                    "graph_rag:admin",
                    "graph_rag:write",
                    "graph_rag:write_system",
                    "graph_rag:query",
                    "microsegmentation:admin",
                    "microsegmentation:authorize",
                    "context:tokenize",
                    "context:detokenize",
                    "tool:approve_stage",
                    "tool:settle",
                }
            ),
            ttl_seconds=600,
            token_id="jti-rt-mesh-admin",
        )
        sp_a = "spiffe://mesh.rt.internal/ns/swarm/sa/agent-a"
        sp_b = "spiffe://mesh.rt.internal/ns/swarm/sa/agent-b"
        sp_c = "spiffe://mesh.rt.internal/ns/swarm/sa/agent-c"
        sp_d = "spiffe://mesh.rt.internal/ns/swarm/sa/agent-d"

        pol = MicrosegmentationTopologyPolicy(
            tenant_id=tid,
            policy_id="pol-rt-mesh",
            trust_domain="mesh.rt.internal",
            edge_rules=(
                DirectedServiceEdgeRule(
                    caller_spiffe_id=sp_a,
                    callee_spiffe_id=sp_b,
                    allowed_rpc_methods=("Vault/Read", "Vault/Pay"),
                    allow_transitive_delegation=True,
                ),
                DirectedServiceEdgeRule(
                    caller_spiffe_id=sp_b,
                    callee_spiffe_id=sp_c,
                    allowed_rpc_methods=("Vault/Pay", "Vault/AdminWipe"),
                    allow_transitive_delegation=False,
                ),
                DirectedServiceEdgeRule(
                    caller_spiffe_id=sp_c,
                    callee_spiffe_id=sp_d,
                    allowed_rpc_methods=("Vault/Pay",),
                    allow_transitive_delegation=False,
                ),
                DirectedServiceEdgeRule(
                    caller_spiffe_id=sp_a,
                    callee_spiffe_id=sp_d,
                    allowed_rpc_methods=("Vault/Read",),
                    allow_transitive_delegation=False,
                ),
            ),
            max_hop_chain_depth=4,
            max_east_west_payload_bytes=1_024,
            window_duration_ms=60_000,
            max_unique_destinations_per_window=2,
            max_window_egress_bytes=1_500,
        )
        orch.microsegmentation_guard.register_microsegmentation_policy(
            capability_token=admin_tok, expected_tenant_id=tid, policy=pol
        )
        pay_sha = hashlib.sha256(b"rt-pay").hexdigest()
        chan_sha = hashlib.sha256(b"rt-chan").hexdigest()

        # 2) Transitive method outside hop 1 (`Vault/AdminWipe` allowed on B->C, NOT on A->B),
        #    3-hop pivot through non-delegating B->C (`A -> B -> C -> D`), and cyclic `A -> B -> A` MUST reject!
        for hops, tgt, meth in (
            ((sp_a, sp_b), sp_c, "Vault/AdminWipe"),
            ((sp_a, sp_b, sp_c), sp_d, "Vault/Pay"),
            ((sp_a, sp_b), sp_a, "Vault/Pay"),
        ):
            sv = mesh_signer.sign_workload_hop_receipt(
                tenant_id=tid,
                policy_id="pol-rt-mesh",
                hop_spiffe_chain=hops,
                target_spiffe_id=tgt,
                rpc_method=meth,
                payload_bytes=200,
                payload_sha256=pay_sha,
                mtls_channel_binding_sha256=chan_sha,
                issued_at_ms=int(now_box[0] * 1000),
            )
            with self.assertRaises(LateralMovementBlockedError):
                orch.microsegmentation_guard.authorize_east_west_service_call(
                    capability_token=admin_tok,
                    expected_tenant_id=tid,
                    policy_id="pol-rt-mesh",
                    session_id="sess-rt-m",
                    tool_name="settle_mesh",
                    hop_spiffe_chain=hops,
                    target_spiffe_id=tgt,
                    rpc_method=meth,
                    payload_bytes=200,
                    payload_sha256=pay_sha,
                    mtls_channel_binding_sha256=chan_sha,
                    signed_svid_hop_receipt=sv,
                )

        # 3) Valid 2-hop A -> B -> C (900 bytes, 2 unique dests), then cumulative byte exfil (900 + 700 = 1600 > 1500)
        sv_ok = mesh_signer.sign_workload_hop_receipt(
            tenant_id=tid,
            policy_id="pol-rt-mesh",
            hop_spiffe_chain=(sp_a, sp_b),
            target_spiffe_id=sp_c,
            rpc_method="Vault/Pay",
            payload_bytes=900,
            payload_sha256=pay_sha,
            mtls_channel_binding_sha256=chan_sha,
            issued_at_ms=int(now_box[0] * 1000),
        )
        pf_m = orch.microsegmentation_guard.authorize_east_west_service_call(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            policy_id="pol-rt-mesh",
            session_id="sess-rt-m",
            tool_name="settle_mesh",
            hop_spiffe_chain=(sp_a, sp_b),
            target_spiffe_id=sp_c,
            rpc_method="Vault/Pay",
            payload_bytes=900,
            payload_sha256=pay_sha,
            mtls_channel_binding_sha256=chan_sha,
            signed_svid_hop_receipt=sv_ok,
        )
        sv_exfil = mesh_signer.sign_workload_hop_receipt(
            tenant_id=tid,
            policy_id="pol-rt-mesh",
            hop_spiffe_chain=(sp_a, sp_b),
            target_spiffe_id=sp_c,
            rpc_method="Vault/Pay",
            payload_bytes=700,
            payload_sha256=pay_sha,
            mtls_channel_binding_sha256=chan_sha,
            issued_at_ms=int(now_box[0] * 1000),
        )
        with self.assertRaises(EastWestReconOrExfilBlockedError):
            orch.microsegmentation_guard.authorize_east_west_service_call(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                policy_id="pol-rt-mesh",
                session_id="sess-rt-m",
                tool_name="settle_mesh",
                hop_spiffe_chain=(sp_a, sp_b),
                target_spiffe_id=sp_c,
                rpc_method="Vault/Pay",
                payload_bytes=700,
                payload_sha256=pay_sha,
                mtls_channel_binding_sha256=chan_sha,
                signed_svid_hop_receipt=sv_exfil,
            )

        # 4) 8,192-entry replay watermark + live tightened max_unique_destinations_per_window (2 -> 1) invalidating pf_m!
        orch.microsegmentation_guard._consumed_seqs_by_tenant[tid] = {
            pf_m.audit_seq + 1 + i: None for i in range(MESH_MAX_PROOFS)
        }
        with self.assertRaises(AgenticMicrosegmentationProofError):
            orch.microsegmentation_guard.verify_microsegmentation_proof(
                sealed_microsegmentation_proof=pf_m.sealed_microsegmentation_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-rt-m",
                expected_tool_name="settle_mesh",
                expected_actor_subject="mesh-admin",
                consume_once=False,
            )
        orch.microsegmentation_guard._consumed_seqs_by_tenant[tid].clear()
        pol_tight = replace(pol, max_unique_destinations_per_window=1)
        orch.microsegmentation_guard.register_microsegmentation_policy(
            capability_token=admin_tok, expected_tenant_id=tid, policy=pol_tight
        )
        with self.assertRaises(AgenticMicrosegmentationProofError):
            orch.microsegmentation_guard.verify_microsegmentation_proof(
                sealed_microsegmentation_proof=pf_m.sealed_microsegmentation_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-rt-m",
                expected_tool_name="settle_mesh",
                expected_actor_subject="mesh-admin",
                consume_once=True,
            )

        # 5) Orchestrator cross-guard revoked draft_model_id + Wave-2 mismatched static `{{HANDLE:...}}` upfront DAG abort!
        now_box[0] += 65.0
        orch.microsegmentation_guard.register_microsegmentation_policy(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            policy=pol,
            sealed_break_glass_receipt=_mint_shamir_receipt(
                policy=orch.policy,
                custody=orch.threshold_custody,
                tenant_id=tid,
                split_id="rt-mesh-restore",
                action_name="microsegmentation:relax_topology_policy_v1",
                action_payload=pol.canonical_dict(),
            ),
        )
        b_cred = orch.identity_broker.issue_credential(agent_id="m-b", role=SwarmRole.BUILDER, ttl_seconds=600)
        v_cred = orch.identity_broker.issue_credential(
            agent_id="m-v", role=SwarmRole.INDEPENDENT_VERIFIER, ttl_seconds=600
        )
        r_cred = orch.identity_broker.issue_credential(
            agent_id="m-r", role=SwarmRole.ADVERSARIAL_REDTEAM, ttl_seconds=600
        )
        dw = hashlib.sha256(b"m-dw").hexdigest()
        tw = hashlib.sha256(b"m-tw").hexdigest()
        tk = hashlib.sha256(b"m-tk").hexdigest()
        draft_pin_tok = orch.policy.mint_scoped_token(
            subject="draft-pinner",
            tenant_id=tid,
            scopes=frozenset({"model:pin"}),
            ttl_seconds=600,
            token_id="jti-draft-pinner",
        )
        for mid, w_sha, p_tok in (("draft-x", dw, draft_pin_tok), ("target-x", tw, admin_tok)):
            mm = PinnedModelManifest(
                tenant_id=tid,
                model_id=mid,
                weights_merkle_root=w_sha,
                tokenizer_sha256=tk,
                quantization_bits=16,
                safety_alignment_tier=ModelSafetyTier.CONSTITUTIONAL_SOVEREIGN,
            )
            m_chall = orch.model_routing_guard.issue_model_pin_challenge(
                capability_token=p_tok,
                expected_tenant_id=tid,
                manifest=mm,
            )
            orch.model_routing_guard.pin_model_manifest(
                capability_token=p_tok,
                expected_tenant_id=tid,
                challenge_id=m_chall.challenge_id,
                builder_attestation=b_cred.sign_proposal_attestation(
                    proposal_id=m_chall.proposal_id,
                    verdict=AttestationVerdict.APPROVE,
                    artifact_sha256=m_chall.manifest_sha256,
                    proof_bundle_sha256=w_sha,
                    challenge_nonce=m_chall.challenge_nonce,
                    evidence_summary="Pinned checkpoint for Phase 27 red-team test.",
                ),
                verifier_attestation=v_cred.sign_proposal_attestation(
                    proposal_id=m_chall.proposal_id,
                    verdict=AttestationVerdict.APPROVE,
                    artifact_sha256=m_chall.manifest_sha256,
                    proof_bundle_sha256=w_sha,
                    challenge_nonce=m_chall.challenge_nonce,
                    evidence_summary="Pinned checkpoint for Phase 27 red-team test.",
                ),
            )
        sc = PinnedSpeculativePairContract(
            tenant_id=tid,
            pair_id="pair-x",
            draft_model_id="draft-x",
            draft_weights_sha256=dw,
            target_model_id="target-x",
            target_weights_sha256=tw,
            shared_tokenizer_sha256=tk,
        )
        sn = orch.speculative_decoding_guard.issue_speculative_pair_pin_challenge(
            tenant_id=tid, contract=sc, capability_token=admin_tok
        )
        sp_prop = compute_speculative_pair_proposal_id(tid, sc.pair_id, sc.contract_sha256())
        orch.speculative_decoding_guard.register_pinned_speculative_pair(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            contract=sc,
            challenge_nonce=sn,
            attestations=(
                v_cred.sign_proposal_attestation(
                    proposal_id=sp_prop,
                    verdict=AttestationVerdict.APPROVE,
                    artifact_sha256=tw,
                    proof_bundle_sha256=sc.contract_sha256(),
                    challenge_nonce=sn,
                    evidence_summary="Pinned checkpoint for Phase 27 red-team test.",
                ),
                r_cred.sign_proposal_attestation(
                    proposal_id=sp_prop,
                    verdict=AttestationVerdict.APPROVE,
                    artifact_sha256=tw,
                    proof_bundle_sha256=sc.contract_sha256(),
                    challenge_nonce=sn,
                    evidence_summary="Pinned checkpoint for Phase 27 red-team test.",
                ),
            ),
        )

        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="w1_stage_guarded",
                        fields={"batch_id": FieldSpec(field_type="str", required=True, max_length=64)},
                    ),
                    required_scope="tool:approve_stage",
                    max_cost_micros=500,
                    handler=lambda p, _t: ({"staged_batch": p["batch_id"]}, 50),
                ),
                shadow_spec=ShadowInvariantSpec(
                    tool_name="w1_stage_guarded",
                    postcondition=lambda _i, o: (isinstance(o, Mapping) and bool(o.get("staged_batch")), "ok"),
                    allow_degraded_fallback=False,
                ),
                blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
                require_speculative_decoding_proof=True,
                required_speculative_pair_id="pair-x",
            )
        )
        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="settle_mesh",
                        fields={
                            "batch_id": FieldSpec(field_type="str", required=True, max_length=64),
                            "microsegmentation_policy_id": FieldSpec(field_type="str", required=True, max_length=64),
                            "pair_id": FieldSpec(field_type="str", required=True, max_length=64),
                            "rpc_method": FieldSpec(field_type="str", required=True, max_length=255),
                            "target_model_id": FieldSpec(field_type="str", required=True, max_length=64),
                            "target_spiffe_id": FieldSpec(field_type="str", required=True, max_length=160),
                        },
                    ),
                    required_scope="tool:settle",
                    max_cost_micros=1_000,
                    handler=lambda _p, _t: ({"ok": True}, 80),
                ),
                shadow_spec=ShadowInvariantSpec(
                    tool_name="settle_mesh",
                    postcondition=lambda _i, o: (isinstance(o, Mapping) and o.get("ok") is True, "ok"),
                    allow_degraded_fallback=False,
                ),
                blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
                require_speculative_decoding_proof=True,
                required_speculative_pair_id="pair-x",
                require_microsegmentation_proof=True,
                required_microsegmentation_policy_id="pol-rt-mesh",
                required_target_spiffe_id=sp_c,
                required_rpc_method="Vault/Pay",
            )
        )

        # Mint a single-use Wave-1 speculative decoding proof
        sess = "sess-rt-dag"
        w1_args = {"batch_id": "b-101"}
        st = (SpeculativeVerificationStep(0, 4, 4, 8_500, 8_000, 9_500, False, True, True),)
        p_w1_sha = hashlib.sha256(b"w1-p").hexdigest()
        sr_w1 = spec_signer.sign_speculative_decoding_receipt(
            tenant_id=tid,
            pair_id="pair-x",
            draft_model_id="draft-x",
            draft_weights_sha256=dw,
            draft_tokenizer_sha256=tk,
            target_model_id="target-x",
            target_weights_sha256=tw,
            target_tokenizer_sha256=tk,
            prompt_sha256=p_w1_sha,
            proposed_tool_name="w1_stage_guarded",
            proposed_arguments=w1_args,
            steps=st,
            executed_at_ms=int(now_box[0] * 1000),
        )
        w1_spf = orch.speculative_decoding_guard.verify_speculative_decoding_and_mint_proof(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            pair_id="pair-x",
            session_id=sess,
            tool_name="w1_stage_guarded",
            tool_is_mutating=True,
            proposed_arguments=w1_args,
            prompt_sha256=p_w1_sha,
            steps=st,
            signed_speculative_receipt=sr_w1,
        ).sealed_speculative_decoding_proof

        # Mint valid Wave-2 proofs for rpc_method="Vault/Pay", BUT tokenize a mismatched static HANDLE ("Vault/Read")!
        w2_good_args = {
            "batch_id": "b-101",
            "microsegmentation_policy_id": "pol-rt-mesh",
            "pair_id": "pair-x",
            "rpc_method": "Vault/Pay",
            "target_model_id": "target-x",
            "target_spiffe_id": sp_c,
        }
        p_sha = hashlib.sha256(b"w2-p").hexdigest()
        sr = spec_signer.sign_speculative_decoding_receipt(
            tenant_id=tid,
            pair_id="pair-x",
            draft_model_id="draft-x",
            draft_weights_sha256=dw,
            draft_tokenizer_sha256=tk,
            target_model_id="target-x",
            target_weights_sha256=tw,
            target_tokenizer_sha256=tk,
            prompt_sha256=p_sha,
            proposed_tool_name="settle_mesh",
            proposed_arguments=w2_good_args,
            steps=st,
            executed_at_ms=int(now_box[0] * 1000),
        )
        spf = orch.speculative_decoding_guard.verify_speculative_decoding_and_mint_proof(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            pair_id="pair-x",
            session_id=sess,
            tool_name="settle_mesh",
            tool_is_mutating=True,
            proposed_arguments=w2_good_args,
            prompt_sha256=p_sha,
            steps=st,
            signed_speculative_receipt=sr,
        ).sealed_speculative_decoding_proof

        svr = mesh_signer.sign_workload_hop_receipt(
            tenant_id=tid,
            policy_id="pol-rt-mesh",
            hop_spiffe_chain=(sp_a, sp_b),
            target_spiffe_id=sp_c,
            rpc_method="Vault/Pay",
            payload_bytes=300,
            payload_sha256=pay_sha,
            mtls_channel_binding_sha256=chan_sha,
            issued_at_ms=int(now_box[0] * 1000),
        )
        mpf = orch.microsegmentation_guard.authorize_east_west_service_call(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            policy_id="pol-rt-mesh",
            session_id=sess,
            tool_name="settle_mesh",
            hop_spiffe_chain=(sp_a, sp_b),
            target_spiffe_id=sp_c,
            rpc_method="Vault/Pay",
            payload_bytes=300,
            payload_sha256=pay_sha,
            mtls_channel_binding_sha256=chan_sha,
            signed_svid_hop_receipt=svr,
        ).sealed_microsegmentation_proof

        wrong_rpc_handle = str(
            orch.confidential_context.tokenize_context(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                session_id=sess,
                payload={"rpc_method": "Vault/Read"},
                field_policies=(
                    ConfidentialFieldPolicy(
                        field_path="rpc_method",
                        classification=DataClassification.FINANCIAL_ACCOUNT,
                        allowed_sinks=frozenset({"settle_mesh"}),
                    ),
                ),
            ).redacted_payload["rpc_method"]
        )

        comp = CompensatingActionContract(
            compensation_name="undo_n",
            rollback_handler=lambda _i, _o, _t: {"ok": True},
            verify_rollback_postcondition=lambda _i, _o, r: r.get("ok") is True,
        )
        bad_dag = orch.dag_engine.compile_dag(
            dag_id="rt-upfront-handle-dag",
            nodes=(
                DagNodeSpec(
                    node_id="w1",
                    tool_name="w1_stage_guarded",
                    static_arguments=w1_args,
                    write_resources=frozenset({"res-b-101"}),
                    compensation=comp,
                    sealed_speculative_decoding_proof=w1_spf,
                ),
                DagNodeSpec(
                    node_id="w2",
                    tool_name="settle_mesh",
                    depends_on=("w1",),
                    detokenize_confidential_handles=True,
                    static_arguments={
                        "microsegmentation_policy_id": "pol-rt-mesh",
                        "pair_id": "pair-x",
                        "rpc_method": wrong_rpc_handle,
                        "target_model_id": "target-x",
                        "target_spiffe_id": sp_c,
                    },
                    input_bindings={"batch_id": ("w1", "staged_batch")},
                    write_resources=frozenset({"res-b-101"}),
                    compensation=comp,
                    sealed_speculative_decoding_proof=spf,
                    sealed_microsegmentation_proof=mpf,
                ),
            ),
        )
        # Upfront precheck MUST abort BEFORE Wave-1 runs, preserving Wave-1's single-use speculative proof!
        with self.assertRaises((AgenticMicrosegmentationProofError, DagExecutionAbortedError)):
            orch.dag_engine.execute_dag(
                compiled_dag=bad_dag,
                capability_token=admin_tok,
                expected_tenant_id=tid,
                session_id=sess,
            )
        # Prove Wave-1's single-use speculative decoding proof is STILL UNBURNED!
        orch.speculative_decoding_guard.verify_speculative_decoding_proof(
            sealed_speculative_decoding_proof=w1_spf,
            expected_tenant_id=tid,
            expected_session_id=sess,
            expected_tool_name="w1_stage_guarded",
            expected_actor_subject="mesh-admin",
            tool_is_mutating=True,
            expected_arguments=w1_args,
            consume_once=True,
        )

        # Finally, revoking draft-x in model_routing_guard (pinned_by_builder='m-b' -> mark live_dm.revoked)
        # MUST be caught by orchestrator _verify_speculative_live_supply_chain_cross_bindings!
        with orch.model_routing_guard._lock:
            dm_rec = orch.model_routing_guard._models[tid]["draft-x"]
            orch.model_routing_guard._models[tid]["draft-x"] = replace(dm_rec, revoked=True)
        with self.assertRaises(SpeculativeDecodingProofError):
            orch.execute_governed_tool(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                session_id=sess,
                request_id="req-rt-revoked-draft",
                tool_name="settle_mesh",
                arguments=w2_good_args,
                sealed_speculative_decoding_proof=spf,
                sealed_microsegmentation_proof=mpf,
            )


if __name__ == "__main__":
    unittest.main()
