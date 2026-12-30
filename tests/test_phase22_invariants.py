"""Phase 22 (North Star 13.0 — `INV-LINEAGE-SYBIL-CONFORMANCE-27`) Invariant Verifier Suite.

Proves positive formal properties across:
1. `CryptographicDatasetLineageGuard` (`src/security/training_data_lineage_guard.py`)
2. `ByzantineAntiSybilDiversityGuard` (`src/runtime/anti_sybil_diversity_guard.py`)
3. `ConstitutionalComplianceAttester` (`src/telemetry/constitutional_compliance_attester.py`)
4. `SovereignSwarmOrchestrator` (38-engine secret sync & Layer-6 prompt+model+dataset cross-binding)
5. `VerifiableSpeculativeDagEngine` (`sealed_dataset_lineage_proof` wave preflight & `model_id` cross-binding)
6. `scripts/run_north_star_v13_demo.py` (21st deterministic CI gate)
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import hashlib
from pathlib import Path
import secrets
import unittest

from scripts.run_north_star_v13_demo import main as v13_demo_main, run_north_star_v13_self_test
from src.runtime.anti_sybil_diversity_guard import (
    ANTI_SYBIL_ORG_REHABILITATION_ACTION,
    ANTI_SYBIL_POLICY_RELAX_ACTION,
    AntiSybilError,
    AntiSybilProofError,
    QuarantinedOperatorOrgError,
    QuorumDiversityPolicy,
    SybilCollusionBlockedError,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import GovernedToolRegistration, SovereignSwarmOrchestrator
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.runtime.verifiable_dag_engine import DagNodeSpec, DagNodeStatus, VerifiableSpeculativeDagEngine
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.human_approval_gate import BlastRadiusTier
from src.security.model_routing_attestation_guard import (
    ModelSafetyTier,
    PinnedModelManifest,
)
from src.security.prompt_boundary_guard import (
    PromptSlotAuthority,
    PromptSlotInput,
    PromptWindowPolicy,
)
from src.security.training_data_lineage_guard import (
    DATASET_LINEAGE_DOWNGRADE_ACTION,
    DatasetGovernancePolicy,
    DatasetLicenseViolationError,
    DatasetLineageError,
    DatasetLineageProofError,
    DatasetSampleRecord,
    DatasetTombstoneContaminationError,
    DatasetTrustTier,
    verify_dataset_sample_merkle_inclusion,
)
from src.telemetry.constitutional_compliance_attester import (
    COMPLIANCE_POLICY_RELAXATION_ACTION,
    ZKCOMP1_PUBLIC_KEY_MAGIC,
    ComplianceAttestationProofError,
    ComplianceControlRequirement,
    ComplianceFrameworkPolicy,
    CompliancePolicyRatchetError,
    verify_blinded_control_merkle_opening,
    verify_external_compliance_bundle,
)


def _make_orchestrator(*, clock_fn=None) -> tuple[SovereignSwarmOrchestrator, list[int]]:
    sim_clock = [1_997_000_000]
    clk = clock_fn if clock_fn is not None else (lambda: sim_clock[0])
    orch = SovereignSwarmOrchestrator(
        local_federation_domain="phase22-inv.swarm.example",
        local_proof_bundle_sha256="b" * 64,
        local_invariant_count=27,
        local_redteam_suite_count=23,
        policy_secret=secrets.token_bytes(32),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(32),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        threshold_custody_secret_512=secrets.token_bytes(64),
        enclave_hardware_secret_512=secrets.token_bytes(64),
        watermark_root_secret_512=secrets.token_bytes(64),
        prompt_boundary_secret_512=secrets.token_bytes(64),
        work_seed_secret_512=secrets.token_bytes(64),
        dr_root_secret_512=secrets.token_bytes(64),
        model_routing_secret_512=secrets.token_bytes(64),
        crypto_erasure_secret_512=secrets.token_bytes(64),
        velocity_ticket_secret_512=secrets.token_bytes(64),
        dataset_lineage_secret_512=secrets.token_bytes(64),
        compliance_root_secret_512=secrets.token_bytes(64),
        dns_resolver=lambda h, p: ("93.184.216.34",),
        clock=clk,
    )
    orch.containment._config = replace(orch.containment._config, tenant_anomaly_threshold=120)
    return orch, sim_clock


def _mint_shamir_break_glass_receipt(
    orch: SovereignSwarmOrchestrator,
    *,
    tok: str,
    tenant_id: str,
    secret_id: str,
    action_name: str,
    action_payload: Mapping[str, object],
) -> str:
    cust_ids = tuple(f"cust-{secret_id}-{idx}" for idx in (1, 2, 3))
    for cid in cust_ids:
        orch.threshold_custody.register_custodian(cid)
    split_man, shares = orch.threshold_custody.create_threshold_split(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        split_id=secret_id,
        threshold_k=2,
        custodian_ids=cust_ids,
    )
    bg_res = orch.threshold_custody.reconstruct_and_authorize_break_glass(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        sealed_manifest=split_man.sealed_manifest,
        submitted_shares=(shares[0], shares[2]),
        action_name=action_name,
        action_payload=dict(action_payload),
    )
    return bg_res.sealed_break_glass_receipt


def _rag_synthesis_handler(args: Mapping[str, object], tenant_id: str) -> tuple[dict[str, object], int]:
    return (
        {
            "answer_code": "VERIFIED_GROUNDED",
            "query_tag": str(args["query_tag"]),
            "tenant_id": tenant_id,
        },
        35,
    )


class TestDatasetLineageAndUnlearningInvariants(unittest.TestCase):
    """Formal invariants for RFC 6962 dataset lineage, BFT pinning, Shamir ratchets, DAG & live GDPR unlearning."""

    def test_rfc6962_sample_merkle_openings_bft_dual_role_pinning_policy_ratchet_shamir_downgrade_and_epoch_rotation(
        self,
    ) -> None:
        orch, _ = _make_orchestrator()
        tenant_id = "tenant-ds-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-ds-inv-1",
            subject="dataset-steward",
            tenant_id=tenant_id,
            scopes={
                "dataset:admin",
                "dataset:compile",
                "dataset:pin",
                "dataset:verify",
                "custody:split",
                "custody:reconstruct",
            },
            ttl_seconds=600,
        )
        b_cred = orch.identity_broker.issue_credential(agent_id="ds-builder-1", role=SwarmRole.BUILDER)
        v_cred = orch.identity_broker.issue_credential(
            agent_id="ds-verifier-1", role=SwarmRole.INDEPENDENT_VERIFIER
        )

        # 1. Exhaustive RFC 6962 sample Merkle inclusion proofs across tree sizes 1..9!
        for n_leaves in range(1, 10):
            samples = tuple(
                DatasetSampleRecord(
                    sample_id=f"s-{n_leaves}-{i}",
                    source_uri=f"https://corpus.example/doc-{n_leaves}-{i}",
                    license_spdx="Apache-2.0",
                    input_text=f"Deterministic financial policy question number {n_leaves} index {i}.",
                    target_output_text=f"Approved deterministic policy answer {n_leaves}-{i}.",
                    label_tag="sft_clean",
                    subject_id=(f"User.Subject.{i}@Example.com" if i % 2 == 1 else None),
                    subject_key_generation=(1 if i % 2 == 1 else 0),
                )
                for i in range(n_leaves)
            )
            manifest, openings = orch.dataset_lineage_guard.seal_dataset_manifest(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                dataset_id=f"Corpus-Tree-{n_leaves}",
                trust_tier=DatasetTrustTier.SOVEREIGN_GOLD_CORPUS,
                samples=samples,
            )
            self.assertEqual(manifest.sample_count, n_leaves)
            self.assertEqual(len(openings), n_leaves)
            for s in samples:
                op = openings[s.sample_id]
                self.assertIsNone(op.blinded_subject_id) if s.subject_id is None else self.assertEqual(
                    len(op.blinded_subject_id), 64
                )
                self.assertTrue(
                    verify_dataset_sample_merkle_inclusion(
                        leaf_index=op.leaf_index,
                        total_leaves=op.total_leaves,
                        tenant_id=tenant_id,
                        dataset_id=manifest.dataset_id,
                        sample_id=op.sample_id,
                        source_uri=op.source_uri,
                        license_spdx=op.license_spdx,
                        blinded_subject_id=op.blinded_subject_id,
                        subject_key_generation=op.subject_key_generation,
                        input_sha256=op.input_sha256,
                        target_output_sha256=op.target_output_sha256,
                        label_tag=op.label_tag,
                        audit_path=op.audit_path,
                        expected_root_hex=manifest.samples_merkle_root,
                    )
                )

        # 2. Monotonic governance policy ratchet + Shamir break-glass policy relaxation!
        pol_strict = DatasetGovernancePolicy(
            tenant_id=tenant_id,
            allowed_spdx_licenses=frozenset({"Apache-2.0", "SOVEREIGN-INTERNAL"}),
            min_trust_tier=DatasetTrustTier.SOVEREIGN_GOLD_CORPUS,
            max_samples_per_dataset=64,
        )
        orch.dataset_lineage_guard.configure_dataset_policy(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            policy=pol_strict,
        )
        pol_relaxed = DatasetGovernancePolicy(
            tenant_id=tenant_id,
            allowed_spdx_licenses=frozenset({"Apache-2.0", "MIT", "SOVEREIGN-INTERNAL"}),
            min_trust_tier=DatasetTrustTier.VERIFIED_FIRST_PARTY,
            max_samples_per_dataset=128,
        )
        with self.assertRaises(DatasetLicenseViolationError):
            orch.dataset_lineage_guard.configure_dataset_policy(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                policy=pol_relaxed,
            )

        bg_pol = _mint_shamir_break_glass_receipt(
            orch,
            tok=tok,
            tenant_id=tenant_id,
            secret_id="ds-pol-relax-1",
            action_name=DATASET_LINEAGE_DOWNGRADE_ACTION,
            action_payload={
                "allowed_spdx_licenses": sorted(pol_relaxed.allowed_spdx_licenses),
                "max_samples_per_dataset": pol_relaxed.max_samples_per_dataset,
                "min_trust_tier": int(pol_relaxed.min_trust_tier),
                "scope": "policy_relaxation",
                "tenant_id": tenant_id,
            },
        )
        orch.dataset_lineage_guard.configure_dataset_policy(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            policy=pol_relaxed,
            sealed_break_glass_receipt=bg_pol,
        )

        # 3. Dual-role BFT pinning, monotonic manifest downgrade ratchet + Shamir break-glass, and epoch rotation!
        def _pin(manifest_obj, bg_receipt=None):
            ch = orch.dataset_lineage_guard.issue_dataset_pin_challenge(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                manifest=manifest_obj,
            )
            b_sig = b_cred.sign_proposal_attestation(
                proposal_id=ch.proposal_id,
                challenge_nonce=ch.challenge_nonce,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ch.manifest_sha256,
                proof_bundle_sha256=manifest_obj.samples_merkle_root,
                evidence_summary="Builder approved dataset manifest.",
            )
            v_sig = v_cred.sign_proposal_attestation(
                proposal_id=ch.proposal_id,
                challenge_nonce=ch.challenge_nonce,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ch.manifest_sha256,
                proof_bundle_sha256=manifest_obj.samples_merkle_root,
                evidence_summary="Verifier approved dataset manifest.",
            )
            return orch.dataset_lineage_guard.attest_dataset_manifest(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                challenge_id=ch.challenge_id,
                builder_attestation=b_sig,
                verifier_attestation=v_sig,
                sealed_break_glass_receipt=bg_receipt,
            )

        m_gold, _ = orch.dataset_lineage_guard.seal_dataset_manifest(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            dataset_id="sovereign-core-corpus",
            trust_tier=DatasetTrustTier.SOVEREIGN_GOLD_CORPUS,
            samples=(
                DatasetSampleRecord(
                    sample_id="core-1",
                    source_uri="https://corpus.example/core-1",
                    license_spdx="SOVEREIGN-INTERNAL",
                    input_text="Core sovereign reserve requirement guideline.",
                    target_output_text="Maintain 100 percent liquid sovereign backing.",
                ),
            ),
        )
        _pin(m_gold)

        m_down, _ = orch.dataset_lineage_guard.seal_dataset_manifest(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            dataset_id="sovereign-core-corpus",
            trust_tier=DatasetTrustTier.VERIFIED_FIRST_PARTY,
            samples=(
                DatasetSampleRecord(
                    sample_id="core-2",
                    source_uri="https://corpus.example/core-2",
                    license_spdx="MIT",
                    input_text="Updated first-party reserve guideline.",
                    target_output_text="Maintain verified first-party reserve backing.",
                ),
            ),
        )
        with self.assertRaises(DatasetLineageError):
            _pin(m_down)

        bg_down = _mint_shamir_break_glass_receipt(
            orch,
            tok=tok,
            tenant_id=tenant_id,
            secret_id="ds-man-down-1",
            action_name=DATASET_LINEAGE_DOWNGRADE_ACTION,
            action_payload={
                "dataset_id": m_down.dataset_id,
                "manifest_sha256": m_down.manifest_sha256(),
                "new_pin_generation": 2,
                "scope": "manifest_downgrade_or_unrevoke",
                "tenant_id": tenant_id,
            },
        )
        _pin(m_down, bg_receipt=bg_down)

        p_before_rot = orch.dataset_lineage_guard.issue_dataset_lineage_proof(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id="sess-rot-1",
            dataset_id="sovereign-core-corpus",
        )
        orch.dataset_lineage_guard.rotate_lineage_epoch(invalidate_previous_epochs=True)
        with self.assertRaises(DatasetLineageProofError):
            orch.dataset_lineage_guard.verify_dataset_lineage_proof(
                sealed_dataset_lineage_proof=p_before_rot.sealed_dataset_lineage_proof,
                expected_tenant_id=tenant_id,
            )

    def test_orchestrator_and_dag_cross_bind_prompt_model_and_dataset_proofs_and_live_gdpr_erasure_unlearning_barrier(
        self,
    ) -> None:
        orch, sim_clock = _make_orchestrator()
        tenant_id = "tenant-ds-dag"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-ds-dag-1",
            subject="dag-operator",
            tenant_id=tenant_id,
            scopes={
                "prompt:admin",
                "prompt:compile",
                "model:pin",
                "model:admin",
                "model:verify",
                "dataset:compile",
                "dataset:pin",
                "dataset:verify",
                "erasure:write",
                "erasure:shred",
                "gateway:invoke",
                "tool:rag_synthesize",
            },
            ttl_seconds=600,
        )
        b_cred = orch.identity_broker.issue_credential(agent_id="dag-b1", role=SwarmRole.BUILDER)
        v_cred = orch.identity_broker.issue_credential(
            agent_id="dag-v1", role=SwarmRole.INDEPENDENT_VERIFIER
        )

        # Seal subject record & dataset linked to subject `Alice.GDPR@Example.org`
        orch.crypto_erasure_guard.seal_subject_record(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            subject_id="Alice.GDPR@Example.org",
            record_id="rec-alice-1",
            payload={"consent": True},
        )
        ds_man, _ = orch.dataset_lineage_guard.seal_dataset_manifest(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            dataset_id="rag-finance-corpus-v1",
            trust_tier=DatasetTrustTier.SOVEREIGN_GOLD_CORPUS,
            target_model_id="sovereign-llm-fp16",
            samples=(
                DatasetSampleRecord(
                    sample_id="alice-s1",
                    source_uri="https://corpus.example/alice-note",
                    license_spdx="Apache-2.0",
                    input_text="Portfolio duration target for institutional sleeve.",
                    target_output_text="Target duration is 450 bps.",
                    subject_id="\uff21\uff2c\uff29\uff23\uff25.gdpr@EXAMPLE.org",
                    subject_key_generation=1,
                ),
            ),
        )
        ds_ch = orch.dataset_lineage_guard.issue_dataset_pin_challenge(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            manifest=ds_man,
        )
        orch.dataset_lineage_guard.attest_dataset_manifest(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            challenge_id=ds_ch.challenge_id,
            builder_attestation=b_cred.sign_proposal_attestation(
                proposal_id=ds_ch.proposal_id,
                challenge_nonce=ds_ch.challenge_nonce,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ds_ch.manifest_sha256,
                proof_bundle_sha256=ds_man.samples_merkle_root,
                evidence_summary="Clean RAG dataset.",
            ),
            verifier_attestation=v_cred.sign_proposal_attestation(
                proposal_id=ds_ch.proposal_id,
                challenge_nonce=ds_ch.challenge_nonce,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ds_ch.manifest_sha256,
                proof_bundle_sha256=ds_man.samples_merkle_root,
                evidence_summary="Verified RAG dataset.",
            ),
        )

        w_root = hashlib.sha256(b"sovereign-llm-fp16-weights").hexdigest()
        t_sha = hashlib.sha256(b"sovereign-llm-fp16-tok").hexdigest()
        m_man = PinnedModelManifest(
            tenant_id=tenant_id,
            model_id="sovereign-llm-fp16",
            weights_merkle_root=w_root,
            tokenizer_sha256=t_sha,
            quantization_bits=16,
            safety_alignment_tier=ModelSafetyTier.CONSTITUTIONAL_SOVEREIGN,
            max_temperature_milli=100,
        )
        m_ch = orch.model_routing_guard.issue_model_pin_challenge(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            manifest=m_man,
        )
        orch.model_routing_guard.pin_model_manifest(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            challenge_id=m_ch.challenge_id,
            builder_attestation=b_cred.sign_proposal_attestation(
                proposal_id=m_ch.proposal_id,
                challenge_nonce=m_ch.challenge_nonce,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=m_ch.manifest_sha256,
                proof_bundle_sha256=w_root,
                evidence_summary="Pinned model.",
            ),
            verifier_attestation=v_cred.sign_proposal_attestation(
                proposal_id=m_ch.proposal_id,
                challenge_nonce=m_ch.challenge_nonce,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=m_ch.manifest_sha256,
                proof_bundle_sha256=w_root,
                evidence_summary="Verified model.",
            ),
        )
        ep = orch.model_routing_guard.provision_inference_endpoint(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            endpoint_id="ep-dag-1",
            model_id="sovereign-llm-fp16",
        )

        spec = ToolSpec(
            name="rag_synthesize",
            fields={"query_tag": FieldSpec(field_type="str", required=True, max_length=32)},
        )
        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=spec,
                    required_scope="tool:rag_synthesize",
                    max_cost_micros=100,
                    handler=_rag_synthesis_handler,
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="rag_synthesize",
                    postcondition=lambda _in, out: (out.get("answer_code") == "VERIFIED_GROUNDED", "grounded"),
                    allow_degraded_fallback=False,
                ),
                require_prompt_boundary_proof=True,
                expected_target_model_id="sovereign-llm-fp16",
                require_model_routing_proof=True,
                min_model_safety_tier=ModelSafetyTier.CONSTITUTIONAL_SOVEREIGN,
                required_dataset_id="rag-finance-corpus-v1",
                require_dataset_lineage_proof=True,
                min_dataset_trust_tier=DatasetTrustTier.SOVEREIGN_GOLD_CORPUS,
            )
        )
        orch.prompt_boundary_guard.register_window_policy(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            policy=PromptWindowPolicy(
                policy_id="pol-dag-rag",
                tenant_id=tenant_id,
                max_total_window_chars=4_096,
                max_untrusted_chars_total=512,
                allow_mutating_tools_with_untrusted_context=False,
            ),
        )

        def _mint_triple(sess_id: str, q_tag: str):
            args = {"query_tag": q_tag}
            cp = orch.prompt_boundary_guard.compile_prompt_window(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                session_id=sess_id,
                policy_id="pol-dag-rag",
                target_model_id="sovereign-llm-fp16",
                slots=(
                    PromptSlotInput(
                        slot_id="sys-1",
                        authority=PromptSlotAuthority.SYSTEM_CONSTITUTION,
                        content="Synthesize strictly from verified sovereign corpus.",
                    ),
                ),
                allowed_tool_names=("rag_synthesize",),
            )
            rec = ep.sign_inference_receipt(
                session_id=sess_id,
                prompt_sha256=cp.prompt_sha256,
                proposed_tool_name="rag_synthesize",
                arguments=args,
                weights_merkle_root=w_root,
                tokenizer_sha256=t_sha,
                actual_quantization_bits=16,
                observed_temperature_milli=20,
                issued_at_ms=sim_clock[0] * 1_000,
            )
            mr = orch.model_routing_guard.verify_inference_routing(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                session_id=sess_id,
                signed_inference_receipt=rec,
                expected_prompt_sha256=cp.prompt_sha256,
                expected_tool_name="rag_synthesize",
                expected_arguments=args,
            )
            dp = orch.dataset_lineage_guard.issue_dataset_lineage_proof(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                session_id=sess_id,
                dataset_id="rag-finance-corpus-v1",
                expected_tool_name="rag_synthesize",
                expected_model_id="sovereign-llm-fp16",
            )
            return args, cp.sealed_prompt_proof, mr.sealed_model_routing_proof, dp.sealed_dataset_lineage_proof

        # Execute parallel 2-node wave in VerifiableSpeculativeDagEngine with distinct single-use dataset proofs!
        dag_sess = "sess-dag-wave-22"
        a1, pp1, mp1, dp1 = _mint_triple(dag_sess, "q-alpha")
        a2, pp2, mp2, dp2 = _mint_triple(dag_sess, "q-beta")
        dag_engine = VerifiableSpeculativeDagEngine(orchestrator=orch)
        compiled_dag = dag_engine.compile_dag(
            dag_id="dag-phase22-lineage",
            nodes=(
                DagNodeSpec(
                    node_id="n1",
                    tool_name="rag_synthesize",
                    static_arguments=a1,
                    sealed_prompt_boundary_proof=pp1,
                    sealed_model_routing_proof=mp1,
                    sealed_dataset_lineage_proof=dp1,
                ),
                DagNodeSpec(
                    node_id="n2",
                    tool_name="rag_synthesize",
                    static_arguments=a2,
                    sealed_prompt_boundary_proof=pp2,
                    sealed_model_routing_proof=mp2,
                    sealed_dataset_lineage_proof=dp2,
                ),
            ),
        )
        dag_out = dag_engine.execute_dag(
            compiled_dag=compiled_dag,
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id=dag_sess,
        )
        self.assertEqual(dag_out.node_statuses["n1"], DagNodeStatus.SUCCEEDED)
        self.assertEqual(dag_out.node_statuses["n2"], DagNodeStatus.SUCCEEDED)

        # Mint a dataset proof BEFORE GDPR erasure, then shred `alice.gdpr@example.org` ->
        # BOTH new proof issuance AND consumption of the already-minted proof fail closed immediately!
        _, pp3, mp3, dp3_pre_shred = _mint_triple("sess-live-shred", "q-gamma")
        orch.crypto_erasure_guard.execute_subject_erasure(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            subject_id="alice.gdpr@example.org",
        )
        with self.assertRaises(DatasetTombstoneContaminationError):
            orch.dataset_lineage_guard.issue_dataset_lineage_proof(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                session_id="sess-live-shred",
                dataset_id="rag-finance-corpus-v1",
            )
        with self.assertRaises(DatasetLineageProofError):
            orch.execute_governed_tool(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                session_id="sess-live-shred",
                request_id="req-post-shred-blocked",
                tool_name="rag_synthesize",
                arguments={"query_tag": "q-gamma"},
                sealed_prompt_boundary_proof=pp3,
                sealed_model_routing_proof=mp3,
                sealed_dataset_lineage_proof=dp3_pre_shred,
            )


class TestByzantineAntiSybilDiversityInvariants(unittest.TestCase):
    """Formal invariants for zero-float stake bonding, multi-axis diversity, slashing & Shamir org rehabilitation."""

    def test_zero_float_bonded_stake_multi_axis_diversity_headcount_and_stake_concentration_and_shamir_org_rehabilitation(
        self,
    ) -> None:
        orch, _ = _make_orchestrator()
        tenant_id = "tenant-sybil-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-sybil-inv-1",
            subject="quorum-governor",
            tenant_id=tenant_id,
            scopes={
                "stake:admin",
                "stake:bond",
                "stake:verify",
                "stake:slash",
                "custody:split",
                "custody:reconstruct",
            },
            ttl_seconds=600,
        )

        pol_strict = QuorumDiversityPolicy(
            tenant_id=tenant_id,
            min_participants=3,
            min_stake_micros=15_000,
            min_total_quorum_stake_micros=45_000,
            min_distinct_operator_orgs=3,
            min_distinct_cloud_providers=3,
            min_distinct_model_families=3,
            max_domain_concentration_bps=4_000,
            org_collusion_quarantine_strikes=2,
        )
        orch.anti_sybil_guard.configure_diversity_policy(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            policy=pol_strict,
        )

        # Monotonic ratchet blocks relaxing diversity policy without Shamir break-glass!
        pol_relaxed = QuorumDiversityPolicy(
            tenant_id=tenant_id,
            min_participants=3,
            min_stake_micros=10_000,
            min_total_quorum_stake_micros=30_000,
            min_distinct_operator_orgs=2,
            min_distinct_cloud_providers=2,
            min_distinct_model_families=2,
            max_domain_concentration_bps=5_000,
            org_collusion_quarantine_strikes=2,
        )
        with self.assertRaises(SybilCollusionBlockedError):
            orch.anti_sybil_guard.configure_diversity_policy(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                policy=pol_relaxed,
            )
        bg_relax = _mint_shamir_break_glass_receipt(
            orch,
            tok=tok,
            tenant_id=tenant_id,
            secret_id="sybil-pol-relax-1",
            action_name=ANTI_SYBIL_POLICY_RELAX_ACTION,
            action_payload={
                "max_domain_concentration_bps": pol_relaxed.max_domain_concentration_bps,
                "min_distinct_cloud_providers": pol_relaxed.min_distinct_cloud_providers,
                "min_distinct_model_families": pol_relaxed.min_distinct_model_families,
                "min_distinct_operator_orgs": pol_relaxed.min_distinct_operator_orgs,
                "min_participants": pol_relaxed.min_participants,
                "min_stake_micros": pol_relaxed.min_stake_micros,
                "min_total_quorum_stake_micros": pol_relaxed.min_total_quorum_stake_micros,
                "org_collusion_quarantine_strikes": pol_relaxed.org_collusion_quarantine_strikes,
                "tenant_id": tenant_id,
            },
        )
        orch.anti_sybil_guard.configure_diversity_policy(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            policy=pol_relaxed,
            sealed_break_glass_receipt=bg_relax,
        )
        # Re-tighten back to pol_strict without needing break-glass!
        orch.anti_sybil_guard.configure_diversity_policy(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            policy=pol_strict,
        )

        # Register 3 independent honest agents + top-up deposit on agent 1
        for aid, org_id, cloud_id, fam_id in (
            ("ag-honest-1", "org-a", "gcp", "gemini"),
            ("ag-honest-2", "org-b", "aws", "claude"),
            ("ag-honest-3", "org-c", "azure", "llama"),
        ):
            orch.identity_broker.issue_credential(agent_id=aid, role=SwarmRole.INDEPENDENT_VERIFIER)
            orch.anti_sybil_guard.register_bonded_agent(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                agent_id=aid,
                operator_org_id=org_id,
                cloud_provider_id=cloud_id,
                region_zone_id=f"{cloud_id}-z1",
                model_family_id=fam_id,
                lineage_root_hash=hashlib.sha256(aid.encode("utf-8")).hexdigest(),
                stake_deposit_micros=20_000,
            )
        topped = orch.anti_sybil_guard.register_bonded_agent(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            agent_id="ag-honest-1",
            operator_org_id="org-a",
            cloud_provider_id="gcp",
            region_zone_id="gcp-z1",
            model_family_id="gemini",
            lineage_root_hash=hashlib.sha256(b"ag-honest-1").hexdigest(),
            stake_deposit_micros=5_000,
        )
        self.assertEqual(topped.bonded_stake_micros, 25_000)

        art_sha = hashlib.sha256(b"quorum-target-v1").hexdigest()
        q_out = orch.anti_sybil_guard.verify_diverse_quorum(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            ceremony_id="cer-inv-1",
            artifact_sha256=art_sha,
            participant_agent_ids=("ag-honest-1", "ag-honest-2", "ag-honest-3"),
        )
        self.assertEqual(q_out.total_bonded_stake_micros, 65_000)
        self.assertEqual(q_out.distinct_operator_orgs, 3)

        # Slash 2 agents in `org-bad` -> org quarantine -> Shamir rehabilitation lifts org quarantine while
        # keeping the slashed agents permanently revoked!
        for bad_aid in ("bad-1", "bad-2"):
            orch.identity_broker.issue_credential(agent_id=bad_aid, role=SwarmRole.BUILDER)
            orch.anti_sybil_guard.register_bonded_agent(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                agent_id=bad_aid,
                operator_org_id="org-bad",
                cloud_provider_id="aws",
                region_zone_id="aws-z1",
                model_family_id="llama",
                lineage_root_hash=hashlib.sha256(bad_aid.encode("utf-8")).hexdigest(),
                stake_deposit_micros=15_000,
            )
            orch.anti_sybil_guard.slash_byzantine_agent(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                agent_id=bad_aid,
                slash_bps=3_333,
                fault_reason="equivocation",
            )

        orch.identity_broker.issue_credential(agent_id="rehab-fresh-1", role=SwarmRole.BUILDER)
        with self.assertRaises(QuarantinedOperatorOrgError):
            orch.anti_sybil_guard.register_bonded_agent(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                agent_id="rehab-fresh-1",
                operator_org_id="org-bad",
                cloud_provider_id="aws",
                region_zone_id="aws-z2",
                model_family_id="llama",
                lineage_root_hash=hashlib.sha256(b"rehab-fresh-1").hexdigest(),
                stake_deposit_micros=20_000,
            )

        bg_rehab = _mint_shamir_break_glass_receipt(
            orch,
            tok=tok,
            tenant_id=tenant_id,
            secret_id="org-rehab-1",
            action_name=ANTI_SYBIL_ORG_REHABILITATION_ACTION,
            action_payload={
                "operator_org_id": "org-bad",
                "rehabilitation_epoch": 1,
                "tenant_id": tenant_id,
            },
        )
        rehab_ep = orch.anti_sybil_guard.rehabilitate_quarantined_operator_org(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            operator_org_id="org-bad",
            sealed_break_glass_receipt=bg_rehab,
        )
        self.assertEqual(rehab_ep, 1)
        self.assertTrue(orch.identity_broker.is_agent_revoked("bad-1"))
        self.assertTrue(orch.identity_broker.is_agent_revoked("bad-2"))

        # Fresh agent in rehabilitated org can now bond cleanly!
        fresh_prof = orch.anti_sybil_guard.register_bonded_agent(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            agent_id="rehab-fresh-1",
            operator_org_id="org-bad",
            cloud_provider_id="aws",
            region_zone_id="aws-z2",
            model_family_id="llama",
            lineage_root_hash=hashlib.sha256(b"rehab-fresh-1").hexdigest(),
            stake_deposit_micros=20_000,
        )
        self.assertEqual(fresh_prof.bonded_stake_micros, 20_000)

        # Live bond/revocation invalidation on quorum proof if a member is slashed after issuance!
        orch.anti_sybil_guard.slash_byzantine_agent(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            agent_id="ag-honest-3",
            slash_bps=5_000,
            fault_reason="late_fault",
        )
        with self.assertRaises(AntiSybilProofError):
            orch.anti_sybil_guard.verify_anti_sybil_quorum_proof(
                sealed_anti_sybil_proof=q_out.sealed_anti_sybil_proof,
                expected_tenant_id=tenant_id,
                enforce_live_bond_and_revocation=True,
            )


class TestConstitutionalComplianceAndOrchestratorSyncInvariants(unittest.TestCase):
    """Formal invariants for zero-float blinded zkcomp1 bundles, 38-engine secret sync & v13 CI gate."""

    def test_zero_float_blinded_rfc6962_zkcomp1_bundle_selective_control_openings_policy_ratchet_and_zero_pii_leakage(
        self,
    ) -> None:
        orch, _ = _make_orchestrator()
        tenant_id = "tenant-comp-secret-9988"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-comp-inv-1",
            subject="chief-compliance-officer",
            tenant_id=tenant_id,
            scopes={
                "compliance:admin",
                "compliance:attest",
                "compliance:audit",
                "erasure:write",
                "erasure:shred",
                "custody:split",
                "custody:reconstruct",
            },
            ttl_seconds=600,
        )

        # Generate real cryptographic erasure evidence in audit log
        orch.crypto_erasure_guard.seal_subject_record(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            subject_id="sensitive-patient-id-777@clinic.example",
            record_id="phi-rec-1",
            payload={"diagnosis_code": "Z00.0"},
        )
        orch.crypto_erasure_guard.execute_subject_erasure(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            subject_id="sensitive-patient-id-777@clinic.example",
        )

        fw_v1 = ComplianceFrameworkPolicy(
            tenant_id=tenant_id,
            framework_id="hipaa-gdpr-constitutional-v1",
            max_evidence_age_ms=120_000,
            controls=(
                ComplianceControlRequirement(
                    control_id="CTRL-SEAL-1",
                    required_audit_actions=frozenset({"SUBJECT_RECORD_SEALED"}),
                ),
                ComplianceControlRequirement(
                    control_id="CTRL-SHRED-2",
                    required_audit_actions=frozenset({"CRYPTO_ERASURE_SHREDDED"}),
                ),
                ComplianceControlRequirement(
                    control_id="CTRL-GOV-3",
                    required_audit_actions=frozenset({"COMPLIANCE_FRAMEWORK_REGISTERED"}),
                ),
            ),
        )
        gen1 = orch.compliance_attester.register_compliance_framework(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            policy=fw_v1,
        )
        self.assertEqual(gen1, 1)

        att_out = orch.compliance_attester.compile_compliance_attestation(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            framework_id="hipaa-gdpr-constitutional-v1",
        )
        bundle = att_out.external_bundle
        self.assertNotIn(tenant_id, bundle.signed_auditor_bundle)
        import base64

        payload_seg = bundle.signed_auditor_bundle.split(".")[1]
        padded_seg = payload_seg + ("=" * ((4 - (len(payload_seg) % 4)) % 4))
        decoded_payload_str = base64.urlsafe_b64decode(padded_seg.encode("ascii")).decode("utf-8")
        self.assertNotIn(tenant_id, decoded_payload_str)
        self.assertNotIn("777", decoded_payload_str)

        aud_key = orch.compliance_attester.export_auditor_verification_key(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            framework_id="hipaa-gdpr-constitutional-v1",
        )
        ext_doc = verify_external_compliance_bundle(
            signed_auditor_bundle=bundle.signed_auditor_bundle,
            auditor_verification_key=aud_key,
            expected_framework_id="hipaa-gdpr-constitutional-v1",
            expected_tenant_commitment=bundle.tenant_commitment,
        )
        self.assertEqual(ext_doc["satisfied_controls_count"], 3)
        for cid, opening in bundle.control_openings.items():
            self.assertEqual(opening.control_id, cid)
            self.assertTrue(
                verify_blinded_control_merkle_opening(
                    opening=opening,
                    tenant_commitment=bundle.tenant_commitment,
                    framework_id="hipaa-gdpr-constitutional-v1",
                    expected_root_hex=bundle.evidence_merkle_root,
                )
            )

        # Monotonic policy ratchet blocks dropping a control without Shamir break-glass!
        fw_weak = ComplianceFrameworkPolicy(
            tenant_id=tenant_id,
            framework_id="hipaa-gdpr-constitutional-v1",
            max_evidence_age_ms=120_000,
            controls=(
                ComplianceControlRequirement(
                    control_id="CTRL-SEAL-1",
                    required_audit_actions=frozenset({"SUBJECT_RECORD_SEALED"}),
                ),
            ),
        )
        with self.assertRaises(CompliancePolicyRatchetError):
            orch.compliance_attester.register_compliance_framework(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                policy=fw_weak,
            )

        bg_fw = _mint_shamir_break_glass_receipt(
            orch,
            tok=tok,
            tenant_id=tenant_id,
            secret_id="comp-pol-relax-1",
            action_name=COMPLIANCE_POLICY_RELAXATION_ACTION,
            action_payload={
                "control_ids": ["CTRL-SEAL-1"],
                "framework_id": "hipaa-gdpr-constitutional-v1",
                "max_evidence_age_ms": 120_000,
                "new_policy_generation": 2,
                "tenant_id": tenant_id,
            },
        )
        gen2 = orch.compliance_attester.register_compliance_framework(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            policy=fw_weak,
            sealed_break_glass_receipt=bg_fw,
        )
        self.assertEqual(gen2, 2)

        # Proof issued under policy_generation=1 is invalidated once policy rotates to generation=2!
        with self.assertRaises(ComplianceAttestationProofError):
            orch.compliance_attester.verify_compliance_attestation_proof(
                sealed_compliance_proof=att_out.sealed_compliance_proof,
                expected_tenant_id=tenant_id,
                enforce_live_policy_and_freshness=True,
            )

    def test_38_engine_runtime_secret_sync_zero_float_integer_clock_and_v13_demo_cli_gate(self) -> None:
        int_clock = [1_998_500_000]
        orch, _ = _make_orchestrator(clock_fn=lambda: int_clock[0])

        engines_with_register = [
            name
            for name, attr in vars(orch).items()
            if hasattr(attr, "register_sensitive_value") and callable(getattr(attr, "register_sensitive_value"))
        ]
        self.assertGreaterEqual(len(engines_with_register), 38)

        secret_marker = "TopSecret_Phase22_ThirtyEightEngine_Sync_773311"
        orch.register_runtime_secret(secret_marker)

        tenant_id = "tenant-sync-38"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-sync-38",
            subject="sync-tester",
            tenant_id=tenant_id,
            scopes={"dataset:compile", "stake:bond", "compliance:admin"},
            ttl_seconds=600,
        )
        orch.identity_broker.issue_credential(agent_id="sync-ag-1", role=SwarmRole.BUILDER)

        with self.assertRaises(DatasetLineageError):
            orch.dataset_lineage_guard.seal_dataset_manifest(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                dataset_id="leak-ds",
                trust_tier=DatasetTrustTier.SOVEREIGN_GOLD_CORPUS,
                samples=(
                    DatasetSampleRecord(
                        sample_id="s1",
                        source_uri="https://corpus.example/s1",
                        license_spdx="Apache-2.0",
                        input_text=f"Training sample embedding {secret_marker} inside prompt.",
                        target_output_text="Safe output.",
                    ),
                ),
            )
        with self.assertRaises(AntiSybilError):
            orch.anti_sybil_guard.register_bonded_agent(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                agent_id="sync-ag-1",
                operator_org_id=secret_marker,
                cloud_provider_id="gcp",
                region_zone_id="z1",
                model_family_id="gemini",
                lineage_root_hash="c" * 64,
                stake_deposit_micros=20_000,
            )

        repo_root = Path(__file__).resolve().parents[1]
        summary = run_north_star_v13_self_test(template_root=repo_root)
        self.assertEqual(summary["compliance_controls"], 3)
        self.assertTrue(summary["sybil_org_quarantined"])
        rc = v13_demo_main(["--self-test", "--repo-root", str(repo_root)])
        self.assertEqual(rc, 0)

    def test_mss_lamport_zero_shared_secret_zkcomp1_framework_blinding_epoch_rotations_and_multiwave_dag_preflight(
        self,
    ) -> None:
        orch, _ = _make_orchestrator()
        tenant_id = "tenant-inv-lamport-22"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-inv-lamport-22",
            subject="inv-steward-22",
            tenant_id=tenant_id,
            scopes={
                "compliance:admin",
                "compliance:attest",
                "compliance:audit",
                "dataset:compile",
                "dataset:pin",
                "dataset:verify",
                "stake:bond",
                "stake:verify",
                "gateway:invoke",
                "rag:query",
            },
            ttl_seconds=600,
        )

        # 1. Pre-validated 38-engine secret atomicity: whitespace-padded <8 non-ws chars fails before engine #1!
        with self.assertRaises(ValueError):
            orch.register_runtime_secret("       x")

        # 2. Framework-scoped tenant commitment unlinkability + MSS-Lamport-SHA256 OTS leaf progression & epoch rotation!
        c_fw_a = orch.compliance_attester.compute_tenant_commitment(tenant_id, framework_id="fw-eu-ai-act")
        c_fw_b = orch.compliance_attester.compute_tenant_commitment(tenant_id, framework_id="fw-nist-rmf")
        self.assertNotEqual(c_fw_a, c_fw_b)

        orch.compliance_attester.register_compliance_framework(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            policy=ComplianceFrameworkPolicy(
                tenant_id=tenant_id,
                framework_id="fw-eu-ai-act",
                max_evidence_age_ms=120_000,
                controls=(
                    ComplianceControlRequirement(
                        control_id="C-REG-1",
                        required_audit_actions=frozenset({"COMPLIANCE_FRAMEWORK_REGISTERED"}),
                    ),
                ),
            ),
        )
        pub_key = orch.compliance_attester.export_auditor_verification_key(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            framework_id="fw-eu-ai-act",
        )
        self.assertEqual(len(pub_key), 64)
        self.assertEqual(pub_key[:28], ZKCOMP1_PUBLIC_KEY_MAGIC)

        c_out0 = orch.compliance_attester.compile_compliance_attestation(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            framework_id="fw-eu-ai-act",
        )
        c_out1 = orch.compliance_attester.compile_compliance_attestation(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            framework_id="fw-eu-ai-act",
        )
        doc0 = verify_external_compliance_bundle(
            signed_auditor_bundle=c_out0.external_bundle.signed_auditor_bundle,
            auditor_verification_key=pub_key,
            expected_framework_id="fw-eu-ai-act",
            expected_tenant_commitment=c_fw_a,
        )
        doc1 = verify_external_compliance_bundle(
            signed_auditor_bundle=c_out1.external_bundle.signed_auditor_bundle,
            auditor_verification_key=pub_key,
            expected_framework_id="fw-eu-ai-act",
            expected_tenant_commitment=c_fw_a,
        )
        self.assertEqual(doc0["ots_leaf_index"], 0)
        self.assertEqual(doc1["ots_leaf_index"], 1)

        new_c_ep = orch.compliance_attester.rotate_compliance_epoch(invalidate_previous_epochs=True)
        self.assertEqual(new_c_ep, 2)
        with self.assertRaises(ComplianceAttestationProofError):
            orch.compliance_attester.verify_compliance_attestation_proof(
                sealed_compliance_proof=c_out0.sealed_compliance_proof,
                expected_tenant_id=tenant_id,
                enforce_live_policy_and_freshness=True,
            )

        # 3. Anti-Sybil sybil_epoch rotation invalidates pre-rotation quorum proofs!
        for idx, (org, cld, mdl) in enumerate(
            (("org-i1", "aws", "claude"), ("org-i2", "gcp", "gemini"), ("org-i3", "azure", "llama")),
            start=1,
        ):
            aid = f"inv-ep-ag-{idx}"
            orch.identity_broker.issue_credential(agent_id=aid, role=SwarmRole.BUILDER)
            orch.anti_sybil_guard.register_bonded_agent(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                agent_id=aid,
                operator_org_id=org,
                cloud_provider_id=cld,
                region_zone_id=f"z-{idx}",
                model_family_id=mdl,
                lineage_root_hash=hashlib.sha256(aid.encode("utf-8")).hexdigest(),
                stake_deposit_micros=15_000,
            )
        q_ep1 = orch.anti_sybil_guard.verify_diverse_quorum(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            ceremony_id="ceremony-ep-1",
            artifact_sha256="a" * 64,
            participant_agent_ids=("inv-ep-ag-1", "inv-ep-ag-2", "inv-ep-ag-3"),
        )
        self.assertEqual(orch.anti_sybil_guard.rotate_sybil_epoch(invalidate_previous_epochs=True), 2)
        with self.assertRaises(AntiSybilProofError):
            orch.anti_sybil_guard.verify_anti_sybil_quorum_proof(
                sealed_anti_sybil_proof=q_ep1.sealed_anti_sybil_proof,
                expected_tenant_id=tenant_id,
                enforce_live_bond_and_revocation=True,
            )

        # 4. Multi-wave DAG upfront proof presence check: missing Wave-2 dataset proof fails BEFORE Wave 1 burns proof!
        b_c = orch.identity_broker.issue_credential(agent_id="ds-b-mw", role=SwarmRole.BUILDER)
        v_c = orch.identity_broker.issue_credential(agent_id="ds-v-mw", role=SwarmRole.INDEPENDENT_VERIFIER)
        man, _ = orch.dataset_lineage_guard.seal_dataset_manifest(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            dataset_id="mw-ds-1",
            trust_tier=DatasetTrustTier.SOVEREIGN_GOLD_CORPUS,
            samples=(
                DatasetSampleRecord(
                    sample_id="s1",
                    source_uri="https://corpus.example/mw1",
                    license_spdx="Apache-2.0",
                    input_text="Clean multi-wave DAG sample.",
                    target_output_text="Approved multi-wave output.",
                ),
            ),
        )
        ch_mw = orch.dataset_lineage_guard.issue_dataset_pin_challenge(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            manifest=man,
        )
        orch.dataset_lineage_guard.attest_dataset_manifest(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            challenge_id=ch_mw.challenge_id,
            builder_attestation=b_c.sign_proposal_attestation(
                proposal_id=ch_mw.proposal_id,
                challenge_nonce=ch_mw.challenge_nonce,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ch_mw.manifest_sha256,
                proof_bundle_sha256=man.samples_merkle_root,
                evidence_summary="Builder verified multi-wave dataset.",
            ),
            verifier_attestation=v_c.sign_proposal_attestation(
                proposal_id=ch_mw.proposal_id,
                challenge_nonce=ch_mw.challenge_nonce,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ch_mw.manifest_sha256,
                proof_bundle_sha256=man.samples_merkle_root,
                evidence_summary="Verifier confirmed multi-wave dataset.",
            ),
        )
        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="mw_ds_read",
                        fields={"query_tag": FieldSpec("str", required=True, max_length=64)},
                    ),
                    required_scope="rag:query",
                    max_cost_micros=60,
                    handler=_rag_synthesis_handler,
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="mw_ds_read",
                    postcondition=lambda a, o: (o.get("answer_code") == "VERIFIED_GROUNDED", "ok"),
                    allow_degraded_fallback=False,
                ),
                required_dataset_id="mw-ds-1",
                require_dataset_lineage_proof=True,
            )
        )
        w1_ds_proof = orch.dataset_lineage_guard.issue_dataset_lineage_proof(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id="sess-mw-1",
            dataset_id="mw-ds-1",
            expected_tool_name="mw_ds_read",
        )
        dag_eng_mw = VerifiableSpeculativeDagEngine(orchestrator=orch)
        dag_mw = dag_eng_mw.compile_dag(
            dag_id="dag-mw-missing-w2",
            nodes=(
                DagNodeSpec(
                    node_id="w1",
                    tool_name="mw_ds_read",
                    static_arguments={"query_tag": "step1"},
                    read_resources=frozenset({"r:1"}),
                    sealed_dataset_lineage_proof=w1_ds_proof.sealed_dataset_lineage_proof,
                ),
                DagNodeSpec(
                    node_id="w2",
                    tool_name="mw_ds_read",
                    depends_on=("w1",),
                    static_arguments={"query_tag": "step2"},
                    read_resources=frozenset({"r:2"}),
                    sealed_dataset_lineage_proof=None,
                ),
            ),
        )
        with self.assertRaises(Exception) as mw_ctx:
            dag_eng_mw.execute_dag(
                compiled_dag=dag_mw,
                capability_token=tok,
                expected_tenant_id=tenant_id,
                session_id="sess-mw-1",
            )
        mw_cause = getattr(mw_ctx.exception, "cause", mw_ctx.exception)
        self.assertIsInstance(mw_cause, DatasetLineageError)
        # Wave 1's single-use dataset proof MUST remain unburned and usable!
        out_ok = orch.execute_governed_tool(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id="sess-mw-1",
            request_id="req-mw-unburned-1",
            tool_name="mw_ds_read",
            arguments={"query_tag": "step1"},
            sealed_dataset_lineage_proof=w1_ds_proof.sealed_dataset_lineage_proof,
        )
        self.assertEqual(out_ok.frozen_output["answer_code"], "VERIFIED_GROUNDED")


if __name__ == "__main__":
    unittest.main()
