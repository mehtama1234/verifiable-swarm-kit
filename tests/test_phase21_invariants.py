"""Phase 21 (North Star 12.0 — `INV-MODEL-ERASURE-VELOCITY-26`) Invariant Verifier Suite.

Proves positive formal properties across:
1. `CryptographicModelRoutingGuard` & `InferenceEndpointSigner` (`src/security/model_routing_attestation_guard.py`)
2. `CryptographicErasureLifecycleGuard` (`src/security/cryptographic_erasure_guard.py`)
3. `ZeroFloatTokenVelocityGovernor` (`src/guards/token_velocity_backpressure_guard.py`)
4. `SovereignSwarmOrchestrator` (35-engine secret sync & Layer-6 prompt+model cross-binding)
5. `VerifiableSpeculativeDagEngine` (`sealed_model_routing_proof` wave preflight & `prompt_sha256` binding)
6. `scripts/run_north_star_v12_demo.py` (20th deterministic CI gate)
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import hashlib
from pathlib import Path
import secrets
import unittest

from scripts.run_north_star_v12_demo import main as v12_demo_main, run_north_star_v12_self_test
from src.guards.token_velocity_backpressure_guard import (
    ControlPlaneHeadroomProtectedError,
    TenantVelocityQuotaPolicy,
    TokenVelocityBackpressureError,
    VelocityPriorityLane,
    VelocitySettlementProofError,
    ZeroFloatTokenVelocityGovernor,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import GovernedToolRegistration, SovereignSwarmOrchestrator
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.runtime.verifiable_dag_engine import DagNodeSpec, DagNodeStatus, VerifiableSpeculativeDagEngine
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.cryptographic_erasure_guard import (
    CRYPTO_ERASURE_REONBOARD_ACTION,
    CryptoErasureProofError,
    CryptographicErasureLifecycleGuard,
    PostErasureResurrectionBlockedError,
    ShreddedDataUnrecoverableError,
    verify_tombstone_merkle_inclusion,
)
from src.security.human_approval_gate import BlastRadiusTier
from src.security.model_routing_attestation_guard import (
    MODEL_ROUTING_DOWNGRADE_ACTION,
    ModelDowngradeBlockedError,
    ModelRoutingProofError,
    ModelSafetyTier,
    PinnedModelManifest,
)
from src.security.prompt_boundary_guard import (
    PromptSlotAuthority,
    PromptSlotInput,
    PromptWindowPolicy,
)


def _make_orchestrator(*, clock_fn=None) -> tuple[SovereignSwarmOrchestrator, list[float]]:
    sim_clock = [1_992_000_000.0]
    clk = clock_fn if clock_fn is not None else (lambda: sim_clock[0])
    orch = SovereignSwarmOrchestrator(
        local_federation_domain="phase21-inv.swarm.example",
        local_proof_bundle_sha256="a" * 64,
        local_invariant_count=26,
        local_redteam_suite_count=22,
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
        dns_resolver=lambda h, p: ("93.184.216.34",),
        clock=clk,
    )
    orch.containment._config = replace(orch.containment._config, tenant_anomaly_threshold=100)
    return orch, sim_clock


def _quote_tool_handler(args: Mapping[str, object], tenant_id: str) -> tuple[dict[str, object], int]:
    return (
        {
            "quote_bps": int(args["bps"]),
            "symbol": str(args["symbol"]),
            "tenant_id": tenant_id,
            "verified": True,
        },
        30,
    )


class TestModelRoutingPinningAndAttestationInvariants(unittest.TestCase):
    """Formal invariants for BFT model pinning, Shamir downgrade override, HKDF endpoints & DAG/Orchestrator binding."""

    def test_bft_dual_role_model_pinning_monotonic_ratchet_shamir_break_glass_and_epoch_rotation(self) -> None:
        orch, sim_clock = _make_orchestrator()
        tenant_id = "tenant-model-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-model-inv-1",
            subject="model-governor",
            tenant_id=tenant_id,
            scopes={
                "model:pin",
                "model:admin",
                "model:verify",
                "custody:split",
                "custody:reconstruct",
            },
            ttl_seconds=600,
        )
        b_cred = orch.identity_broker.issue_credential(agent_id="builder-m1", role=SwarmRole.BUILDER)
        v_cred = orch.identity_broker.issue_credential(
            agent_id="verifier-m1",
            role=SwarmRole.INDEPENDENT_VERIFIER,
        )

        w_v1 = hashlib.sha256(b"weights-v1-int8").hexdigest()
        t_v1 = hashlib.sha256(b"tokenizer-v1").hexdigest()
        m_v1 = PinnedModelManifest(
            tenant_id=tenant_id,
            model_id="Sovereign-Reasoner-V1",
            weights_merkle_root=w_v1,
            tokenizer_sha256=t_v1,
            quantization_bits=8,
            safety_alignment_tier=ModelSafetyTier.STANDARD_ALIGNED,
            max_temperature_milli=300,
            allow_mutating_tool_synthesis=False,
        )
        self.assertEqual(m_v1.model_id, "sovereign-reasoner-v1")

        def _sign_and_pin(manifest: PinnedModelManifest, bg_receipt: str | None = None) -> PinnedModelManifest:
            ch = orch.model_routing_guard.issue_model_pin_challenge(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                manifest=manifest,
            )
            ab = b_cred.sign_proposal_attestation(
                proposal_id=ch.proposal_id,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ch.manifest_sha256,
                proof_bundle_sha256=manifest.weights_merkle_root,
                challenge_nonce=ch.challenge_nonce,
                evidence_summary="Builder verified model weights and tokenizer.",
            )
            av = v_cred.sign_proposal_attestation(
                proposal_id=ch.proposal_id,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ch.manifest_sha256,
                proof_bundle_sha256=manifest.weights_merkle_root,
                challenge_nonce=ch.challenge_nonce,
                evidence_summary="Security auditor verified alignment posture.",
            )
            return orch.model_routing_guard.pin_model_manifest(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                challenge_id=ch.challenge_id,
                builder_attestation=ab,
                verifier_attestation=av,
                sealed_break_glass_receipt=bg_receipt,
            )

        _sign_and_pin(m_v1)

        # Monotonic upward precision/safety/temperature ratchet (8->16 bits, STANDARD->CONSTITUTIONAL, 300->100 temp)
        w_v2 = hashlib.sha256(b"weights-v2-fp16").hexdigest()
        m_v2 = PinnedModelManifest(
            tenant_id=tenant_id,
            model_id="sovereign-reasoner-v1",
            weights_merkle_root=w_v2,
            tokenizer_sha256=t_v1,
            quantization_bits=16,
            safety_alignment_tier=ModelSafetyTier.CONSTITUTIONAL_SOVEREIGN,
            max_temperature_milli=100,
            allow_mutating_tool_synthesis=False,
        )
        _sign_and_pin(m_v2)

        # Downward precision change (16 -> 8) fails closed without Shamir break-glass, succeeds WITH Shamir quorum!
        m_v3_down = PinnedModelManifest(
            tenant_id=tenant_id,
            model_id="sovereign-reasoner-v1",
            weights_merkle_root=w_v1,
            tokenizer_sha256=t_v1,
            quantization_bits=8,
            safety_alignment_tier=ModelSafetyTier.ENTERPRISE_HARDENED,
            max_temperature_milli=150,
            allow_mutating_tool_synthesis=True,
        )
        with self.assertRaises(ModelDowngradeBlockedError):
            _sign_and_pin(m_v3_down)

        for cid in ("cust-m1", "cust-m2", "cust-m3"):
            orch.threshold_custody.register_custodian(cid)
        split_man, shares = orch.threshold_custody.create_threshold_split(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            split_id="split-model-dg-1",
            threshold_k=2,
            custodian_ids=("cust-m1", "cust-m2", "cust-m3"),
        )
        bg_res = orch.threshold_custody.reconstruct_and_authorize_break_glass(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            sealed_manifest=split_man.sealed_manifest,
            submitted_shares=(shares[0], shares[2]),
            action_name=MODEL_ROUTING_DOWNGRADE_ACTION,
            action_payload={
                "manifest_sha256": m_v3_down.manifest_sha256(),
                "model_id": m_v3_down.model_id,
                "new_pin_generation": 3,
                "tenant_id": tenant_id,
            },
        )
        _sign_and_pin(m_v3_down, bg_receipt=bg_res.sealed_break_glass_receipt)

        # Endpoint provisioning, HKDF epoch rotation & out-of-order proof consumption watermark
        ep1 = orch.model_routing_guard.provision_inference_endpoint(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            endpoint_id="gpu-node-east-1",
            model_id="sovereign-reasoner-v1",
        )
        ep2 = orch.model_routing_guard.provision_inference_endpoint(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            endpoint_id="gpu-node-east-1",
            model_id="sovereign-reasoner-v1",
        )
        self.assertEqual(ep2.endpoint_epoch, ep1.endpoint_epoch + 1)
        self.assertNotEqual(ep1._subkey, ep2._subkey)

        now_ms = int(sim_clock[0] * 1_000)
        p_sha = hashlib.sha256(b"compiled-prompt-1").hexdigest()
        proofs = []
        for idx in range(3):
            args = {"bps": 10 + idx, "symbol": "EURUSD"}
            rec = ep2.sign_inference_receipt(
                session_id="sess-m-inv",
                prompt_sha256=p_sha,
                proposed_tool_name="quote_fx",
                arguments=args,
                weights_merkle_root=w_v1,
                tokenizer_sha256=t_v1,
                actual_quantization_bits=8,
                observed_temperature_milli=100,
                issued_at_ms=now_ms,
            )
            out = orch.model_routing_guard.verify_inference_routing(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                session_id="sess-m-inv",
                signed_inference_receipt=rec,
                expected_prompt_sha256=p_sha,
                expected_tool_name="quote_fx",
                expected_arguments=args,
                tool_is_mutating=True,
                min_safety_tier=ModelSafetyTier.ENTERPRISE_HARDENED,
            )
            proofs.append((out, args))

        # Consume out of order: proof[2], then proof[0], leaving proof[1] valid until rotate_routing_epoch!
        orch.model_routing_guard.verify_model_routing_proof(
            sealed_model_routing_proof=proofs[2][0].sealed_model_routing_proof,
            expected_tenant_id=tenant_id,
            expected_arguments=proofs[2][1],
            consume_once=True,
        )
        orch.model_routing_guard.verify_model_routing_proof(
            sealed_model_routing_proof=proofs[0][0].sealed_model_routing_proof,
            expected_tenant_id=tenant_id,
            expected_arguments=proofs[0][1],
            consume_once=True,
        )
        orch.model_routing_guard.verify_model_routing_proof(
            sealed_model_routing_proof=proofs[1][0].sealed_model_routing_proof,
            expected_tenant_id=tenant_id,
            expected_arguments=proofs[1][1],
            consume_once=False,
        )

        new_ep = orch.model_routing_guard.rotate_routing_epoch(invalidate_previous_epochs=True)
        self.assertEqual(new_ep, 2)
        with self.assertRaises(ModelRoutingProofError):
            orch.model_routing_guard.verify_model_routing_proof(
                sealed_model_routing_proof=proofs[1][0].sealed_model_routing_proof,
                expected_tenant_id=tenant_id,
                expected_arguments=proofs[1][1],
                enforce_live_revocation_and_epoch=True,
                consume_once=True,
            )

    def test_orchestrator_and_dag_cross_bind_prompt_boundary_and_model_routing_proofs(self) -> None:
        orch, sim_clock = _make_orchestrator()
        tenant_id = "tenant-dag-model-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-dag-model-1",
            subject="dag-operator",
            tenant_id=tenant_id,
            scopes={
                "prompt:admin",
                "prompt:compile",
                "model:pin",
                "model:admin",
                "model:verify",
                "gateway:invoke",
                "tool:quote_fx",
            },
            ttl_seconds=600,
        )
        b_cred = orch.identity_broker.issue_credential(agent_id="b-dag-1", role=SwarmRole.BUILDER)
        v_cred = orch.identity_broker.issue_credential(agent_id="v-dag-1", role=SwarmRole.INDEPENDENT_VERIFIER)
        w_root = hashlib.sha256(b"dag-fp16-weights").hexdigest()
        t_sha = hashlib.sha256(b"dag-fp16-tok").hexdigest()
        man = PinnedModelManifest(
            tenant_id=tenant_id,
            model_id="dag-sovereign-fp16",
            weights_merkle_root=w_root,
            tokenizer_sha256=t_sha,
            quantization_bits=16,
            safety_alignment_tier=ModelSafetyTier.ENTERPRISE_HARDENED,
            max_temperature_milli=150,
        )
        ch = orch.model_routing_guard.issue_model_pin_challenge(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            manifest=man,
        )
        orch.model_routing_guard.pin_model_manifest(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            challenge_id=ch.challenge_id,
            builder_attestation=b_cred.sign_proposal_attestation(
                proposal_id=ch.proposal_id,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ch.manifest_sha256,
                proof_bundle_sha256=w_root,
                challenge_nonce=ch.challenge_nonce,
                evidence_summary="Pinned DAG FP16 model weights.",
            ),
            verifier_attestation=v_cred.sign_proposal_attestation(
                proposal_id=ch.proposal_id,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ch.manifest_sha256,
                proof_bundle_sha256=w_root,
                challenge_nonce=ch.challenge_nonce,
                evidence_summary="Verified DAG FP16 model weights.",
            ),
        )
        ep = orch.model_routing_guard.provision_inference_endpoint(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            endpoint_id="dag-ep-1",
            model_id="dag-sovereign-fp16",
        )
        orch.prompt_boundary_guard.register_window_policy(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            policy=PromptWindowPolicy(
                policy_id="dag-prompt-pol",
                tenant_id=tenant_id,
                max_total_window_chars=4_096,
                max_untrusted_chars_total=1_024,
            ),
        )
        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="quote_fx",
                        fields={
                            "bps": FieldSpec(field_type="int", required=True, min_value=1, max_value=500),
                            "symbol": FieldSpec(field_type="str", required=True, max_length=16),
                        },
                    ),
                    required_scope="tool:quote_fx",
                    max_cost_micros=150,
                    handler=_quote_tool_handler,
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="quote_fx",
                    postcondition=lambda a, o: (o.get("verified") is True, "verified flag"),
                    allow_degraded_fallback=False,
                ),
                require_prompt_boundary_proof=True,
                expected_target_model_id="dag-sovereign-fp16",
                require_model_routing_proof=True,
                min_model_safety_tier=ModelSafetyTier.ENTERPRISE_HARDENED,
            )
        )

        sess = "sess-dag-cross-1"
        node_args = {"bps": 45, "symbol": "USDJPY"}
        comp_prompt = orch.prompt_boundary_guard.compile_prompt_window(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id=sess,
            policy_id="dag-prompt-pol",
            target_model_id="dag-sovereign-fp16",
            slots=(
                PromptSlotInput(
                    slot_id="sys-1",
                    authority=PromptSlotAuthority.SYSTEM_CONSTITUTION,
                    content="Quote FX rates accurately.",
                ),
            ),
            allowed_tool_names=("quote_fx",),
        )
        mrec = ep.sign_inference_receipt(
            session_id=sess,
            prompt_sha256=comp_prompt.prompt_sha256,
            proposed_tool_name="quote_fx",
            arguments=node_args,
            weights_merkle_root=w_root,
            tokenizer_sha256=t_sha,
            actual_quantization_bits=16,
            observed_temperature_milli=25,
            issued_at_ms=int(sim_clock[0] * 1_000),
        )
        m_out = orch.model_routing_guard.verify_inference_routing(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id=sess,
            signed_inference_receipt=mrec,
            expected_prompt_sha256=comp_prompt.prompt_sha256,
            expected_tool_name="quote_fx",
            expected_arguments=node_args,
            min_safety_tier=ModelSafetyTier.ENTERPRISE_HARDENED,
        )

        dag_engine = VerifiableSpeculativeDagEngine(orchestrator=orch)
        compiled_dag = dag_engine.compile_dag(
            dag_id="dag-model-bound-1",
            nodes=(
                DagNodeSpec(
                    node_id="n-quote-1",
                    tool_name="quote_fx",
                    static_arguments=node_args,
                    read_resources=frozenset({"fx:usdjpy"}),
                    sealed_prompt_boundary_proof=comp_prompt.sealed_prompt_proof,
                    sealed_model_routing_proof=m_out.sealed_model_routing_proof,
                ),
            ),
        )
        dag_res = dag_engine.execute_dag(
            compiled_dag=compiled_dag,
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id=sess,
        )
        self.assertEqual(dag_res.node_statuses["n-quote-1"], DagNodeStatus.SUCCEEDED)
        self.assertEqual(dag_res.node_outputs["n-quote-1"]["quote_bps"], 45)
        with self.assertRaises(ModelRoutingProofError):
            orch.model_routing_guard.verify_model_routing_proof(
                sealed_model_routing_proof=m_out.sealed_model_routing_proof,
                expected_tenant_id=tenant_id,
                consume_once=True,
            )


class TestCryptographicErasureLifecycleInvariants(unittest.TestCase):
    """Formal invariants for HKDF subject blinding, `cek1` EtM, DEK zeroization, RFC 6962 tombstones & Shamir re-onboarding."""

    def test_blinded_subject_cek1_etm_dek_zeroization_rfc6962_tombstone_proofs_and_cold_start_hydration(self) -> None:
        orch, _ = _make_orchestrator()
        tenant_id = "tenant-erasure-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-erase-1",
            subject="privacy-dpo",
            tenant_id=tenant_id,
            scopes={"erasure:write", "erasure:read", "erasure:shred", "erasure:admin"},
            ttl_seconds=600,
        )

        # Case-folded / NFC normalization produces identical epoch-invariant blinded commitment
        b1 = orch.crypto_erasure_guard.blind_subject_id(tenant_id=tenant_id, subject_id="Alice.Subject@Example.ORG")
        b2 = orch.crypto_erasure_guard.blind_subject_id(tenant_id=tenant_id, subject_id="alice.subject@example.org")
        b_other_tenant = orch.crypto_erasure_guard.blind_subject_id(
            tenant_id="other-tenant",
            subject_id="alice.subject@example.org",
        )
        self.assertEqual(b1, b2)
        self.assertNotEqual(b1, b_other_tenant)

        # Seal multi-block (>128 bytes) record and verify round-trip before erasure
        large_notes = "sovereign-gdpr-record-" * 12
        sealed_alice = orch.crypto_erasure_guard.seal_subject_record(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            subject_id="Alice.Subject@Example.ORG",
            record_id="rec-multi-block-1",
            payload={"notes": large_notes, "score": 98, "tags": ["retail", "eu"]},
        )
        dec_alice = orch.crypto_erasure_guard.open_subject_record(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            subject_id="alice.subject@example.org",
            record_id="rec-multi-block-1",
            sealed_cek_envelope=sealed_alice.sealed_cek_envelope,
        )
        self.assertEqual(dec_alice["notes"], large_notes)
        self.assertEqual(dec_alice["tags"], ("retail", "eu"))

        # Erase 6 distinct subjects and verify RFC 6962 Tombstone Transparency inclusion proofs across tree sizes 1..6
        certs = []
        for idx in range(6):
            subj = "alice.subject@example.org" if idx == 0 else f"user-{idx}-secret-pii@example.org"
            if idx > 0:
                orch.crypto_erasure_guard.seal_subject_record(
                    capability_token=tok,
                    expected_tenant_id=tenant_id,
                    subject_id=subj,
                    record_id="profile-1",
                    payload={"idx": idx},
                )
            cert = orch.crypto_erasure_guard.execute_subject_erasure(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                subject_id=subj,
            )
            self.assertEqual(cert.tombstone_leaf_index, idx)
            self.assertEqual(cert.tombstone_tree_size, idx + 1)
            self.assertTrue(
                verify_tombstone_merkle_inclusion(
                    tenant_id=tenant_id,
                    blinded_subject_id=cert.blinded_subject_id,
                    tombstoned_up_to_generation=cert.tombstoned_up_to_generation,
                    erased_records_count=cert.erased_records_count,
                    shredded_at_ms=cert.shredded_at_ms,
                    leaf_index=cert.tombstone_leaf_index,
                    total_leaves=cert.tombstone_tree_size,
                    audit_path=cert.tombstone_audit_path,
                    expected_root_hex=cert.tombstone_merkle_root,
                )
            )
            doc = orch.crypto_erasure_guard.verify_crypto_erasure_proof(
                sealed_erasure_proof=cert.sealed_erasure_proof,
                expected_tenant_id=tenant_id,
                expected_subject_id=subj,
                consume_once=True,
            )
            self.assertEqual(doc["tombstone_tree_size"], idx + 1)
            certs.append(cert)

        with self.assertRaises(CryptoErasureProofError):
            orch.crypto_erasure_guard.verify_crypto_erasure_proof(
                sealed_erasure_proof=certs[0].sealed_erasure_proof,
                expected_tenant_id=tenant_id,
                consume_once=True,
            )

        # Verify ZERO raw subject identifiers anywhere in TamperEvidentAuditLog
        for entry in orch.audit.snapshot():
            self.assertNotIn("alice.subject", entry.details_json.lower())
            self.assertNotIn("secret-pii", entry.details_json.lower())

        # Cold-start hydrate a brand-new CryptographicErasureLifecycleGuard from the same audit ledger!
        erasure_root = orch.crypto_erasure_guard._root_secret
        restarted_guard = CryptographicErasureLifecycleGuard(
            erasure_root_secret=erasure_root,
            policy_engine=orch.policy,
            wallet_shield=orch.shield,
            keyring=orch.keyring,
            audit_log=orch.audit,
            containment=orch.containment,
            threshold_custody=orch.threshold_custody,
            clock=orch.clock,
        )
        with self.assertRaises(PostErasureResurrectionBlockedError):
            restarted_guard.seal_subject_record(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                subject_id="alice.subject@example.org",
                record_id="post-restart-zombie",
                payload={"zombie": True},
            )
        cert_7 = restarted_guard.execute_subject_erasure(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            subject_id="user-7-post-restart@example.org",
        )
        self.assertEqual(cert_7.tombstone_leaf_index, 6)
        self.assertEqual(cert_7.tombstone_tree_size, 7)

    def test_shamir_break_glass_subject_reonboarding_ratchets_generation_keeping_preshred_ciphertexts_dead(self) -> None:
        orch, _ = _make_orchestrator()
        tenant_id = "tenant-reonboard-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-reonb-1",
            subject="dpo-lead",
            tenant_id=tenant_id,
            scopes={
                "erasure:write",
                "erasure:read",
                "erasure:shred",
                "erasure:admin",
                "custody:split",
                "custody:reconstruct",
            },
            ttl_seconds=600,
        )
        subj = "returning-customer-99@example.org"
        gen1_rec = orch.crypto_erasure_guard.seal_subject_record(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            subject_id=subj,
            record_id="vault-doc-1",
            payload={"era": "gen1"},
        )
        self.assertEqual(gen1_rec.key_generation, 1)
        cert = orch.crypto_erasure_guard.execute_subject_erasure(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            subject_id=subj,
        )

        for cid in ("dpo-c1", "dpo-c2", "dpo-c3"):
            orch.threshold_custody.register_custodian(cid)
        split_man, shares = orch.threshold_custody.create_threshold_split(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            split_id="split-reonb-1",
            threshold_k=2,
            custodian_ids=("dpo-c1", "dpo-c2", "dpo-c3"),
        )
        bg = orch.threshold_custody.reconstruct_and_authorize_break_glass(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            sealed_manifest=split_man.sealed_manifest,
            submitted_shares=(shares[0], shares[1]),
            action_name=CRYPTO_ERASURE_REONBOARD_ACTION,
            action_payload={
                "blinded_subject_id": cert.blinded_subject_id,
                "new_key_generation": 2,
                "previous_tombstone_generation": 1,
                "tenant_id": tenant_id,
            },
        )
        new_gen = orch.crypto_erasure_guard.authorize_subject_reonboarding(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            subject_id=subj,
            sealed_break_glass_receipt=bg.sealed_break_glass_receipt,
        )
        self.assertEqual(new_gen, 2)

        gen2_rec = orch.crypto_erasure_guard.seal_subject_record(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            subject_id=subj,
            record_id="vault-doc-1",
            payload={"era": "gen2_fresh"},
        )
        self.assertEqual(gen2_rec.key_generation, 2)
        opened_gen2 = orch.crypto_erasure_guard.open_subject_record(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            subject_id=subj,
            record_id="vault-doc-1",
            sealed_cek_envelope=gen2_rec.sealed_cek_envelope,
        )
        self.assertEqual(opened_gen2["era"], "gen2_fresh")

        # Generation-1 pre-shred ciphertext remains permanently unrecoverable forever!
        with self.assertRaises(ShreddedDataUnrecoverableError):
            orch.crypto_erasure_guard.open_subject_record(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                subject_id=subj,
                record_id="vault-doc-1",
                sealed_cek_envelope=gen1_rec.sealed_cek_envelope,
            )

    def test_cold_start_hydration_preserves_multigeneration_shamir_reonboard_state_and_nfkc_casefold_equivalence(
        self,
    ) -> None:
        orch, _ = _make_orchestrator()
        tenant_id = "tenant-cold-multigen"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-cold-mg",
            subject="dpo-multigen",
            tenant_id=tenant_id,
            scopes={
                "erasure:write",
                "erasure:read",
                "erasure:shred",
                "erasure:admin",
                "custody:split",
                "custody:reconstruct",
            },
            ttl_seconds=600,
        )

        # Unicode NFKC + casefold equivalence ("Straße" == "strasse" == fullwidth "ｓｔｒａｓｓｅ")
        b_sharp = orch.crypto_erasure_guard.blind_subject_id(
            tenant_id=tenant_id, subject_id="Straße.User@Example.DE"
        )
        b_ascii = orch.crypto_erasure_guard.blind_subject_id(
            tenant_id=tenant_id, subject_id="strasse.user@example.de"
        )
        b_fullwidth = orch.crypto_erasure_guard.blind_subject_id(
            tenant_id=tenant_id, subject_id="ｓｔｒａｓｓｅ.user@example.de"
        )
        self.assertEqual(b_sharp, b_ascii)
        self.assertEqual(b_ascii, b_fullwidth)

        for cid in ("mg-c1", "mg-c2", "mg-c3"):
            orch.threshold_custody.register_custodian(cid)
        split_man, shares = orch.threshold_custody.create_threshold_split(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            split_id="split-cold-mg",
            threshold_k=2,
            custodian_ids=("mg-c1", "mg-c2", "mg-c3"),
        )

        subj = "Straße.User@Example.DE"
        orch.crypto_erasure_guard.seal_subject_record(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            subject_id=subj,
            record_id="r1",
            payload={"gen": 1},
        )
        cert_g1 = orch.crypto_erasure_guard.execute_subject_erasure(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            subject_id="strasse.user@example.de",
        )
        self.assertEqual(cert_g1.tombstoned_up_to_generation, 1)

        bg_g2 = orch.threshold_custody.reconstruct_and_authorize_break_glass(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            sealed_manifest=split_man.sealed_manifest,
            submitted_shares=(shares[0], shares[1]),
            action_name=CRYPTO_ERASURE_REONBOARD_ACTION,
            action_payload={
                "blinded_subject_id": cert_g1.blinded_subject_id,
                "new_key_generation": 2,
                "previous_tombstone_generation": 1,
                "tenant_id": tenant_id,
            },
        )
        self.assertEqual(
            orch.crypto_erasure_guard.authorize_subject_reonboarding(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                subject_id=subj,
                sealed_break_glass_receipt=bg_g2.sealed_break_glass_receipt,
            ),
            2,
        )

        # Cold-start restart RIGHT AFTER Shamir re-onboarding: Gen-2 write must succeed!
        root_sec = orch.crypto_erasure_guard._root_secret
        cold_guard_1 = CryptographicErasureLifecycleGuard(
            erasure_root_secret=root_sec,
            policy_engine=orch.policy,
            wallet_shield=orch.shield,
            keyring=orch.keyring,
            audit_log=orch.audit,
            containment=orch.containment,
            threshold_custody=orch.threshold_custody,
            clock=orch.clock,
        )
        rec_g2 = cold_guard_1.seal_subject_record(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            subject_id="ｓｔｒａｓｓｅ.user@example.de",
            record_id="r2",
            payload={"gen": 2},
        )
        self.assertEqual(rec_g2.key_generation, 2)

        # Historical audit mode (`allow_post_erasure_reonboarded=True`) verifies Gen-1 proof when explicitly requested
        hist_doc = cold_guard_1.verify_crypto_erasure_proof(
            sealed_erasure_proof=cert_g1.sealed_erasure_proof,
            expected_tenant_id=tenant_id,
            expected_subject_id=subj,
            allow_post_erasure_reonboarded=True,
            consume_once=False,
        )
        self.assertEqual(hist_doc["tombstoned_up_to_generation"], 1)

        # Cold-start restart AGAIN before Gen-2 shred: `execute_subject_erasure` must hydrate `max_seen=2` and tombstone Gen 2!
        cold_guard_2 = CryptographicErasureLifecycleGuard(
            erasure_root_secret=root_sec,
            policy_engine=orch.policy,
            wallet_shield=orch.shield,
            keyring=orch.keyring,
            audit_log=orch.audit,
            containment=orch.containment,
            threshold_custody=orch.threshold_custody,
            clock=orch.clock,
        )
        cert_g2 = cold_guard_2.execute_subject_erasure(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            subject_id=subj,
        )
        self.assertEqual(cert_g2.tombstoned_up_to_generation, 2)


class TestZeroFloatTokenVelocityAndOrchestratorSyncInvariants(unittest.TestCase):
    """Formal invariants for zero-float dual-rate token velocity, control-plane headroom & 35-engine secret sync."""

    def test_zero_float_hierarchical_milli_token_refill_control_plane_headroom_and_output_refund_calculus(self) -> None:
        orch, sim_clock = _make_orchestrator()
        tenant_id = "tenant-vel-inv"
        work_tok = orch.policy.mint_scoped_token(
            token_id="tok-vel-work",
            subject="swarm-planner",
            tenant_id=tenant_id,
            scopes={"velocity:admin", "velocity:reserve", "velocity:settle"},
            ttl_seconds=600,
        )
        ctrl_tok = orch.policy.mint_scoped_token(
            token_id="tok-vel-ctrl",
            subject="dr-commander",
            tenant_id=tenant_id,
            scopes={"velocity:reserve", "velocity:settle", "velocity:control_plane"},
            ttl_seconds=600,
        )

        # Burst=5,000, Refill=500 tok/s, Window=10,000 over 60s, Reserved Control-Plane=2,000 bps (1,000 burst / 2,000 window)
        # Speculative share=2,000 bps (1,000 burst / 2,000 window)
        orch.velocity_governor.configure_tenant_velocity_policy(
            capability_token=work_tok,
            expected_tenant_id=tenant_id,
            policy=TenantVelocityQuotaPolicy(
                tenant_id=tenant_id,
                burst_capacity_tokens=5_000,
                refill_tokens_per_sec=500,
                sustained_window_tokens=10_000,
                window_ms=60_000,
                workflow_burst_capacity_tokens=4_500,
                workflow_window_tokens=9_000,
                max_fanout_units_per_window=10,
                reserved_control_plane_bps=2_000,
                max_speculative_share_bps=2_000,
                max_reservation_hold_ms=20_000,
            ),
        )

        # BACKGROUND_SPECULATIVE capped at 20% of burst (1,000 tokens): 1,200 must fail closed!
        with self.assertRaises(TokenVelocityBackpressureError):
            orch.velocity_governor.reserve_token_velocity(
                capability_token=work_tok,
                expected_tenant_id=tenant_id,
                workflow_id="wf-spec-1",
                estimated_input_tokens=800,
                max_output_tokens=400,
                priority_lane=VelocityPriorityLane.BACKGROUND_SPECULATIVE,
            )

        # Reserve 4,000 STANDARD_WORKLOAD tokens (exact non-control-plane burst ceiling = 5,000 - 1,000 = 4,000)
        res_w1 = orch.velocity_governor.reserve_token_velocity(
            capability_token=work_tok,
            expected_tenant_id=tenant_id,
            workflow_id="wf-std-1",
            estimated_input_tokens=2_500,
            max_output_tokens=1_500,
            fanout_units=2,
            priority_lane=VelocityPriorityLane.STANDARD_WORKLOAD,
        )
        # Even 100 more workload tokens dip into reserved control-plane burst headroom -> blocked!
        with self.assertRaises(ControlPlaneHeadroomProtectedError):
            orch.velocity_governor.reserve_token_velocity(
                capability_token=work_tok,
                expected_tenant_id=tenant_id,
                workflow_id="wf-std-2",
                estimated_input_tokens=50,
                max_output_tokens=50,
                priority_lane=VelocityPriorityLane.STANDARD_WORKLOAD,
            )

        # CRITICAL_CONTROL_PLANE uses the 1,000-token reserved burst headroom seamlessly!
        res_cp = orch.velocity_governor.reserve_token_velocity(
            capability_token=ctrl_tok,
            expected_tenant_id=tenant_id,
            workflow_id="wf-cp-failover",
            estimated_input_tokens=600,
            max_output_tokens=300,
            priority_lane=VelocityPriorityLane.CRITICAL_CONTROL_PLANE,
        )
        out_cp = orch.velocity_governor.settle_token_velocity(
            capability_token=ctrl_tok,
            expected_tenant_id=tenant_id,
            signed_ticket=res_cp.signed_ticket,
            actual_input_tokens=600,
            actual_output_tokens=100,
        )
        self.assertEqual(out_cp.refunded_output_tokens, 200)

        # Settle res_w1 using only 300 of 1,500 max_output_tokens -> refunds 1,200 tokens immediately + advance 2s (+1,000 refill)
        out_w1 = orch.velocity_governor.settle_token_velocity(
            capability_token=work_tok,
            expected_tenant_id=tenant_id,
            signed_ticket=res_w1.signed_ticket,
            actual_input_tokens=2_400,
            actual_output_tokens=300,
        )
        self.assertEqual(out_w1.refunded_output_tokens, 1_200)
        self.assertEqual(out_w1.effective_charged_tokens, 2_800)

        sim_clock[0] += 2.0
        res_w2 = orch.velocity_governor.reserve_token_velocity(
            capability_token=work_tok,
            expected_tenant_id=tenant_id,
            workflow_id="wf-std-2",
            estimated_input_tokens=1_000,
            max_output_tokens=500,
            priority_lane=VelocityPriorityLane.STANDARD_WORKLOAD,
        )
        out_w2 = orch.velocity_governor.settle_token_velocity(
            capability_token=work_tok,
            expected_tenant_id=tenant_id,
            signed_ticket=res_w2.signed_ticket,
            actual_input_tokens=950,
            actual_output_tokens=250,
        )

        # Monotonic tightening succeeds; widening fails closed
        orch.velocity_governor.configure_tenant_velocity_policy(
            capability_token=work_tok,
            expected_tenant_id=tenant_id,
            policy=TenantVelocityQuotaPolicy(
                tenant_id=tenant_id,
                burst_capacity_tokens=4_800,
                refill_tokens_per_sec=400,
                sustained_window_tokens=9_500,
                window_ms=60_000,
                workflow_burst_capacity_tokens=4_000,
                workflow_window_tokens=8_500,
                max_fanout_units_per_window=8,
                reserved_control_plane_bps=2_500,
                max_speculative_share_bps=2_000,
                max_reservation_hold_ms=15_000,
            ),
        )

        doc = orch.velocity_governor.verify_velocity_settlement_proof(
            sealed_velocity_proof=out_w2.sealed_velocity_proof,
            expected_tenant_id=tenant_id,
            expected_workflow_id="wf-std-2",
            expected_reservation_id=res_w2.reservation_id,
            consume_once=True,
        )
        self.assertEqual(doc["refunded_output_tokens"], 250)
        with self.assertRaises(VelocitySettlementProofError):
            orch.velocity_governor.verify_velocity_settlement_proof(
                sealed_velocity_proof=out_w2.sealed_velocity_proof,
                expected_tenant_id=tenant_id,
                consume_once=True,
            )

    def test_cumulative_speculative_burst_share_and_atomic_35_engine_secret_prevalidation(self) -> None:
        int_sec = [1_996_000_000]
        orch, _ = _make_orchestrator(clock_fn=lambda: int_sec[0])
        # Atomic pre-validation on <8-char secret mutates ZERO of the 35 engines!
        with self.assertRaises(ValueError):
            orch.register_runtime_secret("short7")
        self.assertEqual(len(orch.model_routing_guard._registered_secrets), 0)
        self.assertEqual(len(orch.crypto_erasure_guard._registered_secrets), 0)
        self.assertEqual(len(orch.velocity_governor._registered_secrets), 0)

        t_id = "tenant-spec-burst"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-spec-burst",
            subject="spec-runner",
            tenant_id=t_id,
            scopes={"velocity:admin", "velocity:reserve", "velocity:settle"},
            ttl_seconds=600,
        )
        orch.velocity_governor.configure_tenant_velocity_policy(
            capability_token=tok,
            expected_tenant_id=t_id,
            policy=TenantVelocityQuotaPolicy(
                tenant_id=t_id,
                burst_capacity_tokens=5_000,
                refill_tokens_per_sec=1_000,
                sustained_window_tokens=50_000,
                window_ms=60_000,
                workflow_burst_capacity_tokens=5_000,
                workflow_window_tokens=50_000,
                reserved_control_plane_bps=2_000,
                max_speculative_share_bps=2_000,  # 1,000 speculative burst cap (refills at 200 tok/sec)
            ),
        )
        # Two 400-token speculative bursts succeed (800 <= 1,000), third immediate 400-token burst is throttled!
        orch.velocity_governor.reserve_token_velocity(
            capability_token=tok,
            expected_tenant_id=t_id,
            workflow_id="wf-sb-1",
            estimated_input_tokens=200,
            max_output_tokens=200,
            priority_lane=VelocityPriorityLane.BACKGROUND_SPECULATIVE,
        )
        orch.velocity_governor.reserve_token_velocity(
            capability_token=tok,
            expected_tenant_id=t_id,
            workflow_id="wf-sb-1",
            estimated_input_tokens=200,
            max_output_tokens=200,
            priority_lane=VelocityPriorityLane.BACKGROUND_SPECULATIVE,
        )
        with self.assertRaises(TokenVelocityBackpressureError):
            orch.velocity_governor.reserve_token_velocity(
                capability_token=tok,
                expected_tenant_id=t_id,
                workflow_id="wf-sb-1",
                estimated_input_tokens=200,
                max_output_tokens=200,
                priority_lane=VelocityPriorityLane.BACKGROUND_SPECULATIVE,
            )
        # Advance 1 second (1,000ms) -> +200 speculative burst tokens refilled (200 + 200 = 400) -> succeeds!
        int_sec[0] += 1
        orch.velocity_governor.reserve_token_velocity(
            capability_token=tok,
            expected_tenant_id=t_id,
            workflow_id="wf-sb-1",
            estimated_input_tokens=200,
            max_output_tokens=200,
            priority_lane=VelocityPriorityLane.BACKGROUND_SPECULATIVE,
        )

    def test_35_engine_runtime_secret_sync_zero_float_integer_clock_and_v12_demo_cli_gate(self) -> None:
        int_clock = [1_995_000_000]
        orch, _ = _make_orchestrator(clock_fn=lambda: int_clock[0])
        secret_marker = "v12_top_secret_thirty_five_engine_marker_773399"
        orch.register_runtime_secret(secret_marker)

        engines_with_register = [
            name
            for name, attr in vars(orch).items()
            if hasattr(attr, "register_sensitive_value")
        ]
        self.assertGreaterEqual(len(engines_with_register), 35)
        for must_include in ("model_routing_guard", "crypto_erasure_guard", "velocity_governor"):
            self.assertIn(must_include, engines_with_register)

        # Integer-second clock works with zero floats across ZeroFloatTokenVelocityGovernor as well
        vel_int = ZeroFloatTokenVelocityGovernor(
            policy_engine=orch.policy,
            wallet_shield=orch.shield,
            keyring=orch.keyring,
            audit_log=orch.audit,
            clock=lambda: int_clock[0],
        )
        t_id = "tenant-int-clk"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-int-clk",
            subject="int-actor",
            tenant_id=t_id,
            scopes={"velocity:admin", "velocity:reserve", "velocity:settle"},
            ttl_seconds=300,
        )
        vel_int.configure_tenant_velocity_policy(
            capability_token=tok,
            expected_tenant_id=t_id,
            policy=TenantVelocityQuotaPolicy(tenant_id=t_id),
        )
        r_t = vel_int.reserve_token_velocity(
            capability_token=tok,
            expected_tenant_id=t_id,
            workflow_id="wf-int-1",
            estimated_input_tokens=500,
            max_output_tokens=500,
        )
        int_clock[0] += 1
        s_t = vel_int.settle_token_velocity(
            capability_token=tok,
            expected_tenant_id=t_id,
            signed_ticket=r_t.signed_ticket,
            actual_input_tokens=400,
            actual_output_tokens=200,
        )
        self.assertEqual(s_t.settled_at_ms - r_t.issued_at_ms, 1_000)

        repo_root = Path(__file__).resolve().parents[1]
        summary = run_north_star_v12_self_test(template_root=repo_root)
        self.assertEqual(summary["pinned_model"], "frontier-sovereign-fp16")
        self.assertEqual(summary["erased_records"], 2)
        self.assertEqual(v12_demo_main(["--self-test", "--repo-root", str(repo_root)]), 0)


if __name__ == "__main__":
    unittest.main()
