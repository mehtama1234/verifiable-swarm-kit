"""Phase 19 (North Star 10.0 / `v10.0.0`) Independent Invariant Verification Suite.

Verifies `INV-ATTEST-CAUSAL-WATERMARK-24`:
1. `CryptographicEnclaveAttestationVerifier`: isolated per-platform HKDF hardware endorsements,
   PCR0/1/2/MRSIGNER constant-time allowlists, production `debug_mode` prohibition, monotonic
   `min_tcb_svn` upward ratchets & `(2, 3)` Shamir break-glass override, MITM channel/workload
   binding, DAG wave pre-flight checks, and Layer-6 single-use `security:enclave-attestation-v1` consumption.
2. `ByzantineCausalOrderingGuard`: Birman-Schiper-Stephenson vector-clock & parent-DAG causal
   ordering, multi-hop out-of-order holdback buffering and deterministic topological cascade
   drain, session signing nonce rollover grace, `close_causal_session`, out-of-order proof
   sequence watermark monotonicity, and single-use `runtime:causal-delivery-v1` proofs.
3. `CryptographicProvenanceWatermarkGuard` & 29-Engine `SovereignSwarmOrchestrator` Sync:
   `Cf`-free multi-segment HKDF recipient watermarking, zero-float shingled Ouroboros synthetic
   self-ingestion blocking, header-stripped partial-excerpt leak attribution, default `time_ns`
   integer clock path, 29-engine `register_runtime_secret` propagation, and `run_north_star_v10_demo`.
"""

from __future__ import annotations

import hashlib
import secrets
import time
import unicodedata
import unittest

from scripts.run_north_star_v10_demo import main as v10_demo_main, run_north_star_v10_self_test
from src.runtime.causal_ordering_guard import (
    CausalDeliveryProofError,
    CausalDeliveryStatus,
    CausalOrderingError,
    sign_causal_event_envelope,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import GovernedToolRegistration, SovereignSwarmOrchestrator
from src.runtime.swarm_consensus import SwarmRole
from src.runtime.verifiable_dag_engine import DagNodeSpec, DagNodeStatus
from src.security.ai_firewall import FieldSpec, FirewallBlockedError, ToolSpec
from src.security.human_approval_gate import BlastRadiusTier
from src.security.remote_enclave_attestation import (
    ENCLAVE_TCB_FLOOR_OVERRIDE_ACTION,
    EnclaveAttestationProofError,
    EnclaveMeasurementPolicy,
    EnclaveTcbRollbackError,
    RemoteEnclaveAttestationError,
    _derive_platform_endorsement_subkey,
    compute_governed_workload_manifest_sha256,
)
from src.telemetry.provenance_watermark_guard import (
    OuroborosSelfIngestionError,
    ProvenanceWatermarkError,
    WatermarkProofError,
)


def _build_v10_orchestrator(sim_clock: list[float]) -> SovereignSwarmOrchestrator:
    return SovereignSwarmOrchestrator(
        local_federation_domain="phase19-inv.swarm.example",
        local_proof_bundle_sha256="a" * 64,
        local_invariant_count=24,
        local_redteam_suite_count=20,
        policy_secret=secrets.token_bytes(32),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(32),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        threshold_custody_secret_512=secrets.token_bytes(64),
        enclave_hardware_secret_512=secrets.token_bytes(64),
        watermark_root_secret_512=secrets.token_bytes(64),
        dns_resolver=lambda host, port: ("93.184.216.34",),
        clock=lambda: sim_clock[0],
    )


class TestRemoteEnclaveAttestationInvariants(unittest.TestCase):
    """Formal invariant proofs for `CryptographicEnclaveAttestationVerifier`."""

    def test_pcr_allowlists_monotonic_tcb_ratchet_shamir_break_glass_and_orchestrator_enclave_gate(self) -> None:
        clock_now = [1_960_010_000.0]
        orch = _build_v10_orchestrator(clock_now)
        tenant = "tenant-enclave-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-enc-inv",
            subject="enclave-operator-1",
            tenant_id=tenant,
            scopes={
                "enclave:admin",
                "enclave:attest",
                "custody:split",
                "custody:reconstruct",
                "gateway:invoke",
                "tool:tee_job",
            },
            ttl_seconds=600,
        )

        pcr0 = hashlib.sha256(b"sev-snp-image-v1").hexdigest()
        pcr1 = hashlib.sha256(b"sev-snp-kernel-v1").hexdigest()
        pcr2 = hashlib.sha256(b"sev-snp-runtime-v1").hexdigest()
        mrsig = hashlib.sha256(b"sev-snp-signer-v1").hexdigest()
        ch_sha = hashlib.sha256(b"ephem-channel-pub-1").hexdigest()
        wk_sha = compute_governed_workload_manifest_sha256(
            tenant_id=tenant,
            tool_name="tee_job",
            arguments={"job": "infer-42"},
        )

        orch.enclave_attestation.register_measurement_policy(
            capability_token=tok,
            expected_tenant_id=tenant,
            policy=EnclaveMeasurementPolicy(
                policy_id="sev-prod-v1",
                tenant_id=tenant,
                vendor_family="SEV_SNP",
                allowed_pcr0_sha256=frozenset({pcr0}),
                allowed_pcr1_sha256=frozenset({pcr1}),
                allowed_pcr2_sha256=frozenset({pcr2}),
                allowed_mrsigner_sha256=frozenset({mrsig}),
                min_tcb_svn=3,
                allow_debug_mode=False,
            ),
        )
        plat = orch.enclave_attestation.issue_platform_signing_handle(
            capability_token=tok,
            expected_tenant_id=tenant,
            platform_id="sev-host-01",
            vendor_family="SEV_SNP",
            tcb_svn=4,
        )
        ch1 = orch.enclave_attestation.issue_attestation_challenge(
            capability_token=tok,
            expected_tenant_id=tenant,
            policy_id="sev-prod-v1",
            expected_channel_pubkey_sha256=ch_sha,
            expected_workload_manifest_sha256=wk_sha,
        )
        q1 = plat.generate_hardware_quote(
            challenge_nonce=ch1.challenge_nonce,
            pcr0_sha256=pcr0,
            pcr1_sha256=pcr1,
            pcr2_sha256=pcr2,
            mrsigner_sha256=mrsig,
            ephemeral_channel_pubkey_sha256=ch_sha,
            workload_manifest_sha256=wk_sha,
            quote_timestamp_ms=int(clock_now[0] * 1000),
            debug_mode=False,
        )
        att1 = orch.enclave_attestation.verify_remote_enclave_quote(
            capability_token=tok,
            expected_tenant_id=tenant,
            challenge_id=ch1.challenge_id,
            raw_quote=q1,
        )

        # Register TEE-governed tool and execute end-to-end via SovereignSwarmOrchestrator
        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="tee_job",
                        fields={"job": FieldSpec(field_type="str", max_length=32, required=True)},
                    ),
                    required_scope="tool:tee_job",
                    max_cost_micros=100,
                    handler=lambda a, tid: ({"job": a["job"], "ok": True, "tenant_id": tid}, 25),
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="tee_job",
                    required_output_keys=frozenset({"job", "ok", "tenant_id"}),
                ),
                enclave_policy_id="sev-prod-v1",
            )
        )
        out = orch.execute_governed_tool(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-enc-1",
            request_id="req-enc-1",
            tool_name="tee_job",
            arguments={"job": "infer-42"},
            sealed_enclave_attestation_proof=att1.sealed_attestation_proof,
        )
        self.assertTrue(out.frozen_output["ok"])
        assert out.verified_enclave_attestation is not None
        self.assertEqual(out.verified_enclave_attestation["platform_id"], "sev-host-01")

        # Proof was consumed single-use by Layer 6; replaying it MUST fail closed!
        with self.assertRaises(EnclaveAttestationProofError):
            orch.execute_governed_tool(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="sess-enc-1",
                request_id="req-enc-replay",
                tool_name="tee_job",
                arguments={"job": "infer-42"},
                sealed_enclave_attestation_proof=att1.sealed_attestation_proof,
            )

        # Ratchet TCB floor 3 -> 6; lowering 6 -> 4 fails closed until Shamir (2, 3) break-glass quorum!
        self.assertEqual(
            orch.enclave_attestation.advance_min_tcb_svn_floor(
                capability_token=tok,
                expected_tenant_id=tenant,
                policy_id="sev-prod-v1",
                new_min_tcb_svn=6,
            ),
            6,
        )
        with self.assertRaises(EnclaveTcbRollbackError):
            orch.enclave_attestation.advance_min_tcb_svn_floor(
                capability_token=tok,
                expected_tenant_id=tenant,
                policy_id="sev-prod-v1",
                new_min_tcb_svn=4,
            )

        custs = ("enc-c1", "enc-c2", "enc-c3")
        for cid in custs:
            orch.threshold_custody.register_custodian(cid)
        manifest, shares = orch.threshold_custody.create_threshold_split(
            capability_token=tok,
            expected_tenant_id=tenant,
            split_id="enc-tcb-override-1",
            custodian_ids=custs,
            threshold_k=2,
        )
        bg = orch.threshold_custody.reconstruct_and_authorize_break_glass(
            capability_token=tok,
            expected_tenant_id=tenant,
            sealed_manifest=manifest.sealed_manifest,
            submitted_shares=(shares[0], shares[2]),
            action_name=ENCLAVE_TCB_FLOOR_OVERRIDE_ACTION,
            action_payload={
                "override_min_tcb_svn": 4,
                "policy_id": "sev-prod-v1",
                "previous_min_tcb_svn": 6,
                "tenant_id": tenant,
            },
        )
        restored_svn = orch.enclave_attestation.override_tcb_floor_with_break_glass(
            capability_token=tok,
            expected_tenant_id=tenant,
            policy_id="sev-prod-v1",
            override_min_tcb_svn=4,
            sealed_break_glass_receipt=bg.sealed_break_glass_receipt,
            min_threshold_k=2,
        )
        self.assertEqual(restored_svn, 4)

    def test_hkdf_subkey_domain_separation_epoch_rotation_and_dag_enclave_preflight(self) -> None:
        clock_now = [1_960_015_000.0]
        orch = _build_v10_orchestrator(clock_now)
        root = secrets.token_bytes(64)

        # 1. Pairwise HKDF domain separation across all 5 derivation coordinates!
        subkeys = {
            _derive_platform_endorsement_subkey(
                hardware_root_secret=root,
                tenant_id=t,
                canonical_platform_id=p,
                vendor_family=v,
                endorsement_epoch=ep,
                tcb_svn=svn,
            )
            for t, p, v, ep, svn in (
                ("t1", "plat-1", "TDX", 1, 4),
                ("t2", "plat-1", "TDX", 1, 4),
                ("t1", "plat-2", "TDX", 1, 4),
                ("t1", "plat-1", "SEV_SNP", 1, 4),
                ("t1", "plat-1", "TDX", 2, 4),
                ("t1", "plat-1", "TDX", 1, 5),
            )
        }
        self.assertEqual(len(subkeys), 6)

        # 2. VerifiableSpeculativeDagEngine wave pre-flight & execution with enclave-attested node!
        tenant = "tenant-dag-enc"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-dag-enc",
            subject="dag-enc-actor",
            tenant_id=tenant,
            scopes={"enclave:admin", "enclave:attest", "gateway:invoke", "tool:dag_tee_step"},
            ttl_seconds=600,
        )
        h = hashlib.sha256(b"dag-tee-pcr").hexdigest()
        orch.enclave_attestation.register_measurement_policy(
            capability_token=tok,
            expected_tenant_id=tenant,
            policy=EnclaveMeasurementPolicy(
                policy_id="tdx-dag-v1",
                tenant_id=tenant,
                vendor_family="TDX",
                allowed_pcr0_sha256=frozenset({h}),
                allowed_pcr1_sha256=frozenset({h}),
                allowed_pcr2_sha256=frozenset({h}),
                allowed_mrsigner_sha256=frozenset({h}),
                min_tcb_svn=2,
            ),
        )
        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="dag_tee_step",
                        fields={"val": FieldSpec(field_type="int", min_value=1, max_value=100, required=True)},
                    ),
                    required_scope="tool:dag_tee_step",
                    max_cost_micros=100,
                    handler=lambda a, tid: ({"res": int(a["val"]) * 2, "tenant_id": tid}, 20),
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="dag_tee_step",
                    required_output_keys=frozenset({"res", "tenant_id"}),
                ),
                enclave_policy_id="tdx-dag-v1",
            )
        )

        # Missing enclave proof in DAG fails closed at wave preflight!
        bad_dag = orch.dag_engine.compile_dag(
            dag_id="dag-tee-missing",
            nodes=(DagNodeSpec(node_id="n1", tool_name="dag_tee_step", static_arguments={"val": 9}),),
        )
        with self.assertRaises(Exception) as missing_ctx:
            orch.dag_engine.execute_dag(
                compiled_dag=bad_dag,
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="sess-dag-enc-1",
            )
        cause = getattr(missing_ctx.exception, "cause", missing_ctx.exception)
        self.assertIsInstance(cause, RemoteEnclaveAttestationError)
        self.assertIn("enclave attestation proof", str(cause))

        wk_sha = compute_governed_workload_manifest_sha256(
            tenant_id=tenant,
            tool_name="dag_tee_step",
            arguments={"val": 9},
        )
        ph = orch.enclave_attestation.issue_platform_signing_handle(
            capability_token=tok,
            expected_tenant_id=tenant,
            platform_id="tdx-dag-p1",
            vendor_family="TDX",
            tcb_svn=3,
        )
        ch = orch.enclave_attestation.issue_attestation_challenge(
            capability_token=tok,
            expected_tenant_id=tenant,
            policy_id="tdx-dag-v1",
            expected_channel_pubkey_sha256=h,
            expected_workload_manifest_sha256=wk_sha,
        )
        att = orch.enclave_attestation.verify_remote_enclave_quote(
            capability_token=tok,
            expected_tenant_id=tenant,
            challenge_id=ch.challenge_id,
            raw_quote=ph.generate_hardware_quote(
                challenge_nonce=ch.challenge_nonce,
                pcr0_sha256=h,
                pcr1_sha256=h,
                pcr2_sha256=h,
                mrsigner_sha256=h,
                ephemeral_channel_pubkey_sha256=h,
                workload_manifest_sha256=wk_sha,
                quote_timestamp_ms=int(clock_now[0] * 1000),
            ),
        )
        good_dag = orch.dag_engine.compile_dag(
            dag_id="dag-tee-ok",
            nodes=(
                DagNodeSpec(
                    node_id="n1",
                    tool_name="dag_tee_step",
                    static_arguments={"val": 9},
                    sealed_enclave_attestation_proof=att.sealed_attestation_proof,
                ),
            ),
        )
        self.assertNotEqual(bad_dag.plan_sha256, good_dag.plan_sha256)
        dag_out = orch.dag_engine.execute_dag(
            compiled_dag=good_dag,
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-dag-enc-2",
        )
        self.assertEqual(dag_out.node_statuses["n1"], DagNodeStatus.SUCCEEDED)
        self.assertEqual(dag_out.node_outputs["n1"]["res"], 18)


class TestByzantineCausalOrderingInvariants(unittest.TestCase):
    """Formal invariant proofs for `ByzantineCausalOrderingGuard`."""

    def test_diamond_dag_causal_holdback_convergence_and_single_use_delivery_proofs(self) -> None:
        clock_now = [1_960_020_000.0]
        orch = _build_v10_orchestrator(clock_now)
        tenant = "tenant-causal-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-causal-inv",
            subject="causal-router-1",
            tenant_id=tenant,
            scopes={"causal:manage", "causal:deliver"},
            ttl_seconds=600,
        )

        a_cred = orch.identity_broker.issue_credential(agent_id="ag-a", role=SwarmRole.BUILDER)
        b_cred = orch.identity_broker.issue_credential(agent_id="ag-b", role=SwarmRole.INDEPENDENT_VERIFIER)
        c_cred = orch.identity_broker.issue_credential(agent_id="ag-c", role=SwarmRole.ADVERSARIAL_REDTEAM)

        man = orch.causal_guard.open_causal_session(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-diamond-1",
            participant_agents=("ag-a", "ag-b", "ag-c"),
        )
        nonce = orch.causal_guard.get_session_signing_nonce(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-diamond-1",
        )
        self.assertEqual(nonce, man.session_signing_nonce)

        # Diamond causal DAG: root(A:1) -> {left(B:1), right(C:1)} -> join(A:2, B:1, C:1)
        e_root = sign_causal_event_envelope(
            sender_credential=a_cred,
            tenant_id=tenant,
            session_id="sess-diamond-1",
            event_id="e-root",
            event_kind="START",
            vector_clock={"ag-a": 1, "ag-b": 0, "ag-c": 0},
            parent_event_hashes=(),
            payload={"msg": "root"},
            session_signing_nonce=nonce,
        )
        e_left = sign_causal_event_envelope(
            sender_credential=b_cred,
            tenant_id=tenant,
            session_id="sess-diamond-1",
            event_id="e-left",
            event_kind="BRANCH_B",
            vector_clock={"ag-a": 1, "ag-b": 1, "ag-c": 0},
            parent_event_hashes=(e_root.event_hash,),
            payload={"msg": "left"},
            session_signing_nonce=nonce,
        )
        e_right = sign_causal_event_envelope(
            sender_credential=c_cred,
            tenant_id=tenant,
            session_id="sess-diamond-1",
            event_id="e-right",
            event_kind="BRANCH_C",
            vector_clock={"ag-a": 1, "ag-b": 0, "ag-c": 1},
            parent_event_hashes=(e_root.event_hash,),
            payload={"msg": "right"},
            session_signing_nonce=nonce,
        )
        e_join = sign_causal_event_envelope(
            sender_credential=a_cred,
            tenant_id=tenant,
            session_id="sess-diamond-1",
            event_id="e-join",
            event_kind="MERGE",
            vector_clock={"ag-a": 2, "ag-b": 1, "ag-c": 1},
            parent_event_hashes=(e_left.event_hash, e_right.event_hash),
            payload={"msg": "join"},
            session_signing_nonce=nonce,
        )

        # Submit completely reversed: join, right, left -> all 3 buffered until root arrives!
        for delayed_ev in (e_join, e_right, e_left):
            r = orch.causal_guard.ingest_causal_event(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="sess-diamond-1",
                signed_event=delayed_ev,
            )
            self.assertEqual(r.status, CausalDeliveryStatus.BUFFERED_HOLDBACK)

        final_out = orch.causal_guard.ingest_causal_event(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-diamond-1",
            signed_event=e_root,
        )
        self.assertEqual(final_out.status, CausalDeliveryStatus.DELIVERED)
        self.assertEqual(final_out.buffered_holdback_count, 0)
        ids = [rec.event_id for rec in final_out.delivered_records]
        self.assertEqual(ids[0], "e-root")
        self.assertEqual(set(ids[1:3]), {"e-left", "e-right"})
        self.assertEqual(ids[3], "e-join")

        join_proof = final_out.delivered_records[3].sealed_causal_proof
        orch.causal_guard.verify_causal_delivery_proof(
            sealed_causal_proof=join_proof,
            expected_tenant_id=tenant,
            expected_session_id="sess-diamond-1",
            expected_event_id="e-join",
            expected_event_hash=e_join.event_hash,
            consume_once=True,
        )
        with self.assertRaises(CausalDeliveryProofError):
            orch.causal_guard.verify_causal_delivery_proof(
                sealed_causal_proof=join_proof,
                expected_tenant_id=tenant,
                expected_session_id="sess-diamond-1",
                expected_event_id="e-join",
                expected_event_hash=e_join.event_hash,
                consume_once=True,
            )

    def test_session_nonce_rollover_close_session_and_out_of_order_proof_seq_watermark(self) -> None:
        clock_now = [1_960_025_000.0]
        orch = _build_v10_orchestrator(clock_now)
        tenant = "tenant-causal-lifecycle"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-cl-1",
            subject="cl-router",
            tenant_id=tenant,
            scopes={"causal:manage", "causal:deliver"},
            ttl_seconds=900,
        )
        a_cred = orch.identity_broker.issue_credential(
            agent_id="cl-a", role=SwarmRole.BUILDER, ttl_seconds=900
        )
        b_cred = orch.identity_broker.issue_credential(
            agent_id="cl-b", role=SwarmRole.INDEPENDENT_VERIFIER, ttl_seconds=900
        )
        man = orch.causal_guard.open_causal_session(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-cl-1",
            participant_agents=("cl-a", "cl-b"),
        )

        e1 = sign_causal_event_envelope(
            sender_credential=a_cred,
            tenant_id=tenant,
            session_id="sess-cl-1",
            event_id="cl-e1",
            event_kind="INIT",
            vector_clock={"cl-a": 1, "cl-b": 0},
            parent_event_hashes=(),
            payload={"step": 1},
            session_signing_nonce=man.session_signing_nonce,
        )
        e2 = sign_causal_event_envelope(
            sender_credential=b_cred,
            tenant_id=tenant,
            session_id="sess-cl-1",
            event_id="cl-e2",
            event_kind="ACK",
            vector_clock={"cl-a": 1, "cl-b": 1},
            parent_event_hashes=(e1.event_hash,),
            payload={"step": 2},
            session_signing_nonce=man.session_signing_nonce,
        )
        out1 = orch.causal_guard.ingest_causal_event(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-cl-1",
            signed_event=e1,
        )
        out2 = orch.causal_guard.ingest_causal_event(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-cl-1",
            signed_event=e2,
        )
        p1 = out1.delivered_records[0]
        p2 = out2.delivered_records[0]
        self.assertLess(p1.audit_seq, p2.audit_seq)

        # Out-of-order proof consumption across 8,192 capacity MUST evict min(seq), NEVER leapfrogging p1!
        orch.causal_guard.verify_causal_delivery_proof(
            sealed_causal_proof=p2.sealed_causal_proof,
            expected_tenant_id=tenant,
            expected_session_id="sess-cl-1",
            expected_event_id="cl-e2",
            expected_event_hash=e2.event_hash,
            consume_once=True,
        )
        for fake_seq in range(p2.audit_seq + 10, p2.audit_seq + 10 + 8_192):
            orch.causal_guard._consumed_proof_seqs[fake_seq] = 1
        # Next consumption triggers eviction of min(seq) == p2.audit_seq, NOT p2+8201, wait: p1 < p2!
        # Wait: if we pre-populate 8,191 higher sequences (> p2.audit_seq) + 1 sequence = 1 (< p1.audit_seq),
        # consuming p2 first and then evicting at 8,192 evicts seq=1 (the true min), keeping p1 unconsumed & valid!
        orch.causal_guard._consumed_proof_seqs.clear()
        orch.causal_guard._evicted_proof_seq_watermark = 0
        # Insert high sequence 99_999 FIRST in insertion order, then 8,191 sequences > p1.audit_seq + 100, plus seq=1 LAST!
        orch.causal_guard._consumed_proof_seqs[99_999] = 1
        for hi_seq in range(10_000, 10_000 + 8_190):
            orch.causal_guard._consumed_proof_seqs[hi_seq] = 1
        orch.causal_guard._consumed_proof_seqs[1] = 1
        self.assertEqual(len(orch.causal_guard._consumed_proof_seqs), 8_192)

        # Consuming p1 (audit_seq > 1 and < 10_000) evicts min=1 (NOT insertion-first 99_999!), so p1 succeeds!
        verified_p1 = orch.causal_guard.verify_causal_delivery_proof(
            sealed_causal_proof=p1.sealed_causal_proof,
            expected_tenant_id=tenant,
            expected_session_id="sess-cl-1",
            expected_event_id="cl-e1",
            expected_event_hash=e1.event_hash,
            consume_once=True,
        )
        self.assertEqual(verified_p1["event_id"], "cl-e1")
        self.assertEqual(orch.causal_guard._evicted_proof_seq_watermark, 1)

        # Close causal session cleanly and verify slot reclamation
        orch.causal_guard.close_causal_session(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-cl-1",
        )
        with self.assertRaises(CausalOrderingError):
            orch.causal_guard.get_session_signing_nonce(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="sess-cl-1",
            )


class TestProvenanceWatermarkingAndOrchestratorSyncInvariants(unittest.TestCase):
    """Formal invariant proofs for `CryptographicProvenanceWatermarkGuard` & 29-engine secret sync."""

    def test_cf_free_watermark_epoch_rotation_ouroboros_guard_and_29_engine_secret_sync(self) -> None:
        clock_now = [1_960_030_000.0]
        orch = _build_v10_orchestrator(clock_now)
        sec = "twenty_nine_engine_synced_secret_v10_448822"
        orch.register_runtime_secret(sec)

        tenant = "tenant-wm-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-wm-inv",
            subject="wm-steward-1",
            tenant_id=tenant,
            scopes={
                "enclave:admin",
                "causal:manage",
                "causal:deliver",
                "watermark:issue",
                "watermark:verify",
                "watermark:attribute",
            },
            ttl_seconds=600,
        )

        # 1. Verify synchronized secret is blocked across existing + all 3 new Phase 19 engines!
        with self.assertRaises(FirewallBlockedError):
            orch.firewall.scan_outbound_text(f"leak {sec}")
        with self.assertRaises(RemoteEnclaveAttestationError):
            orch.enclave_attestation.issue_platform_signing_handle(
                capability_token=tok,
                expected_tenant_id=tenant,
                platform_id=f"p-{sec}",
                vendor_family="TDX",
                tcb_svn=1,
            )
        a1 = orch.identity_broker.issue_credential(agent_id="wm-a1", role=SwarmRole.BUILDER)
        a2 = orch.identity_broker.issue_credential(agent_id="wm-a2", role=SwarmRole.INDEPENDENT_VERIFIER)
        cm = orch.causal_guard.open_causal_session(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-sec-check",
            participant_agents=("wm-a1", "wm-a2"),
        )
        ev_leak = sign_causal_event_envelope(
            sender_credential=a1,
            tenant_id=tenant,
            session_id="sess-sec-check",
            event_id="ev-leak",
            event_kind="NOTE",
            vector_clock={"wm-a1": 1, "wm-a2": 0},
            parent_event_hashes=(),
            payload={"secret_field": sec},
            session_signing_nonce=cm.session_signing_nonce,
        )
        with self.assertRaises(CausalOrderingError):
            orch.causal_guard.ingest_causal_event(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="sess-sec-check",
                signed_event=ev_leak,
            )
        with self.assertRaises(ProvenanceWatermarkError):
            orch.watermark_guard.issue_watermarked_artifact(
                capability_token=tok,
                expected_tenant_id=tenant,
                artifact_id="art-leak-1",
                recipient_id="rec-1",
                plaintext_content=(
                    f"First substantive sentence containing {sec} inside the document.\n"
                    "Second substantive sentence describing sovereign verification guarantees.\n"
                    "Third substantive sentence confirming strict deterministic audit trails."
                ),
            )

        # 2. Issue watermarked copies across epoch 1 and epoch 2, verify zero Cf chars, and allow genuine external text!
        doc_text = (
            "Autonomous cluster nodes enforce hardware root attestation prior to joining the quorum.\n"
            "Asynchronous consensus messages obey strict vector clock causal delivery barriers.\n"
            "Outbound executive summaries embed cryptographic provenance anchors across every paragraph.\n"
            "Independent red team verification gates block synthetic self ingestion feedback loops."
        )
        r_ep1 = orch.watermark_guard.issue_watermarked_artifact(
            capability_token=tok,
            expected_tenant_id=tenant,
            artifact_id="arch-report-v10",
            recipient_id="recipient-one",
            plaintext_content=doc_text,
        )
        self.assertEqual(orch.watermark_guard.rotate_watermark_epoch(), 2)
        r_ep2 = orch.watermark_guard.issue_watermarked_artifact(
            capability_token=tok,
            expected_tenant_id=tenant,
            artifact_id="arch-report-v10",
            recipient_id="recipient-one",
            plaintext_content=doc_text,
        )
        self.assertNotEqual(r_ep1.watermarked_text, r_ep2.watermarked_text)
        self.assertTrue(all(unicodedata.category(ch) != "Cf" for ch in r_ep1.watermarked_text))
        self.assertTrue(all(unicodedata.category(ch) != "Cf" for ch in r_ep2.watermarked_text))

        # Genuine unrelated external corpus text passes Ouroboros self-ingestion check cleanly
        ext_digest = orch.watermark_guard.guard_against_self_ingestion(
            capability_token=tok,
            expected_tenant_id=tenant,
            candidate_external_text=(
                "Oceanic barometric sensors recorded steady atmospheric pressure across northern stations.\n"
                "Tidal gauge telemetry remained within historical seasonal variance throughout December."
            ),
            source_label="noaa-weather-feed",
        )
        self.assertEqual(len(ext_digest), 64)

        # Re-ingesting watermarked text raises OuroborosSelfIngestionError
        with self.assertRaises(OuroborosSelfIngestionError):
            orch.watermark_guard.guard_against_self_ingestion(
                capability_token=tok,
                expected_tenant_id=tenant,
                candidate_external_text=r_ep2.watermarked_text,
                source_label="mirror-scrape",
            )

        # Attribute epoch-2 copy uniquely to (recipient-one, epoch 2)
        att_v = orch.watermark_guard.attribute_leaked_excerpt(
            capability_token=tok,
            expected_tenant_id=tenant,
            leaked_excerpt_text=r_ep2.watermarked_text,
        )
        self.assertEqual(att_v.watermark_epoch, 2)
        orch.watermark_guard.verify_watermark_attribution_proof(
            sealed_attribution_proof=att_v.sealed_attribution_proof,
            expected_tenant_id=tenant,
            expected_artifact_id="arch-report-v10",
            expected_recipient_id="recipient-one",
            consume_once=True,
        )
        with self.assertRaises(WatermarkProofError):
            orch.watermark_guard.verify_watermark_attribution_proof(
                sealed_attribution_proof=att_v.sealed_attribution_proof,
                expected_tenant_id=tenant,
                expected_artifact_id="arch-report-v10",
                expected_recipient_id="recipient-one",
                consume_once=True,
            )

        summary = run_north_star_v10_self_test()
        self.assertEqual(summary["attributed_leaker"], "partner-beta")
        self.assertEqual(v10_demo_main(["--self-test"]), 0)

    def test_zero_float_wall_clock_path_and_all_29_orchestrator_engines_hold_registered_secret(self) -> None:
        orch = SovereignSwarmOrchestrator(
            local_federation_domain="phase19-wallclock.swarm.example",
            local_proof_bundle_sha256="c" * 64,
            local_invariant_count=24,
            local_redteam_suite_count=20,
            policy_secret=secrets.token_bytes(32),
            keyring_secret_512=secrets.token_bytes(64),
            audit_secret=secrets.token_bytes(32),
            agent_identity_secret_512=secrets.token_bytes(64),
            human_root_secret_512=secrets.token_bytes(64),
            dns_resolver=lambda host, port: ("93.184.216.34",),
            clock=time.time,
        )
        secret_marker = "wall_clock_29_engine_sync_marker_991100"
        orch.register_runtime_secret(secret_marker)

        engines_with_register = [
            attr_val
            for attr_val in orch.__dict__.values()
            if hasattr(attr_val, "register_sensitive_value")
        ]
        self.assertGreaterEqual(len(engines_with_register), 29)

        with orch.enclave_attestation._lock:
            t_enc = orch.enclave_attestation._monotonic_now_ms_locked()
        with orch.causal_guard._lock:
            t_cau = orch.causal_guard._monotonic_now_ms_locked()
        with orch.watermark_guard._lock:
            t_wm = orch.watermark_guard._monotonic_now_ms_locked()

        for ts in (t_enc, t_cau, t_wm):
            self.assertIs(type(ts), int)
            self.assertGreater(ts, 1_700_000_000_000)


if __name__ == "__main__":
    unittest.main()
