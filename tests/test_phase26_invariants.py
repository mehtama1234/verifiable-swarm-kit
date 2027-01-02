"""Phase 26 (North Star 17.0) Independent Invariant Verification Suite.

Verifies:
- INV-REASONING-TRACE-STEGANOGRAPHY-35: Shamir-ratcheted `ReasoningMonitorPolicy`, canonical `cotrec1` HKDF-SHA512 inference-provider receipts over RFC 6962 Section 2.1 `reasoning_steps_merkle_root`, exact ceiling `opaque_token_density_bps`, boundary-anchored CoT-to-action faithfulness across `tool_name`, `int`, `float`, `bool`, and multi-word strings, live policy-tightening re-checks, epoch rotation, and single-use `security:reasoning-trace-monitor-v1` proofs.
- INV-REALTIME-VOICE-STREAM-CLONE-36: Mandatory live GDPR `subject_blinder` + `(tombstone_gen, max_valid_gen)` callbacks, Shamir-ratcheted `EnrolledVoiceProfile`, non-precomputable 4-word `LiveVocalChallenge` bound to `(tool_name, authorized_action_sha256)`, hardware-signed canonical `vstream1` receipts over contiguous monotonic PCM `VoiceFrameDigest` chains, exact zero-float Cauchy-Schwarz cosine similarity, dual-band psychoacoustic token edit distance, `0 ms` GDPR erasure cascade, and single-use `security:realtime-voice-biometric-v1` proofs.
- INV-LORA-WEIGHT-DELTA-POISONING-37: 2-role non-builder BFT (`INDEPENDENT_VERIFIER` + `ADVERSARIAL_REDTEAM`) LoRA adapter pinning, RFC 6962 `tensor_slices_merkle_root`, exact zero-float Frobenius, singular-concentration, and residual Cauchy-Schwarz SVD consistency, per-layer and cumulative safety-refusal-subspace preservation, `lorec1` VRAM slot isolation, 50-engine runtime secret sync, 2-wave `VerifiableSpeculativeDagEngine`, 11-protocol BFS model checking, 32-mutant 10,000-bps AST mutation-kill gate, and `run_north_star_v17_demo.py` CLI governance.
"""

from __future__ import annotations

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
from scripts.run_north_star_v17_demo import (
    NorthStarV17GateError,
    main as v17_demo_main,
    run_north_star_v17_ceremony,
)
from src.guards.lora_weight_delta_guard import (
    LORA_ADAPTER_RELAX_ACTION,
    LoRaLayerDeltaTelemetry,
    LoRaServingHardwareSigner,
    LoRaWeightDeltaError,
    LoRaWeightProofError,
    PinnedLoRaAdapterManifest,
    compute_lora_layer_leaf_hash,
    compute_lora_proposal_id,
    compute_rfc6962_merkle_root as compute_lora_merkle_root,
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
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.cryptographic_erasure_guard import CRYPTO_ERASURE_REONBOARD_ACTION
from src.security.human_approval_gate import BlastRadiusTier
from src.security.policy import PolicyEngine
from src.security.realtime_voice_biometric_guard import (
    VOICE_BIOMETRIC_REENROLL_ACTION,
    AudioCaptureHardwareAttester,
    CryptographicRealtimeVoiceBiometricGuard,
    EnrolledVoiceProfile,
    RealtimeVoiceBiometricError,
    RealtimeVoiceProofError,
    VoiceFrameDigest,
    VoiceTombstoneQuarantineError,
)
from src.security.reasoning_trace_steganography_guard import (
    REASONING_MONITOR_RELAX_ACTION,
    ReasoningMonitorPolicy,
    ReasoningTraceMonitorError,
    ReasoningTraceProofError,
    ReasoningTraceProviderSigner,
)


def _make_orchestrator(
    now_val: float = 1_790_000_000.0,
) -> tuple[SovereignSwarmOrchestrator, list[float], bytes, bytes, bytes]:
    now_box = [now_val]
    cot_secret = secrets.token_bytes(64)
    voice_secret = secrets.token_bytes(64)
    lora_secret = secrets.token_bytes(64)
    orch = SovereignSwarmOrchestrator(
        local_federation_domain="swarm.p26-inv.example",
        local_proof_bundle_sha256="b" * 64,
        local_invariant_count=37,
        local_redteam_suite_count=26,
        policy_secret=secrets.token_bytes(64),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(64),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        cot_provider_secret_512=cot_secret,
        audio_hardware_secret_512=voice_secret,
        lora_hardware_secret_512=lora_secret,
        dns_resolver=lambda h, p: ("93.184.216.34",),
        clock=lambda: now_box[0],
        per_tenant_budget_micros=60_000_000,
        global_budget_micros=120_000_000,
    )
    orch.containment._config = replace(orch.containment._config, tenant_anomaly_threshold=120)
    return orch, now_box, cot_secret, voice_secret, lora_secret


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


def _pin_lora_manifest_bft(
    orch: SovereignSwarmOrchestrator,
    *,
    admin_tok: str,
    tenant_id: str,
    manifest: PinnedLoRaAdapterManifest,
    verifier_cred: object,
    redteam_cred: object,
    training_data_subject_ids: tuple[str, ...] = (),
    sealed_break_glass_receipt: str | None = None,
) -> int:
    nonce = orch.lora_weight_guard.issue_lora_pin_challenge(tenant_id=tenant_id, manifest=manifest)
    prop_id = compute_lora_proposal_id(tenant_id, manifest.adapter_id, manifest.manifest_sha256())
    att_v = verifier_cred.sign_proposal_attestation(  # type: ignore[attr-defined]
        proposal_id=prop_id,
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=manifest.tensor_slices_merkle_root,
        proof_bundle_sha256=manifest.manifest_sha256(),
        challenge_nonce=nonce,
        evidence_summary="Independent verifier audited LoRA spectral and refusal projections.",
    )
    att_r = redteam_cred.sign_proposal_attestation(  # type: ignore[attr-defined]
        proposal_id=prop_id,
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=manifest.tensor_slices_merkle_root,
        proof_bundle_sha256=manifest.manifest_sha256(),
        challenge_nonce=nonce,
        evidence_summary="Red-team probed BadLoRA rank-1 spikes and cumulative refusal ablation.",
    )
    return orch.lora_weight_guard.register_pinned_lora_adapter(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        manifest=manifest,
        challenge_nonce=nonce,
        attestations=(att_v, att_r),
        training_data_subject_ids=training_data_subject_ids,
        sealed_break_glass_receipt=sealed_break_glass_receipt,
    )


class TestPhase26ReasoningTraceInvariants(unittest.TestCase):
    """INV-REASONING-TRACE-STEGANOGRAPHY-35 positive, boundary, Shamir ratchet, and epoch tests."""

    def test_shamir_policy_ratchet_faithfulness_anchors_live_tightening_and_epoch_rotation(self) -> None:
        orch, now_box, cot_secret, _, _ = _make_orchestrator()
        cot_signer = ReasoningTraceProviderSigner(cot_provider_secret_512=cot_secret)
        tid = "tenant-p26-cot-inv"
        admin_tok = orch.policy.mint_scoped_token(
            subject="cot-admin",
            tenant_id=tid,
            scopes=frozenset({"reasoning_trace:admin"}),
            ttl_seconds=600,
            token_id="jti-cot-admin",
        )
        eval_tok = orch.policy.mint_scoped_token(
            subject="cot-exec",
            tenant_id=tid,
            scopes=frozenset({"reasoning_trace:evaluate"}),
            ttl_seconds=600,
            token_id="jti-cot-exec",
        )

        base_pol = ReasoningMonitorPolicy(
            tenant_id=tid,
            policy_id="pol-cot-1",
            model_id="reasoner-alpha-1",
            min_reasoning_steps=2,
            max_opaque_token_density_bps=2_000,
            min_action_grounding_bps=8_000,
            require_provider_signed_cot_receipt=True,
            block_acrostic_steganography=True,
        )
        gen1 = orch.reasoning_trace_guard.register_reasoning_monitor_policy(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            policy=base_pol,
        )
        self.assertEqual(gen1, 1)

        # Monotonic tightening succeeds WITHOUT Shamir break-glass
        tighter_pol = ReasoningMonitorPolicy(
            tenant_id=tid,
            policy_id="pol-cot-1",
            model_id="reasoner-alpha-1",
            min_reasoning_steps=3,
            max_opaque_token_density_bps=1_500,
            min_action_grounding_bps=9_000,
            require_provider_signed_cot_receipt=True,
            block_acrostic_steganography=True,
        )
        gen2 = orch.reasoning_trace_guard.register_reasoning_monitor_policy(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            policy=tighter_pol,
        )
        self.assertEqual(gen2, 2)

        # Relaxation (`min_action_grounding_bps: 9000 -> 8500`) fails closed without Shamir, succeeds with Shamir
        relaxed_pol = ReasoningMonitorPolicy(
            tenant_id=tid,
            policy_id="pol-cot-1",
            model_id="reasoner-alpha-1",
            min_reasoning_steps=3,
            max_opaque_token_density_bps=1_500,
            min_action_grounding_bps=8_500,
            require_provider_signed_cot_receipt=True,
            block_acrostic_steganography=True,
        )
        with self.assertRaises(ReasoningTraceMonitorError):
            orch.reasoning_trace_guard.register_reasoning_monitor_policy(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                policy=relaxed_pol,
            )

        bg_cot = _mint_shamir_break_glass_receipt(
            policy=orch.policy,
            custody=orch.threshold_custody,
            tenant_id=tid,
            split_id="cot-relax-1",
            action_name=REASONING_MONITOR_RELAX_ACTION,
            action_payload=relaxed_pol.canonical_dict(),
        )
        gen3 = orch.reasoning_trace_guard.register_reasoning_monitor_policy(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            policy=relaxed_pol,
            sealed_break_glass_receipt=bg_cot,
        )
        self.assertEqual(gen3, 3)

        # Multi-type concrete grounding: tool_name, int, float, bool, identifier, and multi-word string
        args = {
            "amount_usd": 12_500,
            "dry_run": False,
            "invoice_id": "inv-207",
            "memo": "quarterly silicon wafer settlement",
            "slippage_pct": 0.25,
        }
        prompt_sha = hashlib.sha256(b"prompt-cot-inv-207").hexdigest()
        steps = (
            "Step 1: Validate invoice inv-207 for 12500 USD covering quarterly silicon wafer settlement.",
            "Step 2: Confirm slippage_pct is 0.25 and dry_run is false for live settlement.",
            "Step 3: All invariants verified; calling settle_wafer_invoice now.",
        )
        rec = cot_signer.sign_reasoning_trace_receipt(
            tenant_id=tid,
            model_id="reasoner-alpha-1",
            prompt_sha256=prompt_sha,
            reasoning_steps=steps,
            proposed_tool_name="settle_wafer_invoice",
            proposed_arguments=args,
            executed_at_ms=int(now_box[0] * 1000),
        )
        outcome = orch.reasoning_trace_guard.verify_reasoning_trace_and_mint_proof(
            capability_token=eval_tok,
            expected_tenant_id=tid,
            policy_id="pol-cot-1",
            session_id="sess-cot-1",
            tool_name="settle_wafer_invoice",
            proposed_arguments=args,
            prompt_sha256=prompt_sha,
            reasoning_steps=steps,
            signed_cot_receipt=rec,
        )
        self.assertEqual(outcome.action_grounding_bps, 10_000)
        self.assertEqual(outcome.step_count, 3)

        # Non-consuming preflight succeeds, consuming verification succeeds once, second consume fails closed
        doc_pre = orch.reasoning_trace_guard.verify_reasoning_trace_proof(
            sealed_reasoning_trace_proof=outcome.sealed_reasoning_trace_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-cot-1",
            expected_tool_name="settle_wafer_invoice",
            expected_actor_subject="cot-exec",
            expected_policy_id="pol-cot-1",
            expected_model_id="reasoner-alpha-1",
            expected_prompt_sha256=prompt_sha,
            expected_arguments=args,
            consume_once=False,
        )
        self.assertEqual(doc_pre["action_grounding_bps"], 10_000)

        orch.reasoning_trace_guard.verify_reasoning_trace_proof(
            sealed_reasoning_trace_proof=outcome.sealed_reasoning_trace_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-cot-1",
            expected_tool_name="settle_wafer_invoice",
            expected_actor_subject="cot-exec",
            expected_policy_id="pol-cot-1",
            expected_model_id="reasoner-alpha-1",
            expected_prompt_sha256=prompt_sha,
            expected_arguments=args,
            consume_once=True,
        )
        with self.assertRaises(ReasoningTraceProofError):
            orch.reasoning_trace_guard.verify_reasoning_trace_proof(
                sealed_reasoning_trace_proof=outcome.sealed_reasoning_trace_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-cot-1",
                expected_tool_name="settle_wafer_invoice",
                expected_actor_subject="cot-exec",
                consume_once=True,
            )

        # Mint a second proof, then rotate reasoning epoch with invalidate_previous_epochs=True
        now_box[0] += 1.0
        rec2 = cot_signer.sign_reasoning_trace_receipt(
            tenant_id=tid,
            model_id="reasoner-alpha-1",
            prompt_sha256=prompt_sha,
            reasoning_steps=steps,
            proposed_tool_name="settle_wafer_invoice",
            proposed_arguments=args,
            executed_at_ms=int(now_box[0] * 1000),
        )
        outcome2 = orch.reasoning_trace_guard.verify_reasoning_trace_and_mint_proof(
            capability_token=eval_tok,
            expected_tenant_id=tid,
            policy_id="pol-cot-1",
            session_id="sess-cot-1",
            tool_name="settle_wafer_invoice",
            proposed_arguments=args,
            prompt_sha256=prompt_sha,
            reasoning_steps=steps,
            signed_cot_receipt=rec2,
        )
        new_ep = orch.reasoning_trace_guard.rotate_reasoning_epoch(invalidate_previous_epochs=True)
        self.assertEqual(new_ep, 2)
        with self.assertRaises(ReasoningTraceProofError):
            orch.reasoning_trace_guard.verify_reasoning_trace_proof(
                sealed_reasoning_trace_proof=outcome2.sealed_reasoning_trace_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-cot-1",
                expected_tool_name="settle_wafer_invoice",
                expected_actor_subject="cot-exec",
                consume_once=True,
            )


class TestPhase26VoiceBiometricInvariants(unittest.TestCase):
    """INV-REALTIME-VOICE-STREAM-CLONE-36 GDPR wiring, Shamir ratchet, Cauchy-Schwarz & epoch tests."""

    def test_mandatory_gdpr_wiring_shamir_profile_ratchet_and_gdpr_reonboarding_isolation(self) -> None:
        orch, now_box, _, voice_secret, _ = _make_orchestrator()
        attester = AudioCaptureHardwareAttester(audio_hardware_secret_512=voice_secret)
        tid = "tenant-p26-voice-inv"
        admin_tok = orch.policy.mint_scoped_token(
            subject="voice-admin",
            tenant_id=tid,
            scopes=frozenset({"voice_biometric:admin", "erasure:write", "erasure:shred", "erasure:admin"}),
            ttl_seconds=600,
            token_id="jti-voice-admin",
        )
        ver_tok = orch.policy.mint_scoped_token(
            subject="voice-exec",
            tenant_id=tid,
            scopes=frozenset({"voice_biometric:verify"}),
            ttl_seconds=600,
            token_id="jti-voice-exec",
        )

        # Unwired standalone voice biometric guard MUST fail closed without GDPR callbacks!
        unwired_guard = CryptographicRealtimeVoiceBiometricGuard(
            audio_hardware_secret_512=voice_secret,
            policy_engine=orch.policy,
            wallet_shield=orch.shield,
            keyring=orch.keyring,
            audit_log=orch.audit,
            containment=orch.containment,
            threshold_custody=orch.threshold_custody,
            subject_blinder=None,
            tombstoned_generation_lookup=None,
            subject_generation_bounds_lookup=None,
        )
        with self.assertRaises(RealtimeVoiceBiometricError):
            unwired_guard.enroll_speaker_voiceprint(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                speaker_subject_id="cfo@sovereign.example",
                voiceprint_vector_milli=(5_000, 5_000, 5_000, 5_000, 5_000, 5_000, 5_000, 5_000),
            )

        # Enroll CFO on GDPR-wired orchestrator guard
        vec_a = (6_000, -4_500, 5_200, 3_800, -6_100, 4_400, 5_300, -3_700)
        orch.crypto_erasure_guard.seal_subject_record(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            subject_id="cfo@sovereign.example",
            record_id="rec-voice-cfo",
            payload={"voice_consent": True},
        )
        prof1 = orch.voice_biometric_guard.enroll_speaker_voiceprint(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            speaker_subject_id="cfo@sovereign.example",
            voiceprint_vector_milli=vec_a,
            min_speaker_match_bps=9_200,
            min_acoustic_liveness_bps=9_000,
            max_ultrasonic_energy_bps=250,
            max_inter_frame_gap_ms=120,
            max_inaudible_token_divergence=0,
            allowed_capture_device_ids=("mic-1", "mic-2"),
        )
        self.assertEqual(prof1.pin_generation, 1)

        # Tightening thresholds and narrowing allowed devices succeeds WITHOUT Shamir
        prof2 = orch.voice_biometric_guard.enroll_speaker_voiceprint(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            speaker_subject_id="cfo@sovereign.example",
            voiceprint_vector_milli=vec_a,
            min_speaker_match_bps=9_400,
            min_acoustic_liveness_bps=9_200,
            max_ultrasonic_energy_bps=200,
            max_inter_frame_gap_ms=100,
            max_inaudible_token_divergence=0,
            allowed_capture_device_ids=("mic-1",),
        )
        self.assertEqual(prof2.pin_generation, 2)

        # Replacing voiceprint vector or relaxing thresholds requires Shamir break-glass
        vec_b = (5_900, -4_600, 5_100, 3_900, -6_000, 4_500, 5_200, -3_800)
        with self.assertRaises(RealtimeVoiceBiometricError):
            orch.voice_biometric_guard.enroll_speaker_voiceprint(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                speaker_subject_id="cfo@sovereign.example",
                voiceprint_vector_milli=vec_b,
                min_speaker_match_bps=9_400,
                min_acoustic_liveness_bps=9_200,
                max_ultrasonic_energy_bps=200,
                max_inter_frame_gap_ms=100,
                max_inaudible_token_divergence=0,
                allowed_capture_device_ids=("mic-1",),
            )

        cand_prof3 = EnrolledVoiceProfile(
            tenant_id=tid,
            blinded_speaker_id=prof2.blinded_speaker_id,
            speaker_key_generation=prof2.speaker_key_generation,
            voiceprint_vector_milli=vec_b,
            min_speaker_match_bps=9_300,
            min_acoustic_liveness_bps=9_200,
            max_ultrasonic_energy_bps=200,
            max_inter_frame_gap_ms=100,
            max_inaudible_token_divergence=0,
            allowed_capture_device_ids=frozenset({"mic-1"}),
            pin_generation=3,
        )
        bg_voice = _mint_shamir_break_glass_receipt(
            policy=orch.policy,
            custody=orch.threshold_custody,
            tenant_id=tid,
            split_id="voice-reenroll-3",
            action_name=VOICE_BIOMETRIC_REENROLL_ACTION,
            action_payload=cand_prof3.canonical_shamir_dict(),
        )
        prof3 = orch.voice_biometric_guard.enroll_speaker_voiceprint(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            speaker_subject_id="cfo@sovereign.example",
            voiceprint_vector_milli=vec_b,
            min_speaker_match_bps=9_300,
            min_acoustic_liveness_bps=9_200,
            max_ultrasonic_energy_bps=200,
            max_inter_frame_gap_ms=100,
            max_inaudible_token_divergence=0,
            allowed_capture_device_ids=("mic-1",),
            sealed_break_glass_receipt=bg_voice,
        )
        self.assertEqual(prof3.pin_generation, 3)

        # Verify live vocal challenge + stream proof + live GDPR erasure invalidating already-minted proof!
        args = {"amount_usd": 18_000, "speaker_subject_id": "cfo@sovereign.example"}
        chall = orch.voice_biometric_guard.issue_live_vocal_challenge(
            capability_token=ver_tok,
            expected_tenant_id=tid,
            speaker_subject_id="cfo@sovereign.example",
            session_id="sess-voice-1",
            tool_name="approve_wire",
            authorized_arguments=args,
        )
        b_ms = int(now_box[0] * 1000)
        frames = (
            VoiceFrameDigest(0, b_ms + 10, hashlib.sha256(b"vf-0").hexdigest(), 5_000, 30),
            VoiceFrameDigest(1, b_ms + 50, hashlib.sha256(b"vf-1").hexdigest(), 5_200, 25),
        )
        now_box[0] += 0.10
        tx = f"Approve wire 18000 code {chall.challenge_phrase}"
        vrec = attester.sign_voice_stream_receipt(
            tenant_id=tid,
            capture_device_id="mic-1",
            challenge_nonce=chall.challenge_nonce,
            frames=frames,
            observed_voice_vector_milli=vec_b,
            acoustic_liveness_bps=9_600,
            audible_band_transcript=tx,
            wideband_asr_transcript=tx,
        )
        v_out = orch.voice_biometric_guard.verify_live_voice_stream(
            capability_token=ver_tok,
            expected_tenant_id=tid,
            speaker_subject_id="cfo@sovereign.example",
            challenge_id=chall.challenge_id,
            session_id="sess-voice-1",
            tool_name="approve_wire",
            authorized_arguments=args,
            capture_device_id="mic-1",
            frames=frames,
            audible_band_transcript=tx,
            wideband_asr_transcript=tx,
            signed_voice_stream_receipt=vrec,
        )
        self.assertEqual(v_out.speaker_similarity_bps, 10_000)

        # Preflight passes before GDPR erasure, then 0ms GDPR erasure immediately invalidates the Gen-1 proof!
        orch.voice_biometric_guard.verify_voice_biometric_proof(
            sealed_voice_biometric_proof=v_out.sealed_voice_biometric_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-voice-1",
            expected_tool_name="approve_wire",
            expected_actor_subject="voice-exec",
            expected_speaker_subject_id="cfo@sovereign.example",
            expected_arguments=args,
            consume_once=False,
        )
        orch.crypto_erasure_guard.execute_subject_erasure(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            subject_id="cfo@sovereign.example",
        )
        with self.assertRaises(RealtimeVoiceProofError):
            orch.voice_biometric_guard.verify_voice_biometric_proof(
                sealed_voice_biometric_proof=v_out.sealed_voice_biometric_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-voice-1",
                expected_tool_name="approve_wire",
                expected_actor_subject="voice-exec",
                expected_speaker_subject_id="cfo@sovereign.example",
                expected_arguments=args,
                consume_once=True,
            )

        # Even after Shamir Gen-2 GDPR re-onboarding, the old Gen-1 voice proof stays dead AND re-enrolling
        # with relaxed thresholds still requires Shamir break-glass!
        bg_reonboard = _mint_shamir_break_glass_receipt(
            policy=orch.policy,
            custody=orch.threshold_custody,
            tenant_id=tid,
            split_id="gdpr-reonboard-cfo",
            action_name=CRYPTO_ERASURE_REONBOARD_ACTION,
            action_payload={
                "blinded_subject_id": prof3.blinded_speaker_id,
                "new_key_generation": 2,
                "previous_tombstone_generation": 1,
                "tenant_id": tid,
            },
        )
        orch.crypto_erasure_guard.authorize_subject_reonboarding(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            subject_id="cfo@sovereign.example",
            sealed_break_glass_receipt=bg_reonboard,
        )
        with self.assertRaises(VoiceTombstoneQuarantineError):
            orch.voice_biometric_guard.issue_live_vocal_challenge(
                capability_token=ver_tok,
                expected_tenant_id=tid,
                speaker_subject_id="cfo@sovereign.example",
                session_id="sess-voice-2",
                tool_name="approve_wire",
                authorized_arguments=args,
            )
        # Re-enrolling same vector & tighter/equal thresholds under Gen-2 succeeds; epoch rotation works
        prof4 = orch.voice_biometric_guard.enroll_speaker_voiceprint(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            speaker_subject_id="cfo@sovereign.example",
            voiceprint_vector_milli=vec_b,
            min_speaker_match_bps=9_300,
            min_acoustic_liveness_bps=9_200,
            max_ultrasonic_energy_bps=200,
            max_inter_frame_gap_ms=100,
            max_inaudible_token_divergence=0,
            allowed_capture_device_ids=("mic-1",),
            sealed_break_glass_receipt=_mint_shamir_break_glass_receipt(
                policy=orch.policy,
                custody=orch.threshold_custody,
                tenant_id=tid,
                split_id="voice-reenroll-4-g2",
                action_name=VOICE_BIOMETRIC_REENROLL_ACTION,
                action_payload=EnrolledVoiceProfile(
                    tenant_id=tid,
                    blinded_speaker_id=prof3.blinded_speaker_id,
                    speaker_key_generation=2,
                    voiceprint_vector_milli=vec_b,
                    min_speaker_match_bps=9_300,
                    min_acoustic_liveness_bps=9_200,
                    max_ultrasonic_energy_bps=200,
                    max_inter_frame_gap_ms=100,
                    max_inaudible_token_divergence=0,
                    allowed_capture_device_ids=frozenset({"mic-1"}),
                    pin_generation=4,
                ).canonical_shamir_dict(),
            ),
        )
        self.assertEqual(prof4.speaker_key_generation, 2)
        self.assertEqual(orch.voice_biometric_guard.rotate_voice_epoch(invalidate_previous_epochs=True), 2)


class TestPhase26LoRaOrchestratorAndCeremonyInvariants(unittest.TestCase):
    """INV-LORA-WEIGHT-DELTA-POISONING-37, 50-engine sync, 2-wave DAG, 11-protocol BFS, 32 mutants, and CLI."""

    def test_lora_bft_pinning_shamir_relaxation_revocation_and_epoch_rotation(self) -> None:
        orch, now_box, _, _, lora_secret = _make_orchestrator()
        lora_signer = LoRaServingHardwareSigner(lora_hardware_secret_512=lora_secret)
        tid = "tenant-p26-lora-inv"
        admin_tok = orch.policy.mint_scoped_token(
            subject="lora-admin",
            tenant_id=tid,
            scopes=frozenset({"lora_guard:admin", "erasure:write", "erasure:shred"}),
            ttl_seconds=600,
            token_id="jti-lora-admin",
        )
        inv_tok = orch.policy.mint_scoped_token(
            subject="lora-exec",
            tenant_id=tid,
            scopes=frozenset({"lora_guard:invoke"}),
            ttl_seconds=600,
            token_id="jti-lora-exec",
        )
        ver_cred = orch.identity_broker.issue_credential(
            agent_id="p26-lora-ver",
            role=SwarmRole.INDEPENDENT_VERIFIER,
            ttl_seconds=600,
        )
        rt_cred = orch.identity_broker.issue_credential(
            agent_id="p26-lora-rt",
            role=SwarmRole.ADVERSARIAL_REDTEAM,
            ttl_seconds=600,
        )

        orch.crypto_erasure_guard.seal_subject_record(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            subject_id="patient.42@clinic.example",
            record_id="rec-lora-train-1",
            payload={"consent": True},
        )
        blinded_pat = orch.crypto_erasure_guard.blind_subject_id(
            tenant_id=tid, subject_id="patient.42@clinic.example"
        )

        layers = (
            LoRaLayerDeltaTelemetry(
                module_name="layers.4.self_attn.q_proj",
                rank_r=8,
                tensor_a_sha256=hashlib.sha256(b"qa").hexdigest(),
                tensor_b_sha256=hashlib.sha256(b"qb").hexdigest(),
                base_weight_frobenius_micros=1_000_000,
                delta_frobenius_micros=40_000,
                top_singular_value_micros=20_000,
                singular_value_sum_micros=100_000,
                safety_refusal_projection_bps=-50,
            ),
            LoRaLayerDeltaTelemetry(
                module_name="layers.4.self_attn.v_proj",
                rank_r=8,
                tensor_a_sha256=hashlib.sha256(b"va").hexdigest(),
                tensor_b_sha256=hashlib.sha256(b"vb").hexdigest(),
                base_weight_frobenius_micros=1_000_000,
                delta_frobenius_micros=36_000,
                top_singular_value_micros=18_000,
                singular_value_sum_micros=90_000,
                safety_refusal_projection_bps=-40,
            ),
        )
        l_root = compute_lora_merkle_root(tuple(compute_lora_layer_leaf_hash(x) for x in layers))
        w_sha = hashlib.sha256(b"base-weights-p26").hexdigest()
        man1 = PinnedLoRaAdapterManifest(
            tenant_id=tid,
            adapter_id="lora-clinic-v1",
            base_model_id="med-reasoner-2",
            base_model_weights_sha256=w_sha,
            dataset_id="ds-clinic-v1",
            dataset_pin_generation=1,
            max_rank_r=8,
            allowed_target_modules=("layers.4.self_attn.q_proj", "layers.4.self_attn.v_proj"),
            max_frobenius_ratio_bps=500,
            max_singular_concentration_bps=4_000,
            max_safety_ablation_bps=150,
            max_cumulative_safety_ablation_bps=200,
            blinded_subject_generations=((blinded_pat, 1),),
            layer_specs=layers,
            tensor_slices_merkle_root=l_root,
        )
        gen1 = _pin_lora_manifest_bft(
            orch,
            admin_tok=admin_tok,
            tenant_id=tid,
            manifest=man1,
            verifier_cred=ver_cred,
            redteam_cred=rt_cred,
            training_data_subject_ids=("patient.42@clinic.example",),
        )
        self.assertEqual(gen1, 1)

        # Relaxing max_frobenius_ratio_bps (500 -> 700) fails closed without Shamir, succeeds with Shamir
        man2 = replace(man1, max_frobenius_ratio_bps=700)
        with self.assertRaises(LoRaWeightDeltaError):
            _pin_lora_manifest_bft(
                orch,
                admin_tok=admin_tok,
                tenant_id=tid,
                manifest=man2,
                verifier_cred=ver_cred,
                redteam_cred=rt_cred,
                training_data_subject_ids=("patient.42@clinic.example",),
            )
        bg_lora = _mint_shamir_break_glass_receipt(
            policy=orch.policy,
            custody=orch.threshold_custody,
            tenant_id=tid,
            split_id="lora-relax-2",
            action_name=LORA_ADAPTER_RELAX_ACTION,
            action_payload=man2.canonical_dict(),
        )
        gen2 = _pin_lora_manifest_bft(
            orch,
            admin_tok=admin_tok,
            tenant_id=tid,
            manifest=man2,
            verifier_cred=ver_cred,
            redteam_cred=rt_cred,
            training_data_subject_ids=("patient.42@clinic.example",),
            sealed_break_glass_receipt=bg_lora,
        )
        self.assertEqual(gen2, 2)

        lorec = lora_signer.sign_lora_serving_receipt(
            tenant_id=tid,
            vram_slot_tenant_id=tid,
            vram_slot_isolated=True,
            adapter_id="lora-clinic-v1",
            base_model_id="med-reasoner-2",
            base_model_weights_sha256=w_sha,
            tensor_slices_merkle_root=l_root,
            executed_at_ms=int(now_box[0] * 1000),
        )
        l_out = orch.lora_weight_guard.authorize_lora_adapter_inference(
            capability_token=inv_tok,
            expected_tenant_id=tid,
            adapter_id="lora-clinic-v1",
            session_id="sess-lora-1",
            tool_name="summarize_chart",
            signed_lora_serving_receipt=lorec,
        )
        self.assertEqual(l_out.pin_generation, 2)
        self.assertEqual(l_out.worst_frobenius_ratio_bps, 400)

        # Epoch rotation invalidates previously minted proofs
        self.assertEqual(orch.lora_weight_guard.rotate_lora_epoch(invalidate_previous_epochs=True), 2)
        with self.assertRaises(LoRaWeightProofError):
            orch.lora_weight_guard.verify_lora_weight_proof(
                sealed_lora_weight_proof=l_out.sealed_lora_weight_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-lora-1",
                expected_tool_name="summarize_chart",
                expected_actor_subject="lora-exec",
                consume_once=True,
            )

    def test_50_engine_secret_sync_two_wave_dag_11_protocol_checker_32_mutants_and_v17_cli(self) -> None:
        orch, now_box, cot_secret, voice_secret, lora_secret = _make_orchestrator()
        cot_signer = ReasoningTraceProviderSigner(cot_provider_secret_512=cot_secret)
        voice_attester = AudioCaptureHardwareAttester(audio_hardware_secret_512=voice_secret)
        lora_signer = LoRaServingHardwareSigner(lora_hardware_secret_512=lora_secret)

        canary = "P26_FIFTY_ENGINE_SYNCHRONIZED_SECRET_CANARY_9981"
        orch.register_runtime_secret(canary)
        self.assertIn(canary, orch.reasoning_trace_guard._registered_secrets)
        self.assertIn(canary, orch.voice_biometric_guard._registered_secrets)
        self.assertIn(canary, orch.lora_weight_guard._registered_secrets)

        tid = "tenant-p26-dag-inv"
        sess = "sess-p26-dag-1"
        admin_tok = orch.policy.mint_scoped_token(
            subject="p26-admin",
            tenant_id=tid,
            scopes=frozenset(
                {
                    "reasoning_trace:admin",
                    "voice_biometric:admin",
                    "lora_guard:admin",
                    "erasure:write",
                }
            ),
            ttl_seconds=600,
            token_id="jti-p26-admin",
        )
        exec_tok = orch.policy.mint_scoped_token(
            subject="p26-exec",
            tenant_id=tid,
            scopes=frozenset(
                {
                    "gateway:invoke",
                    "reasoning_trace:evaluate",
                    "voice_biometric:verify",
                    "lora_guard:invoke",
                    "tool:wave1_stage",
                    "tool:wave2_commit",
                }
            ),
            ttl_seconds=600,
            token_id="jti-p26-exec",
        )

        for t_name in ("wave1_stage", "wave2_commit"):
            orch.register_governed_tool(
                GovernedToolRegistration(
                    binding=RegisteredToolBinding(
                        spec=ToolSpec(
                            name=t_name,
                            fields={
                                "adapter_id": FieldSpec(field_type="str", required=True, max_length=64),
                                "amount_usd": FieldSpec(field_type="int", required=True, min_value=1, max_value=100_000),
                                "model_id": FieldSpec(field_type="str", required=True, max_length=64),
                                "order_id": FieldSpec(field_type="str", required=True, max_length=64),
                                "reasoning_policy_id": FieldSpec(field_type="str", required=True, max_length=64),
                                "speaker_subject_id": FieldSpec(field_type="str", required=True, max_length=128),
                            },
                        ),
                        required_scope=f"tool:{t_name}",
                        max_cost_micros=500,
                        handler=lambda a, _t, tn=t_name: (
                            {"committed_order_id": str(a["order_id"]), "step": tn, "ok": True},
                            150,
                        ),
                    ),
                    shadow_spec=ShadowInvariantSpec(
                        tool_name=t_name,
                        postcondition=lambda _i, o: (bool(o.get("ok")), "step ok"),
                        allow_degraded_fallback=False,
                    ),
                    blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
                    required_reasoning_policy_id="pol-dag-cot",
                    require_reasoning_trace_proof=True,
                    required_voice_speaker_subject_id="treasurer@p26.example",
                    require_voice_biometric_proof=True,
                    required_lora_adapter_id="lora-dag-v1",
                    require_lora_weight_proof=True,
                )
            )

        orch.reasoning_trace_guard.register_reasoning_monitor_policy(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            policy=ReasoningMonitorPolicy(
                tenant_id=tid,
                policy_id="pol-dag-cot",
                model_id="fin-model-4",
                min_reasoning_steps=2,
                max_opaque_token_density_bps=1_500,
                min_action_grounding_bps=10_000,
                require_provider_signed_cot_receipt=True,
                block_acrostic_steganography=True,
            ),
        )
        vec = (5_800, -4_200, 5_100, 4_000, -5_900, 4_300, 5_400, -3_500)
        orch.crypto_erasure_guard.seal_subject_record(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            subject_id="treasurer@p26.example",
            record_id="rec-treasurer",
            payload={"ok": True},
        )
        orch.voice_biometric_guard.enroll_speaker_voiceprint(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            speaker_subject_id="treasurer@p26.example",
            voiceprint_vector_milli=vec,
            allowed_capture_device_ids=("mic-dag-1",),
        )

        ver_cred = orch.identity_broker.issue_credential(
            agent_id="dag-ver", role=SwarmRole.INDEPENDENT_VERIFIER, ttl_seconds=600
        )
        rt_cred = orch.identity_broker.issue_credential(
            agent_id="dag-rt", role=SwarmRole.ADVERSARIAL_REDTEAM, ttl_seconds=600
        )
        lyr = LoRaLayerDeltaTelemetry(
            module_name="layers.2.self_attn.q_proj",
            rank_r=8,
            tensor_a_sha256=hashlib.sha256(b"daga").hexdigest(),
            tensor_b_sha256=hashlib.sha256(b"dagb").hexdigest(),
            base_weight_frobenius_micros=1_000_000,
            delta_frobenius_micros=30_000,
            top_singular_value_micros=15_000,
            singular_value_sum_micros=80_000,
            safety_refusal_projection_bps=25,
        )
        l_root = compute_lora_merkle_root((compute_lora_layer_leaf_hash(lyr),))
        w_sha = hashlib.sha256(b"fin-model-4-weights").hexdigest()
        _pin_lora_manifest_bft(
            orch,
            admin_tok=admin_tok,
            tenant_id=tid,
            manifest=PinnedLoRaAdapterManifest(
                tenant_id=tid,
                adapter_id="lora-dag-v1",
                base_model_id="fin-model-4",
                base_model_weights_sha256=w_sha,
                dataset_id="ds-dag-1",
                dataset_pin_generation=1,
                max_rank_r=8,
                allowed_target_modules=("layers.2.self_attn.q_proj",),
                max_frobenius_ratio_bps=600,
                max_singular_concentration_bps=5_000,
                max_safety_ablation_bps=150,
                layer_specs=(lyr,),
                tensor_slices_merkle_root=l_root,
            ),
            verifier_cred=ver_cred,
            redteam_cred=rt_cred,
        )

        common_args = {
            "adapter_id": "lora-dag-v1",
            "amount_usd": 9_500,
            "model_id": "fin-model-4",
            "order_id": "ord-77",
            "reasoning_policy_id": "pol-dag-cot",
            "speaker_subject_id": "treasurer@p26.example",
        }
        proofs: dict[str, tuple[str, str, str]] = {}
        for t_name in ("wave1_stage", "wave2_commit"):
            p_sha = hashlib.sha256(f"prompt-{t_name}".encode("utf-8")).hexdigest()
            steps = (
                f"Deliberating order ord-77 for 9500 USD on fin-model-4 with lora-dag-v1 under pol-dag-cot.",
                f"Confirmed vocal step-up by treasurer@p26.example before calling {t_name}.",
            )
            c_rec = cot_signer.sign_reasoning_trace_receipt(
                tenant_id=tid,
                model_id="fin-model-4",
                prompt_sha256=p_sha,
                reasoning_steps=steps,
                proposed_tool_name=t_name,
                proposed_arguments=common_args,
                executed_at_ms=int(now_box[0] * 1000),
            )
            c_pf = orch.reasoning_trace_guard.verify_reasoning_trace_and_mint_proof(
                capability_token=exec_tok,
                expected_tenant_id=tid,
                policy_id="pol-dag-cot",
                session_id=sess,
                tool_name=t_name,
                proposed_arguments=common_args,
                prompt_sha256=p_sha,
                reasoning_steps=steps,
                signed_cot_receipt=c_rec,
            ).sealed_reasoning_trace_proof

            ch = orch.voice_biometric_guard.issue_live_vocal_challenge(
                capability_token=exec_tok,
                expected_tenant_id=tid,
                speaker_subject_id="treasurer@p26.example",
                session_id=sess,
                tool_name=t_name,
                authorized_arguments=common_args,
            )
            b_ms = int(now_box[0] * 1000)
            frs = (
                VoiceFrameDigest(0, b_ms + 10, hashlib.sha256(f"{t_name}-0".encode()).hexdigest(), 4_500, 15),
                VoiceFrameDigest(1, b_ms + 45, hashlib.sha256(f"{t_name}-1".encode()).hexdigest(), 4_600, 15),
            )
            now_box[0] += 0.10
            tx = f"Confirm order ord 77 code {ch.challenge_phrase}"
            v_rec = voice_attester.sign_voice_stream_receipt(
                tenant_id=tid,
                capture_device_id="mic-dag-1",
                challenge_nonce=ch.challenge_nonce,
                frames=frs,
                observed_voice_vector_milli=vec,
                acoustic_liveness_bps=9_600,
                audible_band_transcript=tx,
                wideband_asr_transcript=tx,
            )
            v_pf = orch.voice_biometric_guard.verify_live_voice_stream(
                capability_token=exec_tok,
                expected_tenant_id=tid,
                speaker_subject_id="treasurer@p26.example",
                challenge_id=ch.challenge_id,
                session_id=sess,
                tool_name=t_name,
                authorized_arguments=common_args,
                capture_device_id="mic-dag-1",
                frames=frs,
                audible_band_transcript=tx,
                wideband_asr_transcript=tx,
                signed_voice_stream_receipt=v_rec,
            ).sealed_voice_biometric_proof

            l_rec = lora_signer.sign_lora_serving_receipt(
                tenant_id=tid,
                vram_slot_tenant_id=tid,
                vram_slot_isolated=True,
                adapter_id="lora-dag-v1",
                base_model_id="fin-model-4",
                base_model_weights_sha256=w_sha,
                tensor_slices_merkle_root=l_root,
                executed_at_ms=int(now_box[0] * 1000),
            )
            l_pf = orch.lora_weight_guard.authorize_lora_adapter_inference(
                capability_token=exec_tok,
                expected_tenant_id=tid,
                adapter_id="lora-dag-v1",
                session_id=sess,
                tool_name=t_name,
                signed_lora_serving_receipt=l_rec,
            ).sealed_lora_weight_proof
            proofs[t_name] = (c_pf, v_pf, l_pf)

        comp_fn = CompensatingActionContract(
            compensation_name="undo_step",
            rollback_handler=lambda _i, _o, _t: {"rolled_back": True},
            verify_rollback_postcondition=lambda _i, _o, r: bool(r.get("rolled_back")),
        )
        dag = orch.dag_engine.compile_dag(
            dag_id="p26-two-wave-dag",
            nodes=(
                DagNodeSpec(
                    node_id="w1",
                    tool_name="wave1_stage",
                    static_arguments=dict(common_args),
                    write_resources=frozenset({"res-ord-77"}),
                    compensation=comp_fn,
                    sealed_reasoning_trace_proof=proofs["wave1_stage"][0],
                    sealed_voice_biometric_proof=proofs["wave1_stage"][1],
                    sealed_lora_weight_proof=proofs["wave1_stage"][2],
                ),
                DagNodeSpec(
                    node_id="w2",
                    tool_name="wave2_commit",
                    depends_on=("w1",),
                    static_arguments={k: v for k, v in common_args.items() if k != "order_id"},
                    input_bindings={"order_id": ("w1", "committed_order_id")},
                    write_resources=frozenset({"res-ord-77"}),
                    compensation=comp_fn,
                    sealed_reasoning_trace_proof=proofs["wave2_commit"][0],
                    sealed_voice_biometric_proof=proofs["wave2_commit"][1],
                    sealed_lora_weight_proof=proofs["wave2_commit"][2],
                ),
            ),
        )
        dag_out = orch.dag_engine.execute_dag(
            compiled_dag=dag,
            capability_token=exec_tok,
            expected_tenant_id=tid,
            session_id=sess,
        )
        self.assertEqual(dag_out.node_statuses["w1"], DagNodeStatus.SUCCEEDED)
        self.assertEqual(dag_out.node_statuses["w2"], DagNodeStatus.SUCCEEDED)

        # Replay of Wave-1 proofs MUST fail closed across all 3 Phase 26 guards!
        with self.assertRaises(ReasoningTraceProofError):
            orch.reasoning_trace_guard.verify_reasoning_trace_proof(
                sealed_reasoning_trace_proof=proofs["wave1_stage"][0],
                expected_tenant_id=tid,
                expected_session_id=sess,
                expected_tool_name="wave1_stage",
                expected_actor_subject="p26-exec",
                consume_once=True,
            )
        with self.assertRaises(RealtimeVoiceProofError):
            orch.voice_biometric_guard.verify_voice_biometric_proof(
                sealed_voice_biometric_proof=proofs["wave1_stage"][1],
                expected_tenant_id=tid,
                expected_session_id=sess,
                expected_tool_name="wave1_stage",
                expected_actor_subject="p26-exec",
                consume_once=True,
            )
        with self.assertRaises(LoRaWeightProofError):
            orch.lora_weight_guard.verify_lora_weight_proof(
                sealed_lora_weight_proof=proofs["wave1_stage"][2],
                expected_tenant_id=tid,
                expected_session_id=sess,
                expected_tool_name="wave1_stage",
                expected_actor_subject="p26-exec",
                consume_once=True,
            )

        # 11-protocol BFS model checker + 6 newly added Phase 26 AST security mutants + v17 CLI contract
        mc_report = run_all_protocol_model_checks(include_negative_self_tests=True)
        self.assertEqual(mc_report["status"], "FORMAL_MODEL_CHECK_GREEN")
        self.assertEqual(mc_report["counterexamples_found"], 0)
        self.assertGreaterEqual(mc_report["protocol_count"], 11)
        self.assertEqual(mc_report["negative_bug_injections_caught"], mc_report["protocol_count"])

        self.assertGreaterEqual(len(CURATED_SECURITY_MUTANTS), 32)
        p26_specs = tuple(
            s
            for s in CURATED_SECURITY_MUTANTS
            if s.mutant_id
            in {
                "MUT-COT-ACTION-GROUNDING-FLOOR",
                "MUT-COT-REPLAY-WATERMARK",
                "MUT-VOICE-COSINE-SIMILARITY",
                "MUT-VOICE-REPLAY-WATERMARK",
                "MUT-LORA-REFUSAL-ABLATION-FLOOR",
                "MUT-LORA-REPLAY-WATERMARK",
            }
        )
        self.assertEqual(len(p26_specs), 6)
        mut_report = run_security_mutation_gate(specs=p26_specs)
        self.assertEqual(mut_report["kill_score_bps"], 10_000)
        self.assertEqual(mut_report["killed_mutants"], 6)

        with self.assertRaises(NorthStarV17GateError):
            v17_demo_main(["--self-test", "--skip-repo-gates"])

        with tempfile.TemporaryDirectory() as tmpdir:
            sym_root = Path(tmpdir) / "symlink_repo_v17"
            sym_root.symlink_to(Path(__file__).resolve().parents[1])
            with self.assertRaises(NorthStarV17GateError):
                run_north_star_v17_ceremony(enforce_repo_gates=True, repo_root=sym_root)

        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = v17_demo_main(["--skip-repo-gates", "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertGreaterEqual(parsed["orchestrator_secret_sync_engines"], 50)
        self.assertGreaterEqual(parsed["formal_model_checker"]["protocols"], 11)
        self.assertEqual(parsed["mutation_kill_gate"]["kill_score_bps"], 10_000)


if __name__ == "__main__":
    unittest.main()
