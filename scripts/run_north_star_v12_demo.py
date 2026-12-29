#!/usr/bin/env python3
"""End-to-End North Star 12.0 Verification Gate CLI (`v12.0.0` Milestone).

Proves all three pillars of North Star 12.0 (Cryptographic Model-Supply-Chain Pinning & Inference-Endpoint
Attestation; Verifiable Cryptographic Erasure, Key-Shredding & Anti-Resurrection Guard; and Zero-Float
Hierarchical Token-Velocity & Control-Plane Backpressure Governor) across the 35-engine
`SovereignSwarmOrchestrator` and `VerifiableSpeculativeDagEngine` in a single deterministic ceremony:
0. Pre-Ceremony Governance Enforcement: validates `template_root` and its `PROOF_BUNDLE.json` against
   symlinks and runs all 4 static/drift gates (`policy_gate`, `supply_chain_gate`, `proof_bundle_gate`,
   and `detect_untracked_module_drift`).
1. Cryptographic Model-Supply-Chain Pinning & Inference-Endpoint Attestation (`CryptographicModelRoutingGuard`):
   - Pins `frontier-sovereign-fp16` (`quantization_bits=16`, `CONSTITUTIONAL_SOVEREIGN`, `max_temperature_milli=100`)
     via dual-role `BUILDER` + `INDEPENDENT_VERIFIER` BFT attestation.
   - Blocks unapproved manifest precision downgrade (`ModelDowngradeBlockedError`), silent `int4` inference
     downgrade (`ModelDowngradeBlockedError`), shadow weights tampering (`UnpinnedModelWeightsError`), and
     prompt/argument splicing (`InferencePromptSplicingError`).
   - Executes a governed tool via `SovereignSwarmOrchestrator.execute_governed_tool` cross-binding
     `sealed_prompt_boundary_proof` + `sealed_model_routing_proof` (`prompt_sha256` & `target_model_id`),
     and proves single-use proof replay rejection (`ModelRoutingProofError`).
2. Verifiable Cryptographic Erasure, Key-Shredding & Anti-Resurrection (`CryptographicErasureLifecycleGuard`):
   - Seals 2 confidential subject records (`cek1` Encrypt-then-MAC envelopes) under a volatile per-subject
     DEK with HKDF-blinded `subject_id` commitments, verifies decryption, executes `execute_subject_erasure`
     (in-place `bytearray` DEK zeroization + RFC 6962 `0x00`/`0x01` Tombstone Transparency Certificate),
     proves `open_subject_record` fails permanently (`ShreddedDataUnrecoverableError`), blocks lagging-worker
     post-erasure resurrection writes (`PostErasureResurrectionBlockedError`), verifies zero raw `subject_id`
     exposure in `TamperEvidentAuditLog`, and consumes the single-use `security:crypto-erasure-v1` proof.
3. Zero-Float Hierarchical Token-Velocity & Control-Plane Backpressure (`ZeroFloatTokenVelocityGovernor`):
   - Configures a `TenantVelocityQuotaPolicy` (`reserved_control_plane_bps=2_000`), blocks `STANDARD_WORKLOAD`
     traffic from dipping into the reserved 20% emergency control-plane headroom
     (`ControlPlaneHeadroomProtectedError`), proves `CRITICAL_CONTROL_PLANE` (`velocity:control_plane`)
     emergency traffic admits cleanly during the workload flood, blocks input-token under-reporting
     (`VelocityUnderreportError`), settles an honest `vtok1` reservation with output-headroom refund, and
     consumes the single-use `guards:token-velocity-v1` proof.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import secrets
import stat
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.policy_gate import scan_paths
from scripts.proof_bundle_gate import validate_proof_bundle
from scripts.run_chaos_drift_hunt import detect_untracked_module_drift
from scripts.supply_chain_gate import scan_supply_chain
from src.guards.token_velocity_backpressure_guard import (
    ControlPlaneHeadroomProtectedError,
    TenantVelocityQuotaPolicy,
    VelocityPriorityLane,
    VelocitySettlementProofError,
    VelocityUnderreportError,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import GovernedToolRegistration, SovereignSwarmOrchestrator
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.cryptographic_erasure_guard import (
    CryptoErasureProofError,
    PostErasureResurrectionBlockedError,
    ShreddedDataUnrecoverableError,
    verify_tombstone_merkle_inclusion,
)
from src.security.human_approval_gate import BlastRadiusTier
from src.security.model_routing_attestation_guard import (
    InferencePromptSplicingError,
    ModelDowngradeBlockedError,
    ModelRoutingProofError,
    ModelSafetyTier,
    PinnedModelManifest,
    UnpinnedModelWeightsError,
)
from src.security.prompt_boundary_guard import (
    PromptSlotAuthority,
    PromptSlotInput,
    PromptWindowPolicy,
)


class NorthStarV12GateError(RuntimeError):
    """Raised when any assertion or gate in the North Star 12.0 ceremony fails."""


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
            raise NorthStarV12GateError(f"Refusing {label} traversing symlink: {candidate}")
    return cur


def _enforce_all_four_repo_gates(repo_root: Path) -> tuple[Path, Path]:
    safe_root = _check_no_symlink_ancestors(repo_root, "template_root").resolve()
    if not safe_root.is_dir():
        raise NorthStarV12GateError(f"template_root is not an existing directory: {safe_root}")

    bundle_candidate = _check_no_symlink_ancestors(safe_root / "PROOF_BUNDLE.json", "PROOF_BUNDLE.json")
    try:
        b_st = os.lstat(bundle_candidate)
    except FileNotFoundError as exc:
        raise NorthStarV12GateError(f"template_root missing PROOF_BUNDLE.json: {safe_root}") from exc
    if stat.S_ISLNK(b_st.st_mode) or not stat.S_ISREG(b_st.st_mode):
        raise NorthStarV12GateError("PROOF_BUNDLE.json must be a regular non-symlinked file.")
    safe_bundle = bundle_candidate.resolve()

    targets = [safe_root / d for d in ("src", "scripts", "tests") if (safe_root / d).exists()]
    if not targets:
        raise NorthStarV12GateError(f"No governed directories found in {safe_root}")

    ast_v = scan_paths(targets)
    if ast_v:
        raise NorthStarV12GateError(f"AST policy_gate failed: {ast_v[0]}")
    sc_v = scan_supply_chain(safe_root)
    if sc_v:
        raise NorthStarV12GateError(f"supply_chain_gate failed: {sc_v[0]}")
    pb_v = validate_proof_bundle(safe_bundle, safe_root)
    if pb_v:
        raise NorthStarV12GateError(f"proof_bundle_gate failed: {pb_v[0]}")
    drift_v = detect_untracked_module_drift(safe_root, safe_bundle)
    if drift_v:
        raise NorthStarV12GateError(f"Untracked module drift detected: {drift_v[0]}")
    return safe_root, safe_bundle


def _execute_treasury_rebalance_handler(args: Mapping[str, object], tenant_id: str) -> tuple[dict[str, object], int]:
    return (
        {
            "desk_id": str(args["desk_id"]),
            "rebalance_bps": int(args["rebalance_bps"]),
            "status": "MODEL_PINNED_EXECUTED",
            "tenant_id": tenant_id,
        },
        45,
    )


def run_north_star_v12_self_test(*, template_root: Path = REPO_ROOT) -> dict[str, object]:
    """Run deterministic North Star 12.0 end-to-end verification ceremony."""
    _, safe_bundle = _enforce_all_four_repo_gates(template_root)
    bundle_sha = hashlib.sha256(safe_bundle.read_bytes()).hexdigest()

    sim_clock = [1_990_000_000.0]

    def clock() -> float:
        return sim_clock[0]

    orchestrator = SovereignSwarmOrchestrator(
        local_federation_domain="sovereign-v12.swarm.example",
        local_proof_bundle_sha256=bundle_sha,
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
        dns_resolver=lambda host, port: ("93.184.216.34",),
        clock=clock,
    )
    orchestrator.containment._config = replace(
        orchestrator.containment._config,
        tenant_anomaly_threshold=50,
    )
    orchestrator.register_runtime_secret("v12_sovereign_thirty_five_engine_secret_995511")

    tenant_id = "tenant-sovereign-v12"
    admin_tok = orchestrator.policy.mint_scoped_token(
        token_id="tok-v12-admin",
        subject="v12-sec-admin",
        tenant_id=tenant_id,
        scopes={
            "prompt:admin",
            "prompt:compile",
            "model:pin",
            "model:admin",
            "model:verify",
            "erasure:write",
            "erasure:read",
            "erasure:shred",
            "erasure:admin",
            "velocity:admin",
            "velocity:reserve",
            "velocity:settle",
            "gateway:invoke",
            "tool:treasury_rebalance",
        },
        ttl_seconds=600,
    )
    ctrl_tok = orchestrator.policy.mint_scoped_token(
        token_id="tok-v12-control-plane",
        subject="v12-incident-commander",
        tenant_id=tenant_id,
        scopes={
            "velocity:reserve",
            "velocity:settle",
            "velocity:control_plane",
        },
        ttl_seconds=600,
    )

    # =========================================================================
    # PILLAR 1: Cryptographic Model-Supply-Chain Pinning & Endpoint Attestation
    # =========================================================================
    builder_cred = orchestrator.identity_broker.issue_credential(
        agent_id="v12-model-builder-1",
        role=SwarmRole.BUILDER,
        ttl_seconds=300,
    )
    verifier_cred = orchestrator.identity_broker.issue_credential(
        agent_id="v12-model-verifier-1",
        role=SwarmRole.INDEPENDENT_VERIFIER,
        ttl_seconds=300,
    )
    weights_root = hashlib.sha256(b"frontier-sovereign-fp16-weights-merkle-v1").hexdigest()
    tokenizer_sha = hashlib.sha256(b"frontier-sovereign-fp16-tokenizer-v1").hexdigest()
    pinned_manifest = PinnedModelManifest(
        tenant_id=tenant_id,
        model_id="frontier-sovereign-fp16",
        weights_merkle_root=weights_root,
        tokenizer_sha256=tokenizer_sha,
        quantization_bits=16,
        safety_alignment_tier=ModelSafetyTier.CONSTITUTIONAL_SOVEREIGN,
        max_temperature_milli=100,
        allow_mutating_tool_synthesis=True,
        description="Sovereign FP16 constitutional model checkpoint.",
    )
    pin_chall = orchestrator.model_routing_guard.issue_model_pin_challenge(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        manifest=pinned_manifest,
    )
    att_builder = builder_cred.sign_proposal_attestation(
        proposal_id=pin_chall.proposal_id,
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=pin_chall.manifest_sha256,
        proof_bundle_sha256=weights_root,
        challenge_nonce=pin_chall.challenge_nonce,
        evidence_summary="Verified FP16 weights Merkle root and tokenizer digest.",
    )
    att_verifier = verifier_cred.sign_proposal_attestation(
        proposal_id=pin_chall.proposal_id,
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=pin_chall.manifest_sha256,
        proof_bundle_sha256=weights_root,
        challenge_nonce=pin_chall.challenge_nonce,
        evidence_summary="Independent verifier confirmed constitutional alignment.",
    )
    orchestrator.model_routing_guard.pin_model_manifest(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        challenge_id=pin_chall.challenge_id,
        builder_attestation=att_builder,
        verifier_attestation=att_verifier,
    )

    # 1a. Block unapproved manifest quantization downgrade (16 -> 4) without Shamir break-glass!
    downgraded_manifest = PinnedModelManifest(
        tenant_id=tenant_id,
        model_id="frontier-sovereign-fp16",
        weights_merkle_root=weights_root,
        tokenizer_sha256=tokenizer_sha,
        quantization_bits=4,
        safety_alignment_tier=ModelSafetyTier.CONSTITUTIONAL_SOVEREIGN,
        max_temperature_milli=100,
    )
    dg_chall = orchestrator.model_routing_guard.issue_model_pin_challenge(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        manifest=downgraded_manifest,
    )
    dg_b = builder_cred.sign_proposal_attestation(
        proposal_id=dg_chall.proposal_id,
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=dg_chall.manifest_sha256,
        proof_bundle_sha256=weights_root,
        challenge_nonce=dg_chall.challenge_nonce,
        evidence_summary="Attempting int4 quantization downgrade.",
    )
    dg_v = verifier_cred.sign_proposal_attestation(
        proposal_id=dg_chall.proposal_id,
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=dg_chall.manifest_sha256,
        proof_bundle_sha256=weights_root,
        challenge_nonce=dg_chall.challenge_nonce,
        evidence_summary="Attempting int4 quantization downgrade.",
    )
    try:
        orchestrator.model_routing_guard.pin_model_manifest(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            challenge_id=dg_chall.challenge_id,
            builder_attestation=dg_b,
            verifier_attestation=dg_v,
        )
        raise NorthStarV12GateError("Expected ModelDowngradeBlockedError on unapproved int4 manifest downgrade!")
    except ModelDowngradeBlockedError:
        pass

    # 1b. Provision HKDF-isolated inference endpoint & compile sealed prompt window
    ep_signer = orchestrator.model_routing_guard.provision_inference_endpoint(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        endpoint_id="us-sovereign-gpu-cluster-1",
        model_id="frontier-sovereign-fp16",
        ttl_ms=300_000,
    )
    orchestrator.prompt_boundary_guard.register_window_policy(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        policy=PromptWindowPolicy(
            policy_id="v12-treasury-policy",
            tenant_id=tenant_id,
            max_total_window_chars=8_192,
            max_untrusted_chars_total=1_024,
            allow_mutating_tools_with_untrusted_context=False,
            max_envelope_age_ms=60_000,
        ),
    )
    session_id = "sess-v12-treasury-1"
    tool_args: dict[str, object] = {"desk_id": "fx-sovereign-alpha", "rebalance_bps": 125}
    compiled_prompt = orchestrator.prompt_boundary_guard.compile_prompt_window(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        session_id=session_id,
        policy_id="v12-treasury-policy",
        target_model_id="frontier-sovereign-fp16",
        slots=(
            PromptSlotInput(
                slot_id="const-1",
                authority=PromptSlotAuthority.SYSTEM_CONSTITUTION,
                content="Execute treasury rebalance only within approved basis-point bounds.",
            ),
            PromptSlotInput(
                slot_id="state-1",
                authority=PromptSlotAuthority.TRUSTED_STATE,
                content="Current desk fx-sovereign-alpha drift is 125 bps.",
            ),
        ),
        allowed_tool_names=("execute_treasury_rebalance",),
    )
    now_ms = int(sim_clock[0] * 1_000)

    # 1c. Block silent int4 quantization downgrade, shadow weights tampering & prompt splicing!
    int4_receipt = ep_signer.sign_inference_receipt(
        session_id=session_id,
        prompt_sha256=compiled_prompt.prompt_sha256,
        proposed_tool_name="execute_treasury_rebalance",
        arguments=tool_args,
        weights_merkle_root=weights_root,
        tokenizer_sha256=tokenizer_sha,
        actual_quantization_bits=4,
        observed_temperature_milli=50,
        issued_at_ms=now_ms,
    )
    try:
        orchestrator.model_routing_guard.verify_inference_routing(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            session_id=session_id,
            signed_inference_receipt=int4_receipt,
            expected_prompt_sha256=compiled_prompt.prompt_sha256,
            expected_tool_name="execute_treasury_rebalance",
            expected_arguments=tool_args,
            tool_is_mutating=False,
            min_safety_tier=ModelSafetyTier.CONSTITUTIONAL_SOVEREIGN,
        )
        raise NorthStarV12GateError("Expected ModelDowngradeBlockedError on int4 inference receipt!")
    except ModelDowngradeBlockedError:
        pass

    shadow_weights_receipt = ep_signer.sign_inference_receipt(
        session_id=session_id,
        prompt_sha256=compiled_prompt.prompt_sha256,
        proposed_tool_name="execute_treasury_rebalance",
        arguments=tool_args,
        weights_merkle_root=hashlib.sha256(b"unaligned-shadow-checkpoint").hexdigest(),
        tokenizer_sha256=tokenizer_sha,
        actual_quantization_bits=16,
        observed_temperature_milli=50,
        issued_at_ms=now_ms,
    )
    try:
        orchestrator.model_routing_guard.verify_inference_routing(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            session_id=session_id,
            signed_inference_receipt=shadow_weights_receipt,
            expected_prompt_sha256=compiled_prompt.prompt_sha256,
            expected_tool_name="execute_treasury_rebalance",
            expected_arguments=tool_args,
        )
        raise NorthStarV12GateError("Expected UnpinnedModelWeightsError on shadow checkpoint weights!")
    except UnpinnedModelWeightsError:
        pass

    spliced_receipt = ep_signer.sign_inference_receipt(
        session_id=session_id,
        prompt_sha256=hashlib.sha256(b"different-uncompiled-prompt").hexdigest(),
        proposed_tool_name="execute_treasury_rebalance",
        arguments=tool_args,
        weights_merkle_root=weights_root,
        tokenizer_sha256=tokenizer_sha,
        actual_quantization_bits=16,
        observed_temperature_milli=50,
        issued_at_ms=now_ms,
    )
    try:
        orchestrator.model_routing_guard.verify_inference_routing(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            session_id=session_id,
            signed_inference_receipt=spliced_receipt,
            expected_prompt_sha256=compiled_prompt.prompt_sha256,
            expected_tool_name="execute_treasury_rebalance",
            expected_arguments=tool_args,
        )
        raise NorthStarV12GateError("Expected InferencePromptSplicingError on spliced prompt_sha256!")
    except InferencePromptSplicingError:
        pass

    # 1d. Verify honest FP16 receipt & execute governed tool cross-binding prompt + model-routing proofs!
    honest_mrec = ep_signer.sign_inference_receipt(
        session_id=session_id,
        prompt_sha256=compiled_prompt.prompt_sha256,
        proposed_tool_name="execute_treasury_rebalance",
        arguments=tool_args,
        weights_merkle_root=weights_root,
        tokenizer_sha256=tokenizer_sha,
        actual_quantization_bits=16,
        observed_temperature_milli=40,
        issued_at_ms=now_ms,
    )
    routing_outcome = orchestrator.model_routing_guard.verify_inference_routing(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        session_id=session_id,
        signed_inference_receipt=honest_mrec,
        expected_prompt_sha256=compiled_prompt.prompt_sha256,
        expected_tool_name="execute_treasury_rebalance",
        expected_arguments=tool_args,
        tool_is_mutating=False,
        min_safety_tier=ModelSafetyTier.CONSTITUTIONAL_SOVEREIGN,
    )

    orchestrator.register_governed_tool(
        GovernedToolRegistration(
            binding=RegisteredToolBinding(
                spec=ToolSpec(
                    name="execute_treasury_rebalance",
                    fields={
                        "desk_id": FieldSpec(field_type="str", required=True, max_length=64),
                        "rebalance_bps": FieldSpec(field_type="int", required=True, min_value=1, max_value=500),
                    },
                ),
                required_scope="tool:treasury_rebalance",
                max_cost_micros=200,
                handler=_execute_treasury_rebalance_handler,
            ),
            blast_radius_tier=BlastRadiusTier.READ_ONLY,
            shadow_spec=ShadowInvariantSpec(
                tool_name="execute_treasury_rebalance",
                postcondition=lambda inp, out: (out.get("status") == "MODEL_PINNED_EXECUTED", "model pinned status"),
                allow_degraded_fallback=False,
            ),
            require_prompt_boundary_proof=True,
            expected_target_model_id="frontier-sovereign-fp16",
            require_model_routing_proof=True,
            min_model_safety_tier=ModelSafetyTier.CONSTITUTIONAL_SOVEREIGN,
        )
    )
    exec_outcome = orchestrator.execute_governed_tool(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        session_id=session_id,
        request_id="req-v12-treasury-1",
        tool_name="execute_treasury_rebalance",
        arguments=tool_args,
        sealed_prompt_boundary_proof=compiled_prompt.sealed_prompt_proof,
        sealed_model_routing_proof=routing_outcome.sealed_model_routing_proof,
    )
    if (
        exec_outcome.verified_model_routing is None
        or exec_outcome.verified_model_routing.get("model_id") != "frontier-sovereign-fp16"
    ):
        raise NorthStarV12GateError("Governed execution outcome missing verified_model_routing!")

    # Proof was atomically consumed inside Layer-6; replay must fail closed!
    try:
        orchestrator.model_routing_guard.verify_model_routing_proof(
            sealed_model_routing_proof=routing_outcome.sealed_model_routing_proof,
            expected_tenant_id=tenant_id,
            consume_once=True,
        )
        raise NorthStarV12GateError("Expected ModelRoutingProofError on replayed model-routing proof!")
    except ModelRoutingProofError:
        pass

    # =========================================================================
    # PILLAR 2: Verifiable Cryptographic Erasure & Anti-Resurrection Guard
    # =========================================================================
    raw_subject_id = "eu-citizen-gdpr-subject-449102@privacy.example"
    rec1 = orchestrator.crypto_erasure_guard.seal_subject_record(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        subject_id=raw_subject_id,
        record_id="kyc-profile-v1",
        payload={"country": "DE", "tier": "sovereign_retail", "verified": True},
    )
    rec2 = orchestrator.crypto_erasure_guard.seal_subject_record(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        subject_id=raw_subject_id,
        record_id="portfolio-pref-v1",
        payload={"max_drawdown_bps": 250, "rebalance_auto": False},
    )
    opened_rec1 = orchestrator.crypto_erasure_guard.open_subject_record(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        subject_id=raw_subject_id,
        record_id="kyc-profile-v1",
        sealed_cek_envelope=rec1.sealed_cek_envelope,
    )
    if opened_rec1.get("country") != "DE":
        raise NorthStarV12GateError("Unexpected decrypted subject record before erasure!")

    # 2a. Execute Right-to-Be-Forgotten cryptographic erasure (in-place DEK zeroization + RFC 6962 tombstone)
    erasure_cert = orchestrator.crypto_erasure_guard.execute_subject_erasure(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        subject_id=raw_subject_id,
    )
    if not erasure_cert.dek_zeroized or erasure_cert.erased_records_count != 2:
        raise NorthStarV12GateError("Erasure certificate did not report zeroization of 2 retained records!")
    if not verify_tombstone_merkle_inclusion(
        tenant_id=tenant_id,
        blinded_subject_id=erasure_cert.blinded_subject_id,
        tombstoned_up_to_generation=erasure_cert.tombstoned_up_to_generation,
        erased_records_count=erasure_cert.erased_records_count,
        shredded_at_ms=erasure_cert.shredded_at_ms,
        leaf_index=erasure_cert.tombstone_leaf_index,
        total_leaves=erasure_cert.tombstone_tree_size,
        audit_path=erasure_cert.tombstone_audit_path,
        expected_root_hex=erasure_cert.tombstone_merkle_root,
    ):
        raise NorthStarV12GateError("RFC 6962 tombstone Merkle inclusion verification failed!")

    # 2b. Retained ciphertexts are now permanently unrecoverable & lagging-worker resurrection writes fail closed!
    for rid, env in (("kyc-profile-v1", rec1.sealed_cek_envelope), ("portfolio-pref-v1", rec2.sealed_cek_envelope)):
        try:
            orchestrator.crypto_erasure_guard.open_subject_record(
                capability_token=admin_tok,
                expected_tenant_id=tenant_id,
                subject_id=raw_subject_id,
                record_id=rid,
                sealed_cek_envelope=env,
            )
            raise NorthStarV12GateError("Expected ShreddedDataUnrecoverableError after DEK zeroization!")
        except ShreddedDataUnrecoverableError:
            pass

    try:
        orchestrator.crypto_erasure_guard.seal_subject_record(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            subject_id=raw_subject_id,
            record_id="zombie-retry-write",
            payload={"country": "DE", "resurrected": True},
        )
        raise NorthStarV12GateError("Expected PostErasureResurrectionBlockedError on zombie post-erasure write!")
    except PostErasureResurrectionBlockedError:
        pass

    # 2c. Verify single-use erasure proof & verify ZERO raw subject_id in TamperEvidentAuditLog!
    orchestrator.crypto_erasure_guard.verify_crypto_erasure_proof(
        sealed_erasure_proof=erasure_cert.sealed_erasure_proof,
        expected_tenant_id=tenant_id,
        expected_subject_id=raw_subject_id,
        consume_once=True,
    )
    try:
        orchestrator.crypto_erasure_guard.verify_crypto_erasure_proof(
            sealed_erasure_proof=erasure_cert.sealed_erasure_proof,
            expected_tenant_id=tenant_id,
            consume_once=True,
        )
        raise NorthStarV12GateError("Expected CryptoErasureProofError on replayed erasure proof!")
    except CryptoErasureProofError:
        pass

    for audit_entry in orchestrator.audit.snapshot():
        if raw_subject_id in audit_entry.details_json or "449102" in audit_entry.details_json:
            raise NorthStarV12GateError("Plaintext subject_id leaked into TamperEvidentAuditLog!")

    # =========================================================================
    # PILLAR 3: Zero-Float Hierarchical Token-Velocity & Control-Plane Headroom
    # =========================================================================
    # Burst = 10,000 tokens, Sustained Window = 10,000 tokens, Reserved Control-Plane Headroom = 2,000 bps (2,000 tokens)
    # Max non-control-plane workload ceiling = 8,000 tokens!
    orchestrator.velocity_governor.configure_tenant_velocity_policy(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        policy=TenantVelocityQuotaPolicy(
            tenant_id=tenant_id,
            burst_capacity_tokens=10_000,
            refill_tokens_per_sec=100,
            sustained_window_tokens=10_000,
            window_ms=60_000,
            workflow_burst_capacity_tokens=9_000,
            workflow_window_tokens=9_000,
            max_fanout_units_per_window=16,
            reserved_control_plane_bps=2_000,
            max_speculative_share_bps=2_500,
            max_reservation_hold_ms=30_000,
        ),
    )

    # 3a. Reserve 6,000 workload tokens (4,000 + 2,000), leaving 2,000 non-control-plane tokens before headroom wall
    t_honest = orchestrator.velocity_governor.reserve_token_velocity(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        workflow_id="wf-treasury-batch-1",
        estimated_input_tokens=4_000,
        max_output_tokens=2_000,
        fanout_units=2,
        priority_lane=VelocityPriorityLane.STANDARD_WORKLOAD,
    )
    t_under = orchestrator.velocity_governor.reserve_token_velocity(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        workflow_id="wf-treasury-batch-2",
        estimated_input_tokens=1_000,
        max_output_tokens=1_000,
        fanout_units=1,
        priority_lane=VelocityPriorityLane.STANDARD_WORKLOAD,
    )

    # 3b. Another 1,000-token STANDARD_WORKLOAD request would push used tokens to 9,000 > 8,000 -> BLOCKED!
    try:
        orchestrator.velocity_governor.reserve_token_velocity(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            workflow_id="wf-treasury-flood-3",
            estimated_input_tokens=500,
            max_output_tokens=500,
            fanout_units=1,
            priority_lane=VelocityPriorityLane.STANDARD_WORKLOAD,
        )
        raise NorthStarV12GateError(
            "Expected ControlPlaneHeadroomProtectedError when STANDARD_WORKLOAD dips into 20% emergency headroom!"
        )
    except ControlPlaneHeadroomProtectedError:
        pass

    # 3c. CRITICAL_CONTROL_PLANE (`velocity:control_plane` scope) admits cleanly inside reserved 2,000-token headroom!
    t_ctrl = orchestrator.velocity_governor.reserve_token_velocity(
        capability_token=ctrl_tok,
        expected_tenant_id=tenant_id,
        workflow_id="wf-emergency-dr-containment",
        estimated_input_tokens=800,
        max_output_tokens=400,
        fanout_units=1,
        priority_lane=VelocityPriorityLane.CRITICAL_CONTROL_PLANE,
    )
    ctrl_settlement = orchestrator.velocity_governor.settle_token_velocity(
        capability_token=ctrl_tok,
        expected_tenant_id=tenant_id,
        signed_ticket=t_ctrl.signed_ticket,
        actual_input_tokens=750,
        actual_output_tokens=250,
    )

    # 3d. Block input-token under-reporting (`actual_input_tokens=1_400 > estimated=1_000`)!
    try:
        orchestrator.velocity_governor.settle_token_velocity(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            signed_ticket=t_under.signed_ticket,
            actual_input_tokens=1_400,
            actual_output_tokens=200,
        )
        raise NorthStarV12GateError("Expected VelocityUnderreportError when actual_input_tokens > estimated!")
    except VelocityUnderreportError:
        pass

    # 3e. Settle honest workload reservation (refunding 1,200 unused output tokens) & consume single-use proof!
    honest_settlement = orchestrator.velocity_governor.settle_token_velocity(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        signed_ticket=t_honest.signed_ticket,
        actual_input_tokens=3_900,
        actual_output_tokens=800,
    )
    if honest_settlement.refunded_output_tokens != 1_200 or honest_settlement.effective_charged_tokens != 4_800:
        raise NorthStarV12GateError("Unexpected zero-float output refund settlement arithmetic!")

    for proof in (ctrl_settlement.sealed_velocity_proof, honest_settlement.sealed_velocity_proof):
        orchestrator.velocity_governor.verify_velocity_settlement_proof(
            sealed_velocity_proof=proof,
            expected_tenant_id=tenant_id,
            consume_once=True,
        )
    try:
        orchestrator.velocity_governor.verify_velocity_settlement_proof(
            sealed_velocity_proof=honest_settlement.sealed_velocity_proof,
            expected_tenant_id=tenant_id,
            consume_once=True,
        )
        raise NorthStarV12GateError("Expected VelocitySettlementProofError on replayed velocity settlement proof!")
    except VelocitySettlementProofError:
        pass

    entries = orchestrator.audit.snapshot()
    orchestrator.audit.verify_integrity(entries, expected_count=len(entries))

    return {
        "audit_entries": len(entries),
        "control_plane_admitted": ctrl_settlement.priority_lane.name,
        "erased_records": erasure_cert.erased_records_count,
        "pinned_model": routing_outcome.model_id,
        "refunded_output_tokens": honest_settlement.refunded_output_tokens,
        "tombstone_root": erasure_cert.tombstone_merkle_root[:16],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="North Star 12.0 Deterministic Verification Gate CLI")
    parser.add_argument(
        "--self-test",
        action="store_true",
        required=True,
        help="Run the deterministic North Star 12.0 end-to-end verification ceremony.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root directory to validate against all 4 static/drift gates.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not args.self_test:
        return 2
    try:
        summary = run_north_star_v12_self_test(template_root=args.repo_root)
    except NorthStarV12GateError as exc:
        print(f"NORTH STAR 12.0 GATE FAILED: {exc}", file=sys.stderr)
        return 1
    print(
        "NORTH STAR 12.0 GATE PASSED "
        f"(pinned_model={summary['pinned_model']}, "
        f"erased_records={summary['erased_records']}@root={summary['tombstone_root']}, "
        f"control_plane={summary['control_plane_admitted']}, "
        f"refunded_output_tokens={summary['refunded_output_tokens']}, "
        f"audit_entries={summary['audit_entries']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
