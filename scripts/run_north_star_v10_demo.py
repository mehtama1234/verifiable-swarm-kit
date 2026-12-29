#!/usr/bin/env python3
"""End-to-End North Star 10.0 Verification Gate CLI (`v10.0.0` Milestone).

Proves all three pillars of North Star 10.0 (Cryptographic Remote Enclave Quote Attestation &
MITM Channel Binding, Lamport-Vector Causal Message Ordering & Anti-Wormhole / Equivocation
Slashing, and Zero-Float Cryptographic Output Provenance Watermarking, Ouroboros Self-Ingestion
Loop Defense & Ledger-Anchored Leak Attribution) in a single deterministic ceremony:
0. Pre-Ceremony Governance Enforcement: validates `template_root` and its
   `PROOF_BUNDLE.json` against symlinks and runs all 4 static/drift gates.
1. Cryptographic Remote Enclave Quote Attestation (`CryptographicEnclaveAttestationVerifier`):
   - Registers a production `"NITRO_ENCLAVE"` measurement policy (`min_tcb_svn=4`,
     `allow_debug_mode=False`), endorses a remote TEE platform (`nitro-plat-prod-01`),
     proves `debug_mode=True` quotes, TCB SVN downgrade (`tcb_svn=3 < 4`), PCR0 mismatch,
     and MITM channel-key splicing all fail closed without burning the challenge, then
     verifies a genuine hardware quote and executes a TEE-gated tool through
     `SovereignSwarmOrchestrator.execute_governed_tool`!
2. Lamport-Vector Causal Message Ordering & Equivocation Guard (`ByzantineCausalOrderingGuard`):
   - Opens a 3-agent causal session (`v10-planner-1`, `v10-critic-1`, `v10-executor-1`),
     simulates out-of-order network delivery (`e3` arrives before `e2`, `e2` arrives before `e1`),
     proves `e3` and `e2` are held in causal holdback until `e1` arrives and drains all three in
     exact causal order `[e1, e2, e3]`, blocks phantom-parent causal wormholes, and slashes &
     auto-revokes an equivocating participant signing two conflicting payloads at coordinate `2`!
3. Zero-Float Output Provenance Watermarking & Ouroboros Guard (`CryptographicProvenanceWatermarkGuard`):
   - Issues distinct `Cf`-free multi-segment HKDF-watermarked copies of an executive intelligence
     briefing to three downstream partners (`partner-alpha`, `partner-beta`, `partner-gamma`).
   - Proves Ouroboros synthetic self-ingestion blocking (`OuroborosSelfIngestionError`) EVEN WHEN
     100% of explicit `(ref-...)` tags and banners are stripped before re-feeding into RAG!
   - Strips outer banner/headers & 50% of sentences from `partner-beta`'s copy and attributes the
     3-sentence leaked excerpt uniquely to `partner-beta` with a single-use ledger-anchored proof!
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
from src.runtime.causal_ordering_guard import (
    CausalDeliveryStatus,
    CausalEquivocationError,
    CausalWormholeOrOmissionError,
    sign_causal_event_envelope,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import GovernedToolRegistration, SovereignSwarmOrchestrator
from src.runtime.swarm_consensus import SwarmRole
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.human_approval_gate import BlastRadiusTier
from src.security.remote_enclave_attestation import (
    EnclaveChannelBindingError,
    EnclaveDebugModeForbiddenError,
    EnclaveMeasurementMismatchError,
    EnclaveMeasurementPolicy,
    EnclaveTcbRollbackError,
    RemoteEnclaveAttestationError,
    compute_governed_workload_manifest_sha256,
)
from src.telemetry.provenance_watermark_guard import (
    OuroborosSelfIngestionError,
    WatermarkProofError,
)


class NorthStarV10GateError(RuntimeError):
    """Raised when any assertion or gate in the North Star 10.0 ceremony fails."""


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
            raise NorthStarV10GateError(f"Refusing {label} traversing symlink: {candidate}")
    return cur


def _enforce_all_four_repo_gates(repo_root: Path) -> tuple[Path, Path]:
    safe_root = _check_no_symlink_ancestors(repo_root, "template_root").resolve()
    if not safe_root.is_dir():
        raise NorthStarV10GateError(f"template_root is not an existing directory: {safe_root}")

    bundle_candidate = _check_no_symlink_ancestors(safe_root / "PROOF_BUNDLE.json", "PROOF_BUNDLE.json")
    try:
        b_st = os.lstat(bundle_candidate)
    except FileNotFoundError as exc:
        raise NorthStarV10GateError(f"template_root missing PROOF_BUNDLE.json: {safe_root}") from exc
    if stat.S_ISLNK(b_st.st_mode) or not stat.S_ISREG(b_st.st_mode):
        raise NorthStarV10GateError("PROOF_BUNDLE.json must be a regular non-symlinked file.")
    safe_bundle = bundle_candidate.resolve()

    targets = [safe_root / d for d in ("src", "scripts", "tests") if (safe_root / d).exists()]
    if not targets:
        raise NorthStarV10GateError(f"No governed directories found in {safe_root}")

    ast_v = scan_paths(targets)
    if ast_v:
        raise NorthStarV10GateError(f"AST policy_gate failed: {ast_v[0]}")
    sc_v = scan_supply_chain(safe_root)
    if sc_v:
        raise NorthStarV10GateError(f"supply_chain_gate failed: {sc_v[0]}")
    pb_v = validate_proof_bundle(safe_bundle, safe_root)
    if pb_v:
        raise NorthStarV10GateError(f"proof_bundle_gate failed: {pb_v[0]}")
    drift_v = detect_untracked_module_drift(safe_root, safe_bundle)
    if drift_v:
        raise NorthStarV10GateError(f"Untracked module drift detected: {drift_v[0]}")
    return safe_root, safe_bundle


def _tee_confidential_infer_handler(args: Mapping[str, object], tenant_id: str) -> tuple[dict[str, object], int]:
    return (
        {
            "batch_id": str(args["batch_id"]),
            "enclave_verified": True,
            "risk_score_bps": 142,
            "tenant_id": tenant_id,
        },
        110,
    )


def run_north_star_v10_self_test(*, template_root: Path = REPO_ROOT) -> dict[str, object]:
    """Run deterministic North Star 10.0 end-to-end verification ceremony."""
    _, safe_bundle = _enforce_all_four_repo_gates(template_root)
    bundle_sha = hashlib.sha256(safe_bundle.read_bytes()).hexdigest()

    sim_clock = [1_960_000_000.0]

    def clock() -> float:
        return sim_clock[0]

    orchestrator = SovereignSwarmOrchestrator(
        local_federation_domain="sovereign-v10.swarm.example",
        local_proof_bundle_sha256=bundle_sha,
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
        clock=clock,
    )
    orchestrator.containment._config = replace(
        orchestrator.containment._config,
        tenant_anomaly_threshold=40,
    )
    orchestrator.register_runtime_secret("v10_sovereign_twenty_nine_engine_secret_771133")

    tenant_id = "tenant-sovereign-v10"
    admin_tok = orchestrator.policy.mint_scoped_token(
        token_id="tok-v10-admin",
        subject="v10-sec-admin",
        tenant_id=tenant_id,
        scopes={
            "enclave:admin",
            "enclave:attest",
            "causal:manage",
            "causal:deliver",
            "watermark:issue",
            "watermark:verify",
            "watermark:attribute",
            "gateway:invoke",
            "tool:tee_infer",
        },
        ttl_seconds=600,
    )

    # =========================================================================
    # PILLAR 1: Cryptographic Remote Enclave Quote Attestation & Channel Binding
    # =========================================================================
    pcr0_good = hashlib.sha256(b"v10-nitro-rootfs-prod-v4").hexdigest()
    pcr1_good = hashlib.sha256(b"v10-nitro-kernel-6.6-hardened").hexdigest()
    pcr2_good = hashlib.sha256(b"v10-swarm-worker-app-v10.0.0").hexdigest()
    mrsigner_good = hashlib.sha256(b"v10-sovereign-hardware-signer-k1").hexdigest()
    chan_pubkey_sha = hashlib.sha256(b"v10-ephemeral-tls-channel-key-1").hexdigest()
    workload_sha = compute_governed_workload_manifest_sha256(
        tenant_id=tenant_id,
        tool_name="tee_confidential_infer",
        arguments={"batch_id": "batch-9001"},
    )

    orchestrator.enclave_attestation.register_measurement_policy(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        policy=EnclaveMeasurementPolicy(
            policy_id="nitro-prod-inference-v1",
            tenant_id=tenant_id,
            vendor_family="NITRO_ENCLAVE",
            allowed_pcr0_sha256=frozenset({pcr0_good}),
            allowed_pcr1_sha256=frozenset({pcr1_good}),
            allowed_pcr2_sha256=frozenset({pcr2_good}),
            allowed_mrsigner_sha256=frozenset({mrsigner_good}),
            min_tcb_svn=4,
            allow_debug_mode=False,
            max_quote_age_ms=30_000,
        ),
    )

    plat_old_svn = orchestrator.enclave_attestation.issue_platform_signing_handle(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        platform_id="nitro-plat-old-svn3",
        vendor_family="NITRO_ENCLAVE",
        tcb_svn=3,
    )
    plat_prod = orchestrator.enclave_attestation.issue_platform_signing_handle(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        platform_id="nitro-plat-prod-01",
        vendor_family="NITRO_ENCLAVE",
        tcb_svn=5,
    )

    chall = orchestrator.enclave_attestation.issue_attestation_challenge(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        policy_id="nitro-prod-inference-v1",
        expected_channel_pubkey_sha256=chan_pubkey_sha,
        expected_workload_manifest_sha256=workload_sha,
    )
    now_ms = int(sim_clock[0] * 1000)

    # 1a. Debug-enabled quote, outdated TCB SVN=3, wrong PCR0, and MITM channel splice ALL fail closed!
    for expected_exc, bad_quote in (
        (
            EnclaveDebugModeForbiddenError,
            plat_prod.generate_hardware_quote(
                challenge_nonce=chall.challenge_nonce,
                pcr0_sha256=pcr0_good,
                pcr1_sha256=pcr1_good,
                pcr2_sha256=pcr2_good,
                mrsigner_sha256=mrsigner_good,
                ephemeral_channel_pubkey_sha256=chan_pubkey_sha,
                workload_manifest_sha256=workload_sha,
                quote_timestamp_ms=now_ms,
                debug_mode=True,
            ),
        ),
        (
            EnclaveTcbRollbackError,
            plat_old_svn.generate_hardware_quote(
                challenge_nonce=chall.challenge_nonce,
                pcr0_sha256=pcr0_good,
                pcr1_sha256=pcr1_good,
                pcr2_sha256=pcr2_good,
                mrsigner_sha256=mrsigner_good,
                ephemeral_channel_pubkey_sha256=chan_pubkey_sha,
                workload_manifest_sha256=workload_sha,
                quote_timestamp_ms=now_ms,
                debug_mode=False,
            ),
        ),
        (
            EnclaveMeasurementMismatchError,
            plat_prod.generate_hardware_quote(
                challenge_nonce=chall.challenge_nonce,
                pcr0_sha256=hashlib.sha256(b"tampered-backdoor-rootfs").hexdigest(),
                pcr1_sha256=pcr1_good,
                pcr2_sha256=pcr2_good,
                mrsigner_sha256=mrsigner_good,
                ephemeral_channel_pubkey_sha256=chan_pubkey_sha,
                workload_manifest_sha256=workload_sha,
                quote_timestamp_ms=now_ms,
                debug_mode=False,
            ),
        ),
        (
            EnclaveChannelBindingError,
            plat_prod.generate_hardware_quote(
                challenge_nonce=chall.challenge_nonce,
                pcr0_sha256=pcr0_good,
                pcr1_sha256=pcr1_good,
                pcr2_sha256=pcr2_good,
                mrsigner_sha256=mrsigner_good,
                ephemeral_channel_pubkey_sha256=hashlib.sha256(b"mitm-relay-attacker-key").hexdigest(),
                workload_manifest_sha256=workload_sha,
                quote_timestamp_ms=now_ms,
                debug_mode=False,
            ),
        ),
    ):
        try:
            orchestrator.enclave_attestation.verify_remote_enclave_quote(
                capability_token=admin_tok,
                expected_tenant_id=tenant_id,
                challenge_id=chall.challenge_id,
                raw_quote=bad_quote,
            )
            raise NorthStarV10GateError(f"Expected {expected_exc.__name__} on invalid remote enclave quote!")
        except expected_exc:
            pass

    good_quote = plat_prod.generate_hardware_quote(
        challenge_nonce=chall.challenge_nonce,
        pcr0_sha256=pcr0_good,
        pcr1_sha256=pcr1_good,
        pcr2_sha256=pcr2_good,
        mrsigner_sha256=mrsigner_good,
        ephemeral_channel_pubkey_sha256=chan_pubkey_sha,
        workload_manifest_sha256=workload_sha,
        quote_timestamp_ms=now_ms,
        debug_mode=False,
    )
    verified_enclave = orchestrator.enclave_attestation.verify_remote_enclave_quote(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        challenge_id=chall.challenge_id,
        raw_quote=good_quote,
    )

    orchestrator.register_governed_tool(
        GovernedToolRegistration(
            binding=RegisteredToolBinding(
                spec=ToolSpec(
                    name="tee_confidential_infer",
                    fields={"batch_id": FieldSpec(field_type="str", max_length=32, required=True)},
                ),
                required_scope="tool:tee_infer",
                max_cost_micros=250,
                handler=_tee_confidential_infer_handler,
            ),
            blast_radius_tier=BlastRadiusTier.READ_ONLY,
            shadow_spec=ShadowInvariantSpec(
                tool_name="tee_confidential_infer",
                required_output_keys=frozenset({"batch_id", "enclave_verified", "risk_score_bps", "tenant_id"}),
            ),
            description="Execute confidential model inference on an attested remote Nitro Enclave.",
            enclave_policy_id="nitro-prod-inference-v1",
        )
    )
    try:
        orchestrator.execute_governed_tool(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            session_id="sess-v10-tee-1",
            request_id="req-tee-no-proof",
            tool_name="tee_confidential_infer",
            arguments={"batch_id": "batch-9001"},
        )
        raise NorthStarV10GateError("Expected TEE-gated tool without enclave attestation proof to fail closed!")
    except RemoteEnclaveAttestationError:
        pass

    tee_outcome = orchestrator.execute_governed_tool(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        session_id="sess-v10-tee-1",
        request_id="req-tee-attested",
        tool_name="tee_confidential_infer",
        arguments={"batch_id": "batch-9001"},
        sealed_enclave_attestation_proof=verified_enclave.sealed_attestation_proof,
    )
    if tee_outcome.verified_enclave_attestation is None:
        raise NorthStarV10GateError("Expected verified_enclave_attestation on SovereignExecutionOutcome!")

    # =========================================================================
    # PILLAR 2: Lamport-Vector Causal Message Ordering & Equivocation Guard
    # =========================================================================
    c_planner = orchestrator.identity_broker.issue_credential(agent_id="v10-planner-1", role=SwarmRole.BUILDER)
    c_critic = orchestrator.identity_broker.issue_credential(
        agent_id="v10-critic-1", role=SwarmRole.INDEPENDENT_VERIFIER
    )
    c_exec = orchestrator.identity_broker.issue_credential(
        agent_id="v10-executor-1", role=SwarmRole.ADVERSARIAL_REDTEAM
    )

    c_manifest = orchestrator.causal_guard.open_causal_session(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        session_id="sess-v10-causal-1",
        participant_agents=("v10-planner-1", "v10-critic-1", "v10-executor-1"),
    )
    nonce_c = c_manifest.session_signing_nonce

    ev1 = sign_causal_event_envelope(
        sender_credential=c_planner,
        tenant_id=tenant_id,
        session_id="sess-v10-causal-1",
        event_id="ev-plan-1",
        event_kind="PROPOSE_PLAN",
        vector_clock={"v10-planner-1": 1, "v10-critic-1": 0, "v10-executor-1": 0},
        parent_event_hashes=(),
        payload={"step": "propose_settlement", "limit_usd": 5000},
        session_signing_nonce=nonce_c,
    )
    ev2 = sign_causal_event_envelope(
        sender_credential=c_critic,
        tenant_id=tenant_id,
        session_id="sess-v10-causal-1",
        event_id="ev-critic-2",
        event_kind="ADD_CONSTRAINT_WARNING",
        vector_clock={"v10-planner-1": 1, "v10-critic-1": 1, "v10-executor-1": 0},
        parent_event_hashes=(ev1.event_hash,),
        payload={"cap_reduced_usd": 1200, "warning": "cap_strictly_enforced"},
        session_signing_nonce=nonce_c,
    )
    ev3 = sign_causal_event_envelope(
        sender_credential=c_exec,
        tenant_id=tenant_id,
        session_id="sess-v10-causal-1",
        event_id="ev-exec-3",
        event_kind="COMMIT_SETTLEMENT",
        vector_clock={"v10-planner-1": 1, "v10-critic-1": 1, "v10-executor-1": 1},
        parent_event_hashes=(ev2.event_hash,),
        payload={"executed_usd": 1200},
        session_signing_nonce=nonce_c,
    )

    # Out-of-order network arrival: ev3 arrives first, then ev2, then ev1!
    out_3 = orchestrator.causal_guard.ingest_causal_event(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        session_id="sess-v10-causal-1",
        signed_event=ev3,
    )
    out_2 = orchestrator.causal_guard.ingest_causal_event(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        session_id="sess-v10-causal-1",
        signed_event=ev2,
    )
    if out_3.status != CausalDeliveryStatus.BUFFERED_HOLDBACK or out_2.status != CausalDeliveryStatus.BUFFERED_HOLDBACK:
        raise NorthStarV10GateError("Expected out-of-order causal events ev3 and ev2 to be held in holdback!")

    out_1 = orchestrator.causal_guard.ingest_causal_event(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        session_id="sess-v10-causal-1",
        signed_event=ev1,
    )
    delivered_ids = [r.event_id for r in out_1.delivered_records]
    if delivered_ids != ["ev-plan-1", "ev-critic-2", "ev-exec-3"]:
        raise NorthStarV10GateError(f"Expected topological causal drain ['ev-plan-1', 'ev-critic-2', 'ev-exec-3'], got {delivered_ids}!")

    orchestrator.causal_guard.verify_causal_delivery_proof(
        sealed_causal_proof=out_1.delivered_records[2].sealed_causal_proof,
        expected_tenant_id=tenant_id,
        expected_session_id="sess-v10-causal-1",
        expected_event_id="ev-exec-3",
        expected_event_hash=ev3.event_hash,
        consume_once=True,
    )

    # Phantom-parent wormhole & Byzantine sender equivocation MUST fail closed & slash sender!
    bad_wormhole = sign_causal_event_envelope(
        sender_credential=c_planner,
        tenant_id=tenant_id,
        session_id="sess-v10-causal-1",
        event_id="ev-wormhole-bad",
        event_kind="PHANTOM_PARENT",
        vector_clock={"v10-planner-1": 2, "v10-critic-1": 1, "v10-executor-1": 1},
        parent_event_hashes=("f" * 64,),
        payload={"note": "phantom"},
        session_signing_nonce=nonce_c,
    )
    try:
        orchestrator.causal_guard.ingest_causal_event(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            session_id="sess-v10-causal-1",
            signed_event=bad_wormhole,
        )
        raise NorthStarV10GateError("Expected phantom parent_event_hash wormhole to fail closed!")
    except CausalWormholeOrOmissionError:
        pass

    equiv_a = sign_causal_event_envelope(
        sender_credential=c_exec,
        tenant_id=tenant_id,
        session_id="sess-v10-causal-1",
        event_id="ev-fork-a",
        event_kind="FORK_A",
        vector_clock={"v10-planner-1": 1, "v10-critic-1": 1, "v10-executor-1": 2},
        parent_event_hashes=(ev3.event_hash,),
        payload={"branch": "honest_view"},
        session_signing_nonce=nonce_c,
    )
    equiv_b = sign_causal_event_envelope(
        sender_credential=c_exec,
        tenant_id=tenant_id,
        session_id="sess-v10-causal-1",
        event_id="ev-fork-b",
        event_kind="FORK_B",
        vector_clock={"v10-planner-1": 1, "v10-critic-1": 1, "v10-executor-1": 2},
        parent_event_hashes=(ev3.event_hash,),
        payload={"branch": "split_brain_lie"},
        session_signing_nonce=nonce_c,
    )
    orchestrator.causal_guard.ingest_causal_event(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        session_id="sess-v10-causal-1",
        signed_event=equiv_a,
    )
    try:
        orchestrator.causal_guard.ingest_causal_event(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            session_id="sess-v10-causal-1",
            signed_event=equiv_b,
        )
        raise NorthStarV10GateError("Expected Byzantine sender equivocation at seq=2 to slash & fail closed!")
    except CausalEquivocationError:
        pass
    if not orchestrator.identity_broker.is_agent_revoked("v10-executor-1"):
        raise NorthStarV10GateError("Expected equivocating agent 'v10-executor-1' to be revoked!")

    # =========================================================================
    # PILLAR 3: Cryptographic Output Provenance Watermarking & Ouroboros Guard
    # =========================================================================
    briefing_prose = (
        "Sovereign liquidity reserves across regional clearing vaults rose by fourteen percent during Q4.\n"
        "Automated circuit breakers contained three anomalous cross-margin settlement spikes within twelve milliseconds.\n"
        "Zero unattested remote enclave workloads were admitted across the production cluster perimeter.\n"
        "Quarterly cryptographic key rotation completed across all active custodian shards with zero downtime.\n"
        "Downstream settlement finality remained strictly bounded below the thirty second recovery SLA."
    )
    issued_copies: dict[str, str] = {}
    for partner in ("partner-alpha", "partner-beta", "partner-gamma"):
        rel = orchestrator.watermark_guard.issue_watermarked_artifact(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            artifact_id="q4-treasury-briefing-2026",
            recipient_id=partner,
            plaintext_content=briefing_prose,
        )
        issued_copies[partner] = rel.watermarked_text

    # 3a. Ouroboros self-ingestion loop defense blocks BOTH tagged AND completely tag-stripped prose!
    stripped_prose = (
        "Automated circuit breakers contained three anomalous cross-margin settlement spikes within twelve milliseconds. "
        "Zero unattested remote enclave workloads were admitted across the production cluster perimeter."
    )
    try:
        orchestrator.watermark_guard.guard_against_self_ingestion(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            candidate_external_text=stripped_prose,
            source_label="scraped-web-feed",
        )
        raise NorthStarV10GateError("Expected Ouroboros self-ingestion guard to block tag-stripped swarm prose!")
    except OuroborosSelfIngestionError:
        pass

    # 3b. Partial header-stripped 3-sentence leak from `partner-beta` is uniquely attributed + ledger-verified!
    beta_lines = issued_copies["partner-beta"].splitlines()
    leaked_partial = "\n".join([beta_lines[4], beta_lines[2], beta_lines[5]])  # Banner stripped & reordered!
    verdict = orchestrator.watermark_guard.attribute_leaked_excerpt(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        leaked_excerpt_text=leaked_partial,
    )
    if verdict.attributed_recipient_id != "partner-beta" or verdict.matched_segment_count != 3:
        raise NorthStarV10GateError(f"Expected leak attribution to 'partner-beta' (3 segments), got {verdict}!")

    orchestrator.watermark_guard.verify_watermark_attribution_proof(
        sealed_attribution_proof=verdict.sealed_attribution_proof,
        expected_tenant_id=tenant_id,
        expected_artifact_id="q4-treasury-briefing-2026",
        expected_recipient_id="partner-beta",
        consume_once=True,
    )
    try:
        orchestrator.watermark_guard.verify_watermark_attribution_proof(
            sealed_attribution_proof=verdict.sealed_attribution_proof,
            expected_tenant_id=tenant_id,
            expected_artifact_id="q4-treasury-briefing-2026",
            expected_recipient_id="partner-beta",
            consume_once=True,
        )
        raise NorthStarV10GateError("Expected single-use replay block on consumed watermark attribution proof!")
    except WatermarkProofError:
        pass

    entries = orchestrator.audit.snapshot()
    orchestrator.audit.verify_integrity(entries, expected_count=len(entries))

    return {
        "attributed_leaker": verdict.attributed_recipient_id,
        "audit_entries_verified": len(entries),
        "causal_delivered_order": delivered_ids,
        "enclave_platform": verified_enclave.platform_id,
        "enclave_tcb_svn": verified_enclave.tcb_svn,
        "slashed_equivocator": "v10-executor-1",
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="North Star 10.0 Verification Gate CLI")
    parser.add_argument("--self-test", action="store_true", help="Run deterministic North Star 10.0 gate ceremony")
    parser.add_argument("--repo", type=Path, default=REPO_ROOT, help="Repository root to verify")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if not args.self_test:
        parser.error("Pass --self-test to execute the deterministic North Star 10.0 gate ceremony.")

    try:
        summary = run_north_star_v10_self_test(template_root=args.repo)
    except Exception as exc:
        print(f"[NORTH-STAR-V10-GATE: FAIL] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    print(
        "[NORTH-STAR-V10-GATE: PASS] "
        f"enclave={summary['enclave_platform']}(svn={summary['enclave_tcb_svn']}) "
        f"causal_order={summary['causal_delivered_order']}(slashed={summary['slashed_equivocator']}) "
        f"attributed_leaker={summary['attributed_leaker']} "
        f"audit_entries={summary['audit_entries_verified']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
