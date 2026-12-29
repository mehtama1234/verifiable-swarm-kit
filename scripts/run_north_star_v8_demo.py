#!/usr/bin/env python3
"""End-to-End North Star 8.0 Verification Gate CLI.

Proves all three pillars of North Star 8.0 (Cryptographic Citation & Zero-Hallucination
Span-Merkle Lineage Verifier, Byzantine-Resilient Anti-Precomputation Dead-Man Watchdog &
Fencing-Ratcheted Orphan Takeover, and Algebraic Full-Transitive Schema Evolution & Payload
Projection Gate) in a single deterministic, zero-dependency ceremony:
0. Pre-Ceremony Governance Enforcement: validates `template_root` and its
   `PROOF_BUNDLE.json` against symlinks and runs all 4 static/drift gates.
1. Cryptographic Citation & Zero-Hallucination Grounding (`CryptographicCitationLineageVerifier`):
   - Registers an `AUTHORITATIVE_PRIMARY` treasury audit corpus document and an
     `UNTRUSTED_RETRIEVAL` external web snippet, verifying stateless RFC 6962 chunk
     inclusion proofs (`verify_evidence_chunk_inclusion_proof`).
   - Proves a `CRITICAL_DECISION` claim grounded in exact character-offset SHA-256 spans
     with exact numeric/fact entailment succeeds and mints a single-use
     `provenance:citation-grounding-v1` proof.
   - Proves numeric hallucination (`250,000 -> 950,000`), untrusted-source laundering on a
     `CRITICAL_DECISION` claim, and post-revocation document citation all fail closed!
2. Anti-Precomputation Dead-Man Watchdog & Fencing-Ratcheted Failover (`CryptographicDeadManWatchdog`):
   - Starts a watched long-running mission (`mission-reconcile-01`), delivers a challenge-bound
     HKDF `asig1` heartbeat advancing the mission checkpoint, and proves premature takeover
     while healthy fails closed (`MissionStillHealthyError`).
   - Simulates primary worker stall past `heartbeat_timeout_ms`, proves self-takeover is
     blocked by Separation of Duties, elects a distinct backup worker (`v8-backup-worker-2`),
     verifies the tenant's distributed fencing epoch ratcheted strictly upward (defeating
     stalled zombie writes!), verifies single-use `resilience:deadman-takeover-v1` proof,
     and proves an expired constitutional dead-man switch auto-isolates its tenant!
3. Algebraic Full-Transitive Schema Evolution & Shamir Major Cutover (`VerifiableSchemaEvolutionRegistry`):
   - Pins `settlement.event` `1.0.0` (`FULL_TRANSITIVE`, open-projection reader) and evolves
     cleanly to `1.1.0` (adding optional defaulted `region="US-EAST"`), proving bidirectional
     `1.0.0 <-> 1.1.0` payload validation, default hydration, and unknown-field projection.
   - Proves a breaking field removal/type mutation without major bump + Shamir quorum fails
     closed (`SchemaIncompatibilityError`), and succeeds at `2.0.0` once authorized by a
     `(2, 3)` Shamir break-glass quorum + verifies single-use `schema:compatibility-proof-v1`!
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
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
from src.guards.wallet_shield import KillSwitchTrippedError
from src.resilience.liveness_deadman_watchdog import (
    DeadManTakeoverProofError,
    MissionStillHealthyError,
    MissionTakeoverConflictError,
    sign_mission_heartbeat_attestation,
    sign_orphan_takeover_attestation,
)
from src.runtime.sovereign_swarm_orchestrator import SovereignSwarmOrchestrator
from src.runtime.swarm_consensus import SwarmRole
from src.runtime.verifiable_schema_registry import (
    SCHEMA_BREAKING_MAJOR_OVERRIDE_ACTION,
    ContractSchemaSpec,
    SchemaCompatibilityMode,
    SchemaCompatibilityProofError,
    SchemaFieldContract,
    SchemaIncompatibilityError,
)
from src.security.provenance_citation_verifier import (
    CitationDocumentRevokedOrExpiredError,
    CitationGroundingProofError,
    CitationHallucinationDetectedError,
    CitationTrustFloorError,
    ClaimStakesLevel,
    EvidenceTrustTier,
    SynthesizedClaimAssertion,
    build_citation_span_anchor,
    verify_evidence_chunk_inclusion_proof,
)


class NorthStarV8GateError(RuntimeError):
    """Raised when any assertion or gate in the North Star 8.0 ceremony fails."""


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
            raise NorthStarV8GateError(f"Refusing {label} traversing symlink: {candidate}")
    return cur


def _enforce_all_four_repo_gates(repo_root: Path) -> tuple[Path, Path]:
    safe_root = _check_no_symlink_ancestors(repo_root, "template_root").resolve()
    if not safe_root.is_dir():
        raise NorthStarV8GateError(f"template_root is not an existing directory: {safe_root}")

    bundle_candidate = _check_no_symlink_ancestors(safe_root / "PROOF_BUNDLE.json", "PROOF_BUNDLE.json")
    try:
        b_st = os.lstat(bundle_candidate)
    except FileNotFoundError as exc:
        raise NorthStarV8GateError(f"template_root missing PROOF_BUNDLE.json: {safe_root}") from exc
    if stat.S_ISLNK(b_st.st_mode) or not stat.S_ISREG(b_st.st_mode):
        raise NorthStarV8GateError("PROOF_BUNDLE.json must be a regular non-symlinked file.")
    safe_bundle = bundle_candidate.resolve()

    targets = [safe_root / d for d in ("src", "scripts", "tests") if (safe_root / d).exists()]
    if not targets:
        raise NorthStarV8GateError(f"No governed directories found in {safe_root}")

    ast_v = scan_paths(targets)
    if ast_v:
        raise NorthStarV8GateError(f"AST policy_gate failed: {ast_v[0]}")
    sc_v = scan_supply_chain(safe_root)
    if sc_v:
        raise NorthStarV8GateError(f"supply_chain_gate failed: {sc_v[0]}")
    pb_v = validate_proof_bundle(safe_bundle, safe_root)
    if pb_v:
        raise NorthStarV8GateError(f"proof_bundle_gate failed: {pb_v[0]}")
    drift_v = detect_untracked_module_drift(safe_root, safe_bundle)
    if drift_v:
        raise NorthStarV8GateError(f"Untracked module drift detected: {drift_v[0]}")
    return safe_root, safe_bundle


def run_north_star_v8_self_test(*, template_root: Path = REPO_ROOT) -> dict[str, object]:
    """Run deterministic North Star 8.0 end-to-end verification ceremony."""
    _, safe_bundle = _enforce_all_four_repo_gates(template_root)
    bundle_sha = hashlib.sha256(safe_bundle.read_bytes()).hexdigest()

    sim_clock = [1_920_000_000.0]

    def clock() -> float:
        return sim_clock[0]

    orchestrator = SovereignSwarmOrchestrator(
        local_federation_domain="sovereign-v8.swarm.example",
        local_proof_bundle_sha256=bundle_sha,
        local_invariant_count=22,
        local_redteam_suite_count=18,
        policy_secret=secrets.token_bytes(32),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(32),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        threshold_custody_secret_512=secrets.token_bytes(64),
        dns_resolver=lambda host, port: ("93.184.216.34",),
        clock=clock,
    )
    orchestrator.containment._config = replace(
        orchestrator.containment._config,
        tenant_anomaly_threshold=30,
    )
    orchestrator.register_runtime_secret("v8_sovereign_twenty_three_engine_secret_994411")

    tenant_id = "tenant-sovereign-v8"
    tok = orchestrator.policy.mint_scoped_token(
        token_id="tok-v8-operator",
        subject="v8-operator",
        tenant_id=tenant_id,
        scopes={
            "citation:ingest",
            "citation:verify",
            "citation:revoke",
            "watchdog:start",
            "watchdog:heartbeat",
            "watchdog:takeover",
            "watchdog:deadman",
            "lease:acquire",
            "schema:register",
            "schema:validate",
            "custody:split",
            "custody:reconstruct",
        },
        ttl_seconds=600,
    )

    # =========================================================================
    # PILLAR 1: Cryptographic Citation, Span-Merkle Grounding & Anti-Hallucination
    # =========================================================================
    c0 = "Treasury Audit Q4: Verified reserve balance is 250,000 USD across 3 cold vaults."
    c1 = "Settlement Covenant: Maximum single wire batch is 50,000 USD under dual custody."
    primary_doc = orchestrator.citation_verifier.register_evidence_document(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        doc_id="doc-treasury-q4",
        source_uri="https://vault.swarm.example/audits/q4-2026",
        trust_tier=EvidenceTrustTier.AUTHORITATIVE_PRIMARY,
        chunks=(c0, c1),
    )
    verify_evidence_chunk_inclusion_proof(
        primary_doc.chunks[0].inclusion_proof,
        expected_tenant_id=tenant_id,
        expected_doc_id="doc-treasury-q4",
        expected_chunk_index=0,
        expected_chunk_text=c0,
        expected_merkle_root_sha256=primary_doc.chunks_merkle_root_sha256,
    )
    untrusted_doc = orchestrator.citation_verifier.register_evidence_document(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        doc_id="doc-web-rumor",
        source_uri="https://forum.swarm.example/posts/rumor",
        trust_tier=EvidenceTrustTier.UNTRUSTED_RETRIEVAL,
        chunks=("Unverified forum rumor claims reserve balance is 250,000 USD.",),
    )

    span_0 = build_citation_span_anchor(doc=primary_doc, chunk_index=0, start_char=19, end_char=len(c0))
    span_1 = build_citation_span_anchor(doc=primary_doc, chunk_index=1, start_char=21, end_char=len(c1))

    grounding_rep = orchestrator.citation_verifier.verify_synthesized_claims(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        report_id="rep-q4-verified",
        claims_batch=(
            SynthesizedClaimAssertion(
                claim_id="claim-reserves",
                claim_text="Confirmed reserve balance of 250,000 USD across 3 cold vaults with 50,000 USD batch cap.",
                stakes_level=ClaimStakesLevel.CRITICAL_DECISION,
                citations=(span_0, span_1),
                required_facts=("250,000 USD", "3 cold vaults", "50,000 USD"),
            ),
        ),
    )
    orchestrator.citation_verifier.verify_grounding_proof(
        sealed_grounding_proof=grounding_rep.sealed_grounding_proof,
        expected_tenant_id=tenant_id,
        expected_report_id="rep-q4-verified",
        expected_claims_digest_sha256=grounding_rep.claims_digest_sha256,
        consume_once=True,
    )
    try:
        orchestrator.citation_verifier.verify_grounding_proof(
            sealed_grounding_proof=grounding_rep.sealed_grounding_proof,
            expected_tenant_id=tenant_id,
            expected_report_id="rep-q4-verified",
            consume_once=True,
        )
        raise NorthStarV8GateError("Expected replay rejection on consumed grounding proof!")
    except CitationGroundingProofError:
        pass

    # 1a. Numeric hallucination (250,000 -> 950,000) MUST fail closed!
    try:
        orchestrator.citation_verifier.verify_synthesized_claims(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            report_id="rep-hallucinated-num",
            claims_batch=(
                SynthesizedClaimAssertion(
                    claim_id="claim-fake-num",
                    claim_text="Verified reserve balance is 950,000 USD across 3 cold vaults.",
                    stakes_level=ClaimStakesLevel.CRITICAL_DECISION,
                    citations=(span_0,),
                ),
            ),
        )
        raise NorthStarV8GateError("Expected CitationHallucinationDetectedError on hallucinated number 950,000!")
    except CitationHallucinationDetectedError:
        pass

    # 1b. Untrusted retrieval source attempting to ground a CRITICAL_DECISION claim MUST fail closed!
    rumor_span = build_citation_span_anchor(
        doc=untrusted_doc,
        chunk_index=0,
        start_char=0,
        end_char=len(untrusted_doc.chunks[0].text),
    )
    try:
        orchestrator.citation_verifier.verify_synthesized_claims(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            report_id="rep-untrusted-launder",
            claims_batch=(
                SynthesizedClaimAssertion(
                    claim_id="claim-laundered",
                    claim_text="Reserve balance is 250,000 USD.",
                    stakes_level=ClaimStakesLevel.CRITICAL_DECISION,
                    citations=(rumor_span,),
                ),
            ),
        )
        raise NorthStarV8GateError("Expected CitationTrustFloorError when CRITICAL_DECISION cites UNTRUSTED_RETRIEVAL!")
    except CitationTrustFloorError:
        pass

    # 1c. Revoking an evidence document blocks subsequent citations!
    orchestrator.citation_verifier.revoke_evidence_document(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        doc_id="doc-web-rumor",
    )
    try:
        orchestrator.citation_verifier.verify_synthesized_claims(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            report_id="rep-revoked-doc",
            claims_batch=(
                SynthesizedClaimAssertion(
                    claim_id="claim-revoked",
                    claim_text="Reserve balance is 250,000 USD.",
                    stakes_level=ClaimStakesLevel.INFORMATIONAL,
                    citations=(rumor_span,),
                ),
            ),
        )
        raise NorthStarV8GateError("Expected CitationDocumentRevokedOrExpiredError on revoked document!")
    except CitationDocumentRevokedOrExpiredError:
        pass

    # =========================================================================
    # PILLAR 2: Anti-Precomputation Dead-Man Watchdog & Fencing-Ratcheted Takeover
    # =========================================================================
    worker_1 = orchestrator.identity_broker.issue_credential(agent_id="v8-primary-worker-1", role=SwarmRole.BUILDER)
    worker_2 = orchestrator.identity_broker.issue_credential(agent_id="v8-backup-worker-2", role=SwarmRole.BUILDER)
    tok_backup = orchestrator.policy.mint_scoped_token(
        token_id="tok-v8-backup",
        subject="v8-backup-runner",
        tenant_id=tenant_id,
        scopes={"watchdog:takeover", "watchdog:heartbeat", "lease:acquire"},
        ttl_seconds=600,
    )

    base_lease = orchestrator.lease_coordinator.acquire_lease(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        resource_key="mission-state-lock",
        ttl_seconds=120,
    )
    orchestrator.lease_coordinator.release_lease(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        sealed_grant=base_lease.sealed_grant,
    )

    cp_0 = hashlib.sha256(b"checkpoint-0").hexdigest()
    cp_1 = hashlib.sha256(b"checkpoint-1").hexdigest()
    mission = orchestrator.liveness_watchdog.start_watched_mission(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        mission_id="mission-reconcile-01",
        mission_tag="overnight_ledger_sweep",
        owner_agent_id="v8-primary-worker-1",
        initial_checkpoint_sha256=cp_0,
        heartbeat_timeout_ms=5_000,
        max_mission_duration_ms=60_000,
    )
    sim_clock[0] += 2.0
    hb1_sig = sign_mission_heartbeat_attestation(
        credential=worker_1,
        mission_id=mission.mission_id,
        heartbeat_seq=1,
        challenge_nonce=mission.next_challenge_nonce,
        checkpoint_sha256=cp_1,
        mission_context_sha256=mission.mission_context_sha256,
    )
    mission_after_hb1 = orchestrator.liveness_watchdog.record_authenticated_heartbeat(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        mission_id=mission.mission_id,
        checkpoint_sha256=cp_1,
        signed_heartbeat_attestation=hb1_sig,
    )
    if mission_after_hb1.heartbeat_seq != 1 or mission_after_hb1.next_challenge_nonce == mission.next_challenge_nonce:
        raise NorthStarV8GateError("Expected heartbeat seq=1 to advance and rotate challenge_nonce!")

    # Premature takeover while healthy MUST fail closed!
    try:
        orchestrator.liveness_watchdog.prepare_orphan_takeover_challenge(
            capability_token=tok_backup,
            expected_tenant_id=tenant_id,
            mission_id=mission.mission_id,
        )
        raise NorthStarV8GateError("Expected MissionStillHealthyError on premature takeover attempt!")
    except MissionStillHealthyError:
        pass

    # Primary worker hangs past heartbeat_timeout_ms (6s > 5s) -> self-takeover blocked; backup_worker_2 wins & ratchets fence!
    sim_clock[0] += 6.0
    self_ticket = orchestrator.liveness_watchdog.prepare_orphan_takeover_challenge(
        capability_token=tok_backup,
        expected_tenant_id=tenant_id,
        mission_id=mission.mission_id,
    )
    try:
        orchestrator.liveness_watchdog.claim_orphaned_mission(
            capability_token=tok_backup,
            expected_tenant_id=tenant_id,
            mission_id=mission.mission_id,
            challenge_ticket=self_ticket,
            signed_takeover_attestation=sign_orphan_takeover_attestation(
                credential=worker_1,
                mission_id=mission.mission_id,
                target_takeover_epoch=self_ticket.target_takeover_epoch,
                challenge_nonce=self_ticket.challenge_nonce,
                last_checkpoint_sha256=self_ticket.last_checkpoint_sha256,
                mission_context_sha256=self_ticket.mission_context_sha256,
            ),
        )
        raise NorthStarV8GateError("Expected MissionTakeoverConflictError on stalled worker self-takeover!")
    except MissionTakeoverConflictError:
        pass

    tk_ticket = orchestrator.liveness_watchdog.prepare_orphan_takeover_challenge(
        capability_token=tok_backup,
        expected_tenant_id=tenant_id,
        mission_id=mission.mission_id,
    )
    takeover = orchestrator.liveness_watchdog.claim_orphaned_mission(
        capability_token=tok_backup,
        expected_tenant_id=tenant_id,
        mission_id=mission.mission_id,
        challenge_ticket=tk_ticket,
        signed_takeover_attestation=sign_orphan_takeover_attestation(
            credential=worker_2,
            mission_id=mission.mission_id,
            target_takeover_epoch=tk_ticket.target_takeover_epoch,
            challenge_nonce=tk_ticket.challenge_nonce,
            last_checkpoint_sha256=tk_ticket.last_checkpoint_sha256,
            mission_context_sha256=tk_ticket.mission_context_sha256,
        ),
    )
    if takeover.ratcheted_fencing_epoch <= base_lease.fencing_epoch:
        raise NorthStarV8GateError("Expected takeover to ratchet distributed fencing epoch strictly upward!")

    post_takeover_lease = orchestrator.lease_coordinator.acquire_lease(
        capability_token=tok_backup,
        expected_tenant_id=tenant_id,
        resource_key="mission-state-lock",
        ttl_seconds=120,
    )
    if post_takeover_lease.fencing_epoch <= takeover.ratcheted_fencing_epoch:
        raise NorthStarV8GateError("Expected lease coordinator floor to exceed takeover ratcheted_fencing_epoch!")

    orchestrator.liveness_watchdog.verify_takeover_proof(
        sealed_takeover_proof=takeover.sealed_takeover_proof,
        expected_tenant_id=tenant_id,
        expected_mission_id=mission.mission_id,
        expected_new_owner_agent_id="v8-backup-worker-2",
        consume_once=True,
    )
    try:
        orchestrator.liveness_watchdog.verify_takeover_proof(
            sealed_takeover_proof=takeover.sealed_takeover_proof,
            expected_tenant_id=tenant_id,
            expected_mission_id=mission.mission_id,
            consume_once=True,
        )
        raise NorthStarV8GateError("Expected replay rejection on consumed takeover proof!")
    except DeadManTakeoverProofError:
        pass

    # Constitutional Dead-Man Switch on an isolated tenant trips ONLY that tenant's kill-switch!
    dm_tenant = "tenant-deadman-iso"
    dm_tok = orchestrator.policy.mint_scoped_token(
        token_id="tok-dm-iso",
        subject="dm-supervisor",
        tenant_id=dm_tenant,
        scopes={"watchdog:deadman"},
        ttl_seconds=600,
    )
    orchestrator.liveness_watchdog.arm_deadman_switch(
        capability_token=dm_tok,
        expected_tenant_id=dm_tenant,
        switch_id="sw-supervisor-pulse",
        window_ms=3_000,
    )
    sim_clock[0] += 4.0
    tripped = orchestrator.liveness_watchdog.evaluate_deadman_switches(dm_tenant)
    if tripped != ("sw-supervisor-pulse",) or not orchestrator.shield.is_kill_switch_active(dm_tenant):
        raise NorthStarV8GateError("Expected expired dead-man switch to isolate dm_tenant!")
    if orchestrator.shield.is_kill_switch_active(tenant_id):
        raise NorthStarV8GateError("Dead-man switch bled kill-switch across tenants!")
    try:
        orchestrator.liveness_watchdog.refresh_deadman_pulse(
            capability_token=dm_tok,
            expected_tenant_id=dm_tenant,
            switch_id="sw-supervisor-pulse",
        )
        raise NorthStarV8GateError("Expected KillSwitchTrippedError on expired dead-man tenant!")
    except KillSwitchTrippedError:
        pass

    # =========================================================================
    # PILLAR 3: Algebraic Full-Transitive Schema Evolution & Shamir Major Cutover
    # =========================================================================
    schema_v1 = ContractSchemaSpec(
        subject_name="settlement.event",
        allow_additional_fields=True,
        fields={
            "amount_cents": SchemaFieldContract(name="amount_cents", field_type="int", min_value=1, max_value=1_000_000),
            "currency": SchemaFieldContract(
                name="currency",
                field_type="str",
                max_length=8,
                allowed_values=frozenset({"USD", "EUR"}),
            ),
        },
    )
    reg_s1 = orchestrator.schema_registry.register_schema_version(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        schema_spec=schema_v1,
        semver="1.0.0",
        compatibility_mode=SchemaCompatibilityMode.FULL_TRANSITIVE,
    )

    schema_v11 = ContractSchemaSpec(
        subject_name="settlement.event",
        allow_additional_fields=True,
        fields={
            "amount_cents": SchemaFieldContract(name="amount_cents", field_type="int", min_value=1, max_value=1_000_000),
            "currency": SchemaFieldContract(
                name="currency",
                field_type="str",
                max_length=8,
                allowed_values=frozenset({"USD", "EUR"}),
            ),
            "region": SchemaFieldContract(
                name="region",
                field_type="str",
                required=False,
                default_value="US-EAST",
                max_length=16,
            ),
        },
    )
    reg_s11 = orchestrator.schema_registry.register_schema_version(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        schema_spec=schema_v11,
        semver="1.1.0",
        compatibility_mode=SchemaCompatibilityMode.FULL_TRANSITIVE,
    )

    # Bidirectional payload projection: v1.1 reader hydrates v1.0 payload default; v1.0 reader strips v1.1 unknown field!
    hydrated_by_v11 = orchestrator.schema_registry.validate_and_project_payload(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        subject_name="settlement.event",
        reader_semver="1.1.0",
        raw_payload={"amount_cents": 2_500, "currency": "USD"},
    )
    projected_by_v1 = orchestrator.schema_registry.validate_and_project_payload(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        subject_name="settlement.event",
        reader_semver="1.0.0",
        raw_payload={"amount_cents": 2_500, "currency": "USD", "region": "EU-WEST"},
    )
    if hydrated_by_v11["region"] != "US-EAST" or "region" in projected_by_v1:
        raise NorthStarV8GateError("Expected deterministic default hydration on 1.1.0 and closed projection on 1.0.0!")

    # Breaking schema (dropping `currency` & adding required `asset_code` without default) blocked without Shamir major override!
    schema_v2_breaking = ContractSchemaSpec(
        subject_name="settlement.event",
        allow_additional_fields=False,
        fields={
            "amount_cents": SchemaFieldContract(name="amount_cents", field_type="int", min_value=1, max_value=10_000_000),
            "asset_code": SchemaFieldContract(name="asset_code", field_type="str", max_length=16, required=True),
        },
    )
    try:
        orchestrator.schema_registry.register_schema_version(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            schema_spec=schema_v2_breaking,
            semver="2.0.0",
            compatibility_mode=SchemaCompatibilityMode.FULL_TRANSITIVE,
        )
        raise NorthStarV8GateError("Expected breaking 2.0.0 schema without Shamir receipt to fail closed!")
    except SchemaIncompatibilityError:
        pass

    custs = ("v8-cust-1", "v8-cust-2", "v8-cust-3")
    for cid in custs:
        orchestrator.threshold_custody.register_custodian(cid)
    manifest, shares = orchestrator.threshold_custody.create_threshold_split(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        split_id="v8-schema-major-split",
        custodian_ids=custs,
        threshold_k=2,
    )
    bg_schema = orchestrator.threshold_custody.reconstruct_and_authorize_break_glass(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        sealed_manifest=manifest.sealed_manifest,
        submitted_shares=(shares[0], shares[2]),
        action_name=SCHEMA_BREAKING_MAJOR_OVERRIDE_ACTION,
        action_payload={
            "compatibility_mode": SchemaCompatibilityMode.FULL_TRANSITIVE.value,
            "new_schema_sha256": schema_v2_breaking.canonical_sha256(),
            "new_semver": "2.0.0",
            "previous_semver": reg_s11.semver,
            "subject_name": "settlement.event",
            "tenant_id": tenant_id,
        },
    )
    reg_s2 = orchestrator.schema_registry.register_schema_version(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        schema_spec=schema_v2_breaking,
        semver="2.0.0",
        compatibility_mode=SchemaCompatibilityMode.FULL_TRANSITIVE,
        sealed_break_glass_receipt=bg_schema.sealed_break_glass_receipt,
        min_threshold_k=2,
    )
    if not reg_s2.used_break_glass_override or reg_s2.generation != 3 or reg_s1.generation != 1:
        raise NorthStarV8GateError("Expected 2.0.0 breaking schema registration to record Shamir break-glass override!")

    orchestrator.schema_registry.verify_compatibility_proof(
        sealed_compatibility_proof=reg_s2.sealed_compatibility_proof,
        expected_tenant_id=tenant_id,
        expected_subject_name="settlement.event",
        expected_semver="2.0.0",
        expected_schema_sha256=reg_s2.schema_sha256,
        consume_once=True,
    )
    try:
        orchestrator.schema_registry.verify_compatibility_proof(
            sealed_compatibility_proof=reg_s2.sealed_compatibility_proof,
            expected_tenant_id=tenant_id,
            expected_subject_name="settlement.event",
            consume_once=True,
        )
        raise NorthStarV8GateError("Expected replay rejection on consumed schema compatibility proof!")
    except SchemaCompatibilityProofError:
        pass

    entries = orchestrator.audit.snapshot()
    orchestrator.audit.verify_integrity(entries, expected_count=len(entries))

    return {
        "audit_entries_verified": len(entries),
        "citation_claims_digest": grounding_rep.claims_digest_sha256,
        "ratcheted_fencing_epoch": takeover.ratcheted_fencing_epoch,
        "schema_generations_registered": reg_s2.generation,
        "takeover_new_owner": takeover.new_owner_agent_id,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="North Star 8.0 Verification Gate CLI")
    parser.add_argument("--self-test", action="store_true", help="Run deterministic North Star 8.0 gate ceremony")
    parser.add_argument("--repo", type=Path, default=REPO_ROOT, help="Repository root to verify")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if not args.self_test:
        parser.error("Pass --self-test to execute the deterministic North Star 8.0 gate ceremony.")

    try:
        summary = run_north_star_v8_self_test(template_root=args.repo)
    except Exception as exc:
        print(f"[NORTH-STAR-V8-GATE: FAIL] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    print(
        "[NORTH-STAR-V8-GATE: PASS] "
        f"citation_digest={str(summary['citation_claims_digest'])[:16]}... "
        f"takeover_owner={summary['takeover_new_owner']} "
        f"fencing_ratchet={summary['ratcheted_fencing_epoch']} "
        f"schema_gens={summary['schema_generations_registered']} "
        f"audit_entries={summary['audit_entries_verified']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
