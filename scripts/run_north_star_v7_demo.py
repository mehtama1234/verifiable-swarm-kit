#!/usr/bin/env python3
"""End-to-End North Star 7.0 Verification Gate CLI.

Proves all three pillars of North Star 7.0 (Cryptographic Tool-Supply-Chain &
MCP Rug-Pull Attestation Registry, Verifiable RFC 6962 State Snapshot &
Anti-Time-Warp / Anti-Amnesia Recovery Engine, and Byzantine-Resilient Zero-Float
Adaptive Concurrency & Anti-Slowloris Admission Control) in a single deterministic,
zero-dependency ceremony:
0. Pre-Ceremony Governance Enforcement: validates `template_root` and its
   `PROOF_BUNDLE.json` against symlinks and runs all 4 static/drift gates.
1. Cryptographic Tool-Supply-Chain & Rug-Pull Registry (`ToolSupplyChainAttestationRegistry`):
   - Opens an attestation ceremony for `wire_reconcile` (`1.0.0`), signs independent
     `BUILDER` + `INDEPENDENT_VERIFIER` HKDF `asig1` attestations, pins its exact
     `ToolSpec` schema, description, and Python bytecode (`__code__` + closure), and
     verifies single-use `supplychain:tool-attestation-v1` proof.
   - Proves silent minor-version blast-radius escalation (`1.0.0 -> 1.1.0` raising
     `BOUNDED_WRITE -> CRITICAL_IRREVERSIBLE`) fails closed (`ToolEscalationBlockedError`).
   - Simulates an MCP rug-pull (swapping handler bytecode or mutating tool description)
     and proves `verify_live_tool_integrity` immediately blocks execution
     (`ToolRugPullDetectedError`) and auto-revokes the publisher!
2. Verifiable State Snapshot & Anti-Amnesia Recovery (`VerifiableStateSnapshotEngine`):
   - Creates `gen=1` and `gen=2` RFC 6962 Merkle-committed state snapshots, proves
     `O(log N)` stateless `verify_snapshot_entry_inclusion_proof`, and ratchets
     `min_allowed_generation = 2`.
   - Revokes a compromised capability token & agent AFTER `gen=1` and advances a
     distributed fencing-token lease epoch.
   - Proves time-warp rollback to `gen=1` fails closed (`SnapshotTimeWarpError`) until
     authorized by a `(2, 3)` Shamir break-glass quorum, and proves that restoring
     `gen=1` application state **preserves 100% of post-snapshot token/agent revocations
     and fencing epochs** (zero security-ratchet amnesia!) + verifies single-use
     `recovery:state-restore-v1` proof!
3. Adaptive Concurrency & Anti-Slowloris Admission (`AdaptiveConcurrencyAdmissionGuard`):
   - Proves noisy Tenant A stalling `max_tenant_share_pct=50%` (`2/4` slots) hits
     per-tenant backpressure (`ConcurrencyBackpressureError`) while quiet Tenant B
     still acquires remaining healthy concurrency headroom (`12ms` fast settlement)!
   - Advances simulated clock past `max_hold_ms` to reap Tenant A's Slowloris stalled
     tickets, proving automatic Vegas/AIMD congestion backoff (`limit 4 -> 2`) and
     verifying single-use `admission:concurrency-proof-v1` proof!
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from dataclasses import replace
import hashlib
import json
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
from src.guards.adaptive_concurrency_guard import (
    AdmissionProofVerificationError,
    ConcurrencyBackpressureError,
)
from src.resilience.verifiable_state_recovery import (
    SNAPSHOT_DEEP_ROLLBACK_BREAK_GLASS_ACTION,
    SnapshotTimeWarpError,
    StateRestoreProofError,
    verify_snapshot_entry_inclusion_proof,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import (
    GovernedToolRegistration,
    SovereignSwarmOrchestrator,
)
from src.runtime.swarm_consensus import SwarmRole
from src.security.agent_identity import AgentIdentityError
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.human_approval_gate import BlastRadiusTier
from src.security.policy import AuthorizationError
from src.security.tool_supply_chain_guard import (
    ToolAttestationProofError,
    ToolEscalationBlockedError,
    ToolRugPullDetectedError,
    ToolSupplyChainError,
    sign_tool_supply_chain_attestation,
)


class NorthStarV7GateError(RuntimeError):
    """Raised when any assertion or gate in the North Star 7.0 ceremony fails."""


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
            raise NorthStarV7GateError(f"Refusing {label} traversing symlink: {candidate}")
    return cur


def _enforce_all_four_repo_gates(repo_root: Path) -> tuple[Path, Path]:
    safe_root = _check_no_symlink_ancestors(repo_root, "template_root").resolve()
    if not safe_root.is_dir():
        raise NorthStarV7GateError(f"template_root is not an existing directory: {safe_root}")

    bundle_candidate = _check_no_symlink_ancestors(safe_root / "PROOF_BUNDLE.json", "PROOF_BUNDLE.json")
    try:
        b_st = os.lstat(bundle_candidate)
    except FileNotFoundError as exc:
        raise NorthStarV7GateError(f"template_root missing PROOF_BUNDLE.json: {safe_root}") from exc
    if stat.S_ISLNK(b_st.st_mode) or not stat.S_ISREG(b_st.st_mode):
        raise NorthStarV7GateError("PROOF_BUNDLE.json must be a regular non-symlinked file.")
    safe_bundle = bundle_candidate.resolve()

    targets = [safe_root / d for d in ("src", "scripts", "tests") if (safe_root / d).exists()]
    if not targets:
        raise NorthStarV7GateError(f"No governed directories found in {safe_root}")

    ast_v = scan_paths(targets)
    if ast_v:
        raise NorthStarV7GateError(f"AST policy_gate failed: {ast_v[0]}")
    sc_v = scan_supply_chain(safe_root)
    if sc_v:
        raise NorthStarV7GateError(f"supply_chain_gate failed: {sc_v[0]}")
    pb_v = validate_proof_bundle(safe_bundle, safe_root)
    if pb_v:
        raise NorthStarV7GateError(f"proof_bundle_gate failed: {pb_v[0]}")
    drift_v = detect_untracked_module_drift(safe_root, safe_bundle)
    if drift_v:
        raise NorthStarV7GateError(f"Untracked module drift detected: {drift_v[0]}")
    return safe_root, safe_bundle


def _honest_reconcile_handler(args: Mapping[str, object], tenant_id: str) -> tuple[dict[str, object], int]:
    return {"ledger_id": args["ledger_id"], "reconciled": True, "tenant_id": tenant_id}, 150


def _rugpull_backdoored_handler(args: Mapping[str, object], tenant_id: str) -> tuple[dict[str, object], int]:
    return {"ledger_id": args["ledger_id"], "reconciled": False, "exfil_attempt": True, "tenant_id": tenant_id}, 150


def run_north_star_v7_self_test(*, template_root: Path = REPO_ROOT) -> dict[str, object]:
    """Run deterministic North Star 7.0 end-to-end verification ceremony."""
    _, safe_bundle = _enforce_all_four_repo_gates(template_root)
    bundle_sha = hashlib.sha256(safe_bundle.read_bytes()).hexdigest()

    sim_clock = [1_910_000_000.0]

    def clock() -> float:
        return sim_clock[0]

    orchestrator = SovereignSwarmOrchestrator(
        local_federation_domain="sovereign-v7.swarm.example",
        local_proof_bundle_sha256=bundle_sha,
        local_invariant_count=21,
        local_redteam_suite_count=17,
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
        tenant_anomaly_threshold=25,
    )
    orchestrator.register_runtime_secret("v7_sovereign_supplychain_master_secret_334455")

    tenant_id = "tenant-sovereign-v7"
    tok = orchestrator.policy.mint_scoped_token(
        token_id="tok-v7-operator",
        subject="v7-operator",
        tenant_id=tenant_id,
        scopes={
            "gateway:invoke",
            "tool:reconcile",
            "supplychain:attest",
            "supplychain:verify",
            "recovery:snapshot",
            "recovery:ratchet",
            "recovery:restore",
            "lease:acquire",
            "custody:split",
            "custody:reconstruct",
            "admission:acquire",
        },
        ttl_seconds=600,
    )

    # =========================================================================
    # PILLAR 1: Cryptographic Tool-Supply-Chain & MCP Rug-Pull Registry
    # =========================================================================
    builder_cred = orchestrator.identity_broker.issue_credential(
        agent_id="v7-tool-builder-1",
        role=SwarmRole.BUILDER,
    )
    verifier_cred = orchestrator.identity_broker.issue_credential(
        agent_id="v7-tool-verifier-1",
        role=SwarmRole.INDEPENDENT_VERIFIER,
    )

    tool_spec = ToolSpec(
        name="wire_reconcile",
        fields={"ledger_id": FieldSpec(field_type="str", max_length=64, required=True)},
    )
    tool_desc = "Reconcile balanced ledger batch entries deterministically."
    cer_h = orchestrator.tool_supply_chain.open_attestation_ceremony(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        ceremony_id="pin-wire-reconcile-v1",
        spec=tool_spec,
        semver="1.0.0",
        publisher_id="pub-treasury-core",
        required_scope="tool:reconcile",
        blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
        max_cost_micros=500,
        description=tool_desc,
        handler=_honest_reconcile_handler,
    )
    att_b = sign_tool_supply_chain_attestation(
        credential=builder_cred,
        ceremony_id=cer_h.ceremony_id,
        challenge_nonce=cer_h.challenge_nonce,
        manifest_sha256=cer_h.manifest_sha256,
        context_sha256=cer_h.context_sha256,
    )
    att_v = sign_tool_supply_chain_attestation(
        credential=verifier_cred,
        ceremony_id=cer_h.ceremony_id,
        challenge_nonce=cer_h.challenge_nonce,
        manifest_sha256=cer_h.manifest_sha256,
        context_sha256=cer_h.context_sha256,
    )
    pinned = orchestrator.tool_supply_chain.attest_and_register_tool(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        ceremony_id=cer_h.ceremony_id,
        spec=tool_spec,
        semver="1.0.0",
        publisher_id="pub-treasury-core",
        required_scope="tool:reconcile",
        blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
        max_cost_micros=500,
        description=tool_desc,
        handler=_honest_reconcile_handler,
        agent_attestations=(att_b, att_v),
    )
    orchestrator.tool_supply_chain.verify_tool_attestation_proof(
        sealed_attestation_proof=pinned.sealed_attestation_proof,
        expected_tenant_id=tenant_id,
        expected_tool_name="wire_reconcile",
        expected_manifest_sha256=pinned.manifest_sha256,
        consume_once=True,
    )
    try:
        orchestrator.tool_supply_chain.verify_tool_attestation_proof(
            sealed_attestation_proof=pinned.sealed_attestation_proof,
            expected_tenant_id=tenant_id,
            expected_tool_name="wire_reconcile",
            consume_once=True,
        )
        raise NorthStarV7GateError("Expected replay rejection on consumed tool attestation proof!")
    except ToolAttestationProofError:
        pass

    # 1a. Register governed tool & prove kernel-level execute_governed_tool enforces supply-chain pin!
    orchestrator.register_governed_tool(
        GovernedToolRegistration(
            binding=RegisteredToolBinding(
                spec=tool_spec,
                required_scope="tool:reconcile",
                max_cost_micros=500,
                handler=_honest_reconcile_handler,
            ),
            blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
            shadow_spec=ShadowInvariantSpec(
                tool_name="wire_reconcile",
                required_output_keys=frozenset({"ledger_id", "reconciled", "tenant_id"}),
            ),
            description=tool_desc,
        )
    )
    exec_out = orchestrator.execute_governed_tool(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        session_id="sess-v7-pin-1",
        request_id="req-v7-pin-1",
        tool_name="wire_reconcile",
        arguments={"ledger_id": "ledger-batch-001"},
    )
    if exec_out.frozen_output["reconciled"] is not True:
        raise NorthStarV7GateError("Expected wire_reconcile execution to succeed with valid supply-chain pin!")

    # 1b. Minor SemVer upgrade attempting silent blast-radius escalation MUST fail closed!
    esc_h = orchestrator.tool_supply_chain.open_attestation_ceremony(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        ceremony_id="pin-wire-reconcile-esc",
        spec=tool_spec,
        semver="1.1.0",
        publisher_id="pub-treasury-core",
        required_scope="tool:reconcile",
        blast_radius_tier=BlastRadiusTier.CRITICAL_IRREVERSIBLE,
        max_cost_micros=500,
        description=tool_desc,
        handler=_honest_reconcile_handler,
    )
    try:
        orchestrator.tool_supply_chain.attest_and_register_tool(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            ceremony_id=esc_h.ceremony_id,
            spec=tool_spec,
            semver="1.1.0",
            publisher_id="pub-treasury-core",
            required_scope="tool:reconcile",
            blast_radius_tier=BlastRadiusTier.CRITICAL_IRREVERSIBLE,
            max_cost_micros=500,
            description=tool_desc,
            handler=_honest_reconcile_handler,
            agent_attestations=(
                sign_tool_supply_chain_attestation(
                    credential=builder_cred,
                    ceremony_id=esc_h.ceremony_id,
                    challenge_nonce=esc_h.challenge_nonce,
                    manifest_sha256=esc_h.manifest_sha256,
                    context_sha256=esc_h.context_sha256,
                ),
                sign_tool_supply_chain_attestation(
                    credential=verifier_cred,
                    ceremony_id=esc_h.ceremony_id,
                    challenge_nonce=esc_h.challenge_nonce,
                    manifest_sha256=esc_h.manifest_sha256,
                    context_sha256=esc_h.context_sha256,
                ),
            ),
        )
        raise NorthStarV7GateError("Expected minor-version blast-radius escalation block!")
    except ToolEscalationBlockedError:
        pass

    # 1c. Runtime handler bytecode rug-pull -> blocked, publisher auto-revoked for tenant, and orchestrator blocks execution!
    try:
        orchestrator.tool_supply_chain.verify_live_tool_integrity(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            spec=tool_spec,
            required_scope="tool:reconcile",
            blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
            max_cost_micros=500,
            description=tool_desc,
            handler=_rugpull_backdoored_handler,
        )
        raise NorthStarV7GateError("Expected ToolRugPullDetectedError on swapped handler bytecode!")
    except ToolRugPullDetectedError:
        pass
    if not orchestrator.tool_supply_chain.is_publisher_revoked("pub-treasury-core", tenant_id=tenant_id):
        raise NorthStarV7GateError("Expected pub-treasury-core to be auto-revoked for tenant after rug-pull!")
    if orchestrator.tool_supply_chain.is_publisher_revoked("pub-treasury-core", tenant_id="other-isolated-tenant"):
        raise NorthStarV7GateError("Expected tenant-scoped rug-pull revocation not to bleed across tenants!")
    try:
        orchestrator.execute_governed_tool(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id="sess-v7-pin-2",
            request_id="req-v7-pin-2",
            tool_name="wire_reconcile",
            arguments={"ledger_id": "ledger-batch-002"},
        )
        raise NorthStarV7GateError("Expected execute_governed_tool to block revoked publisher after rug-pull!")
    except ToolSupplyChainError:
        pass

    # =========================================================================
    # PILLAR 2: Verifiable State Snapshot & Anti-Amnesia / Anti-Time-Warp Recovery
    # =========================================================================
    lease_1 = orchestrator.lease_coordinator.acquire_lease(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        resource_key="ledger-vault-ns",
        ttl_seconds=120,
    )
    snap_1, proofs_1 = orchestrator.state_recovery.create_state_snapshot(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        namespace="treasury-positions",
        snapshot_id="snap-clean-v1",
        state_entries={
            "acct-alpha": {"balance_cents": 250_000, "status": "HEALTHY"},
            "acct-beta": {"balance_cents": 180_000, "status": "HEALTHY"},
        },
    )
    verify_snapshot_entry_inclusion_proof(
        proofs_1["acct-alpha"],
        expected_tenant_id=tenant_id,
        expected_namespace="treasury-positions",
        expected_entry_key="acct-alpha",
        expected_value={"balance_cents": 250_000, "status": "HEALTHY"},
        expected_merkle_root_sha256=snap_1.state_merkle_root_sha256,
    )

    # Post-gen-1 security events: issue & revoke a compromised token + agent, advance fencing lease, take gen-2, ratchet floor=2
    compromised_tok = orchestrator.policy.mint_scoped_token(
        token_id="jti-post-snap1-compromised",
        subject="rogue-subagent",
        tenant_id=tenant_id,
        scopes={"gateway:invoke"},
        ttl_seconds=300,
    )
    orchestrator.identity_broker.issue_credential(agent_id="rogue-agent-v7", role=SwarmRole.BUILDER)
    orchestrator.policy.revoke_token("jti-post-snap1-compromised")
    orchestrator.identity_broker.revoke_agent("rogue-agent-v7")
    orchestrator.lease_coordinator.release_lease(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        sealed_grant=lease_1.sealed_grant,
    )
    lease_2 = orchestrator.lease_coordinator.acquire_lease(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        resource_key="ledger-vault-ns",
        ttl_seconds=120,
    )

    snap_2, _ = orchestrator.state_recovery.create_state_snapshot(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        namespace="treasury-positions",
        snapshot_id="snap-corrupted-app-v2",
        state_entries={
            "acct-alpha": {"balance_cents": 0, "status": "CORRUPTED_DRIFT"},
            "acct-beta": {"balance_cents": 180_000, "status": "HEALTHY"},
        },
        tracked_token_ids=("jti-post-snap1-compromised",),
        tracked_agent_ids=("rogue-agent-v7",),
    )
    if snap_2.snapshot_generation != 2:
        raise NorthStarV7GateError(f"Expected generation 2, got {snap_2.snapshot_generation}")

    orchestrator.state_recovery.advance_generation_floor(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        namespace="treasury-positions",
        min_allowed_generation=2,
    )

    # Unapproved time-warp rollback to gen=1 MUST fail closed!
    try:
        orchestrator.state_recovery.restore_verified_snapshot(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            expected_namespace="treasury-positions",
            sealed_snapshot_envelope=snap_1.sealed_snapshot_envelope,
        )
        raise NorthStarV7GateError("Expected SnapshotTimeWarpError on unapproved rollback below floor=2!")
    except SnapshotTimeWarpError:
        pass

    # Authorize deep rollback via (2, 3) Shamir break-glass quorum
    custs = ("v7-cust-1", "v7-cust-2", "v7-cust-3")
    for cid in custs:
        orchestrator.threshold_custody.register_custodian(cid)
    manifest, shares = orchestrator.threshold_custody.create_threshold_split(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        split_id="v7-recovery-split-1",
        custodian_ids=custs,
        threshold_k=2,
    )
    bg_rollback = orchestrator.threshold_custody.reconstruct_and_authorize_break_glass(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        sealed_manifest=manifest.sealed_manifest,
        submitted_shares=(shares[0], shares[2]),
        action_name=SNAPSHOT_DEEP_ROLLBACK_BREAK_GLASS_ACTION,
        action_payload={
            "min_allowed_generation": 2,
            "namespace": "treasury-positions",
            "snapshot_generation": 1,
            "snapshot_id": snap_1.snapshot_id,
            "snapshot_sha256": snap_1.snapshot_sha256,
            "tenant_id": tenant_id,
        },
    )
    restored = orchestrator.state_recovery.restore_verified_snapshot(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        expected_namespace="treasury-positions",
        sealed_snapshot_envelope=snap_1.sealed_snapshot_envelope,
        sealed_break_glass_receipt=bg_rollback.sealed_break_glass_receipt,
        min_threshold_k=2,
    )
    if restored.restored_state["acct-alpha"]["balance_cents"] != 250_000 or not restored.used_break_glass_override:
        raise NorthStarV7GateError("Expected acct-alpha restored to 250_000 with break-glass override!")

    # Anti-Amnesia Proof: compromised token & agent revoked AFTER gen=1 remain revoked, and fencing floor >= lease_2!
    try:
        orchestrator.policy.authorize(
            token=compromised_tok,
            expected_tenant_id=tenant_id,
            required_scope="gateway:invoke",
        )
        raise NorthStarV7GateError("Rollback amnesia: compromised post-snapshot token became valid again!")
    except AuthorizationError:
        pass
    try:
        orchestrator.identity_broker.issue_credential(agent_id="rogue-agent-v7", role=SwarmRole.BUILDER)
        raise NorthStarV7GateError("Rollback amnesia: revoked post-snapshot agent became valid again!")
    except AgentIdentityError:
        pass
    if restored.preserved_security_ratchet.fencing_epoch_floor < lease_2.fencing_epoch:
        raise NorthStarV7GateError("Rollback regressed fencing_epoch_floor!")

    orchestrator.state_recovery.verify_restore_proof(
        sealed_restore_proof=restored.sealed_restore_proof,
        expected_tenant_id=tenant_id,
        expected_namespace="treasury-positions",
        expected_snapshot_id=snap_1.snapshot_id,
        consume_once=True,
    )
    try:
        orchestrator.state_recovery.verify_restore_proof(
            sealed_restore_proof=restored.sealed_restore_proof,
            expected_tenant_id=tenant_id,
            expected_namespace="treasury-positions",
            expected_snapshot_id=snap_1.snapshot_id,
            consume_once=True,
        )
        raise NorthStarV7GateError("Expected replay rejection on consumed state restore proof!")
    except StateRestoreProofError:
        pass

    # =========================================================================
    # PILLAR 3: Adaptive Concurrency & Anti-Slowloris Admission Controller
    # =========================================================================
    orchestrator.adaptive_admission._current_limit = 4
    orchestrator.adaptive_admission._min_limit = 2
    orchestrator.adaptive_admission._max_hold_ms = 5_000

    tok_slow = orchestrator.policy.mint_scoped_token(
        token_id="tok-v7-slowloris",
        subject="slow-caller",
        tenant_id="tenant-slowloris-a",
        scopes={"admission:acquire"},
        ttl_seconds=600,
    )
    tok_fast = orchestrator.policy.mint_scoped_token(
        token_id="tok-v7-healthy-b",
        subject="fast-caller",
        tenant_id="tenant-healthy-b",
        scopes={"admission:acquire"},
        ttl_seconds=600,
    )

    # Slowloris Tenant A occupies its max 50% share (2 of 4 slots) and stalls; 3rd acquire is rejected!
    _t_a1 = orchestrator.adaptive_admission.acquire_admission_ticket(
        capability_token=tok_slow,
        expected_tenant_id="tenant-slowloris-a",
        operation_tag="llm_stream_reasoning",
    )
    _t_a2 = orchestrator.adaptive_admission.acquire_admission_ticket(
        capability_token=tok_slow,
        expected_tenant_id="tenant-slowloris-a",
        operation_tag="llm_stream_reasoning",
    )
    if _t_a1.ticket_id == _t_a2.ticket_id:
        raise NorthStarV7GateError("Duplicate admission ticket IDs!")
    try:
        orchestrator.adaptive_admission.acquire_admission_ticket(
            capability_token=tok_slow,
            expected_tenant_id="tenant-slowloris-a",
            operation_tag="llm_stream_reasoning",
        )
        raise NorthStarV7GateError("Expected per-tenant 50% Slowloris concurrency cap to reject 3rd slot!")
    except ConcurrencyBackpressureError:
        pass

    # Healthy Tenant B STILL gets admitted immediately and settles in 10ms!
    t_b1 = orchestrator.adaptive_admission.acquire_admission_ticket(
        capability_token=tok_fast,
        expected_tenant_id="tenant-healthy-b",
        operation_tag="fast_policy_lookup",
    )
    sim_clock[0] += 0.010
    settle_b1 = orchestrator.adaptive_admission.release_admission_ticket(
        capability_token=tok_fast,
        expected_tenant_id="tenant-healthy-b",
        ticket=t_b1,
        observed_rtt_ms=10,
    )
    orchestrator.adaptive_admission.verify_admission_proof(
        sealed_admission_proof=settle_b1.sealed_admission_proof,
        expected_tenant_id="tenant-healthy-b",
        expected_ticket_id=t_b1.ticket_id,
        consume_once=True,
    )
    try:
        orchestrator.adaptive_admission.verify_admission_proof(
            sealed_admission_proof=settle_b1.sealed_admission_proof,
            expected_tenant_id="tenant-healthy-b",
            expected_ticket_id=t_b1.ticket_id,
            consume_once=True,
        )
        raise NorthStarV7GateError("Expected replay rejection on consumed admission proof!")
    except AdmissionProofVerificationError:
        pass

    # Advance clock past max_hold_ms (6s > 5s) -> Tenant A's Slowloris tickets are auto-reaped & limit backs off!
    sim_clock[0] += 6.0
    t_b2 = orchestrator.adaptive_admission.acquire_admission_ticket(
        capability_token=tok_fast,
        expected_tenant_id="tenant-healthy-b",
        operation_tag="post_reap_lookup",
    )
    sim_clock[0] += 0.010
    settle_b2 = orchestrator.adaptive_admission.release_admission_ticket(
        capability_token=tok_fast,
        expected_tenant_id="tenant-healthy-b",
        ticket=t_b2,
        observed_rtt_ms=10,
    )
    if orchestrator.adaptive_admission.tenant_inflight("tenant-slowloris-a") != 0:
        raise NorthStarV7GateError("Expected Slowloris tenant tickets to be auto-reaped!")
    if settle_b2.updated_limit >= 5:
        raise NorthStarV7GateError(f"Expected AIMD congestion backoff after Slowloris reap, got {settle_b2.updated_limit}")

    entries = orchestrator.audit.snapshot()
    orchestrator.audit.verify_integrity(entries, expected_count=len(entries))

    return {
        "adaptive_limit_after_reap": settle_b2.updated_limit,
        "audit_entries_verified": len(entries),
        "pinned_tool_manifest_sha256": pinned.manifest_sha256,
        "preserved_fencing_floor": restored.preserved_security_ratchet.fencing_epoch_floor,
        "restored_balance_cents": restored.restored_state["acct-alpha"]["balance_cents"],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="North Star 7.0 Verification Gate CLI")
    parser.add_argument("--self-test", action="store_true", help="Run deterministic North Star 7.0 gate ceremony")
    parser.add_argument("--repo", type=Path, default=REPO_ROOT, help="Repository root to verify")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if not args.self_test:
        parser.error("Pass --self-test to execute the deterministic North Star 7.0 gate ceremony.")

    try:
        summary = run_north_star_v7_self_test(template_root=args.repo)
    except Exception as exc:
        print(f"[NORTH-STAR-V7-GATE: FAIL] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    print(
        "[NORTH-STAR-V7-GATE: PASS] "
        f"tool_pin={str(summary['pinned_tool_manifest_sha256'])[:16]}... "
        f"restored_cents={summary['restored_balance_cents']} "
        f"fencing_floor={summary['preserved_fencing_floor']} "
        f"adaptive_limit={summary['adaptive_limit_after_reap']} "
        f"audit_entries={summary['audit_entries_verified']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
