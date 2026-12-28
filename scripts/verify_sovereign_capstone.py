#!/usr/bin/env python3
"""Full Phase 1–10 Sovereign North Star Verification Gate CLI.

Proves the complete 10-phase Verifiable Swarm Engineering stack working in unison:
1. Enforces all 4 repository gates (`policy_gate`, `supply_chain_gate`,
   `proof_bundle_gate`, `detect_untracked_module_drift`) and symlink checks on
   `template_root`.
2. Instantiates `SovereignSwarmOrchestrator` and exercises:
   - Atomic 5-engine runtime secret registration (`register_runtime_secret`).
   - Low-blast-radius `READ_ONLY` execution with dual-execution shadow reference
     verification (`LiveShadowInvariantVerifier`).
   - `CRITICAL_IRREVERSIBLE` operation blocked without human step-up, then
     authorized via 2-human anti-rubber-stamp dwell + comprehension ceremony
     (`HumanEscalationGate`), with pre-consumption caller-subject binding.
   - Cross-org federated MCP ingress (`FederatedSwarmTrustBroker`) into Biba
     `UNTRUSTED_EXTERNAL` quarantine.
   - Active canary rollout (`RuntimeCanaryDriftSentinel`) where a canary tool
     output violates a shadow postcondition (or leaks cross-tenant data),
     triggering automatic `0ms` canary rollback to `v1.0.0` via
     `LiveShadowInvariantVerifier`!
   - Closed-loop counterexample immunity synthesis (`synthesize_post_incident_immunity`)
     with zero secret leakage and full `TamperEvidentAuditLog` chain verification.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import hashlib
import os
from pathlib import Path
import secrets
import stat
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.policy_gate import scan_paths
from scripts.proof_bundle_gate import validate_proof_bundle
from scripts.run_chaos_drift_hunt import detect_untracked_module_drift
from scripts.scaffold_verifiable_project import scaffold_verifiable_project
from scripts.supply_chain_gate import scan_supply_chain
from scripts.verify_release_quorum import (
    compute_governed_tree_sha256,
    verify_repository_release,
)
from src.resilience.canary_drift_sentinel import (
    CanaryDriftPolicy,
    RolloutState,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import (
    ShadowCrossTenantBleedError,
    ShadowInvariantSpec,
)
from src.runtime.sovereign_swarm_orchestrator import (
    GovernedToolRegistration,
    SovereignSwarmOrchestrator,
)
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.federated_handshake import sign_external_peer_envelope
from src.security.human_approval_gate import (
    BlastRadiusTier,
    HumanReceiptVerificationError,
)
from src.security.memory_guard import MemoryTrustTier


class SovereignCapstoneGateError(RuntimeError):
    """Raised when the Phase 1–10 Sovereign North Star capstone gate fails."""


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
            raise SovereignCapstoneGateError(f"Refusing {label} traversing symlink: {candidate}")
    return cur


def _verify_repo_gates(repo_root: Path) -> tuple[Path, Path]:
    safe_root = _check_no_symlink_ancestors(repo_root, "template_root").resolve()
    if not safe_root.is_dir():
        raise SovereignCapstoneGateError(f"template_root is not an existing directory: {safe_root}")

    bundle_cand = _check_no_symlink_ancestors(safe_root / "PROOF_BUNDLE.json", "PROOF_BUNDLE.json")
    try:
        st = os.lstat(bundle_cand)
    except FileNotFoundError as exc:
        raise SovereignCapstoneGateError(f"Missing PROOF_BUNDLE.json in {safe_root}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SovereignCapstoneGateError("PROOF_BUNDLE.json is a symlink or non-regular file.")
    safe_bundle = bundle_cand.resolve()

    targets = [safe_root / d for d in ("src", "scripts", "tests") if (safe_root / d).exists()]
    ast_v = scan_paths(targets)
    if ast_v:
        raise SovereignCapstoneGateError(f"AST policy_gate failed: {ast_v[0]}")
    sc_v = scan_supply_chain(safe_root)
    if sc_v:
        raise SovereignCapstoneGateError(f"supply_chain_gate failed: {sc_v[0]}")
    pb_v = validate_proof_bundle(safe_bundle, safe_root)
    if pb_v:
        raise SovereignCapstoneGateError(f"proof_bundle_gate failed: {pb_v[0]}")
    drift = detect_untracked_module_drift(safe_root, safe_bundle)
    if drift:
        raise SovereignCapstoneGateError(f"Untracked module drift: {drift[0]}")
    return safe_root, safe_bundle


def run_sovereign_capstone_self_test(*, template_root: Path = REPO_ROOT) -> dict[str, object]:
    """Execute full deterministic Phase 1–10 Sovereign North Star verification ceremony."""
    safe_template, safe_bundle = _verify_repo_gates(template_root)
    local_bundle_sha = hashlib.sha256(safe_bundle.read_bytes()).hexdigest()

    sim_time = [1_780_000_000.0]

    def clock() -> float:
        return sim_time[0]

    orchestrator = SovereignSwarmOrchestrator(
        local_federation_domain="sovereign.swarm.example",
        local_proof_bundle_sha256=local_bundle_sha,
        local_invariant_count=15,
        local_redteam_suite_count=11,
        policy_secret=secrets.token_bytes(32),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(32),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        dns_resolver=lambda host, port: ("93.184.216.34",),
        clock=clock,
        canary_policy=CanaryDriftPolicy(
            rollout_stages_bps=(10000,),
            min_samples_per_stage=3,
            min_samples_before_statistical_drift=2,
        ),
        canary_routing_secret=b"Z" * 32,
        min_human_review_dwell_seconds=3.0,
    )

    runtime_secret = "sovereign_hsm_master_token_77665544"
    orchestrator.register_runtime_secret(runtime_secret)

    inject_bleed_flag = [False]

    # 1. Register READ_ONLY balance calculation tool with shadow reference differential check
    def _calc_quota_handler(args: Mapping[str, object], tenant_id: str) -> tuple[object, int]:
        units = int(args["units"])  # type: ignore[arg-type]
        rate = int(args["unit_cost_micros"])  # type: ignore[arg-type]
        out_tid = "tenant-other-leak" if inject_bleed_flag[0] else tenant_id
        return {"tenant_id": out_tid, "total_micros": units * rate}, 150

    def _calc_quota_shadow(inputs: Mapping[str, object], tenant_id: str) -> Mapping[str, object]:
        return {
            "tenant_id": tenant_id,
            "total_micros": int(inputs["units"]) * int(inputs["unit_cost_micros"]),  # type: ignore[arg-type]
        }

    orchestrator.register_governed_tool(
        GovernedToolRegistration(
            binding=RegisteredToolBinding(
                spec=ToolSpec(
                    name="compute_verified_quota",
                    fields={
                        "units": FieldSpec(field_type="int", min_value=1, max_value=1000),
                        "unit_cost_micros": FieldSpec(field_type="int", min_value=1, max_value=5000),
                    },
                ),
                required_scope="tool:compute_quota",
                max_cost_micros=300,
                handler=_calc_quota_handler,
            ),
            blast_radius_tier=BlastRadiusTier.READ_ONLY,
            shadow_spec=ShadowInvariantSpec(
                tool_name="compute_verified_quota",
                required_output_keys=frozenset({"tenant_id", "total_micros"}),
                postcondition=lambda inp, out: (
                    int(out["total_micros"]) > 0,  # type: ignore[arg-type]
                    "total_micros must be strictly positive",
                ),
                shadow_reference_fn=_calc_quota_shadow,
                shadow_cost_micros=25,
            ),
        )
    )

    # 2. Register CRITICAL_IRREVERSIBLE tenant ledger rotation tool (requires 2-human dual control)
    orchestrator.register_governed_tool(
        GovernedToolRegistration(
            binding=RegisteredToolBinding(
                spec=ToolSpec(
                    name="rotate_production_shard",
                    fields={
                        "shard_id": FieldSpec(field_type="str", max_length=32),
                    },
                ),
                required_scope="admin:rotate_shard",
                max_cost_micros=600,
                handler=lambda args, tid: (
                    {"rotated_shard": str(args["shard_id"]), "status": "COMMITTED", "tenant_id": tid},
                    400,
                ),
            ),
            blast_radius_tier=BlastRadiusTier.CRITICAL_IRREVERSIBLE,
            shadow_spec=ShadowInvariantSpec(
                tool_name="rotate_production_shard",
                required_output_keys=frozenset({"rotated_shard", "status", "tenant_id"}),
                allow_degraded_fallback=False,
                postcondition=lambda inp, out: (
                    out.get("rotated_shard") == inp.get("shard_id") and out.get("status") == "COMMITTED",
                    "rotated_shard must match input shard_id",
                ),
            ),
        )
    )

    op_token = orchestrator.policy.mint_scoped_token(
        subject="agent-sovereign-exec",
        tenant_id="tenant-sovereign",
        scopes={"gateway:invoke", "tool:compute_quota", "admin:rotate_shard"},
        ttl_seconds=300,
        token_id="tok-sov-1",
    )

    # Verify READ_ONLY execution with shadow differential proof
    read_out = orchestrator.execute_governed_tool(
        capability_token=op_token,
        expected_tenant_id="tenant-sovereign",
        session_id="sess-sov-1",
        request_id="req-sov-1",
        tool_name="compute_verified_quota",
        arguments={"units": 12, "unit_cost_micros": 50},
    )
    assert read_out.frozen_output["total_micros"] == 600
    assert read_out.shadow_result.shadow_differential_checked is True

    # Verify CRITICAL_IRREVERSIBLE fails closed without 2-human step-up receipt
    blocked_no_human = False
    try:
        orchestrator.execute_governed_tool(
            capability_token=op_token,
            expected_tenant_id="tenant-sovereign",
            session_id="sess-sov-1",
            request_id="req-sov-2",
            tool_name="rotate_production_shard",
            arguments={"shard_id": "shard-us-east-01"},
        )
    except HumanReceiptVerificationError:
        blocked_no_human = True
    if not blocked_no_human:
        raise SovereignCapstoneGateError("CRITICAL_IRREVERSIBLE tool succeeded without HumanApprovalReceipt!")

    # Complete 2-human anti-rubber-stamp ceremony & execute CRITICAL_IRREVERSIBLE operation
    h_alice = orchestrator.human_gate.issue_human_credential(approver_id="sre-alice", ttl_seconds=600)
    h_bob = orchestrator.human_gate.issue_human_credential(approver_id="sec-bob", ttl_seconds=600)
    chal = orchestrator.human_gate.issue_approval_challenge(
        capability_token=op_token,
        expected_tenant_id="tenant-sovereign",
        required_scope="admin:rotate_shard",
        action_name="rotate_production_shard",
        action_payload={"shard_id": "shard-us-east-01"},
        blast_radius_tier=BlastRadiusTier.CRITICAL_IRREVERSIBLE,
        impact_summary="Rotate primary shard shard-us-east-01 with drained write replicas.",
        rollback_command="shardctl revert shard-us-east-01",
    )
    sim_time[0] += 4.5
    h_sigs = [
        h_alice.sign_decision(
            challenge=chal,
            decision="APPROVE",
            typed_ack_phrase=chal.expected_ack_phrase,
            rationale="Verified replica drain lag is 0ms.",
        ),
        h_bob.sign_decision(
            challenge=chal,
            decision="APPROVE",
            typed_ack_phrase=chal.expected_ack_phrase,
            rationale="Confirmed security snapshot hash.",
        ),
    ]
    h_receipt = orchestrator.human_gate.authorize_escalated_action(
        challenge_id=chal.challenge_id,
        capability_token=op_token,
        expected_tenant_id="tenant-sovereign",
        action_name="rotate_production_shard",
        action_payload={"shard_id": "shard-us-east-01"},
        human_signatures=h_sigs,
    )
    crit_out = orchestrator.execute_governed_tool(
        capability_token=op_token,
        expected_tenant_id="tenant-sovereign",
        session_id="sess-sov-1",
        request_id="req-sov-3",
        tool_name="rotate_production_shard",
        arguments={"shard_id": "shard-us-east-01"},
        sealed_human_receipt=h_receipt.sealed_receipt,
    )
    assert crit_out.frozen_output["status"] == "COMMITTED"

    # Verify Federated MCP ingress into Biba UNTRUSTED_EXTERNAL quarantine
    peer_sha = hashlib.sha256(b"partner-federated-bundle").hexdigest()
    peer_sec = secrets.token_bytes(48)
    orchestrator.federation.register_peer_trust_anchor(
        peer_domain="telemetry.partner.example",
        key_id="pk1",
        bilateral_secret=peer_sec,
        allowed_inbound_scopes={"mcp:telemetry"},
        allowed_outbound_scopes=set(),
        pinned_proof_bundle_digests={peer_sha},
    )
    fed_env = sign_external_peer_envelope(
        bilateral_secret=peer_sec,
        key_id="pk1",
        sender_domain="telemetry.partner.example",
        receiver_domain="sovereign.swarm.example",
        tenant_id="tenant-sovereign",
        scope="mcp:telemetry",
        payload={"region_health": "green"},
        proof_bundle_sha256=peer_sha,
        invariant_count=8,
        redteam_suite_count=4,
        issued_at=int(sim_time[0]),
        expires_at=int(sim_time[0]) + 120,
    )
    fed_in = orchestrator.ingest_federated_partner_envelope(
        envelope=fed_env,
        expected_tenant_id="tenant-sovereign",
        expected_scope="mcp:telemetry",
    )
    assert fed_in.trust_tier == MemoryTrustTier.UNTRUSTED_EXTERNAL

    # Start canary rollout (v1.0.0 -> v1.1.0), trigger shadow cross-tenant bleed -> automatic 0ms canary rollback!
    with tempfile.TemporaryDirectory() as tmp:
        tmp_p = Path(tmp)
        bundles = []
        for idx, ver in enumerate(("v1.0.0", "v1.1.0")):
            r_dir = scaffold_verifiable_project(
                target_dir=tmp_p / f"cap-repo-{idx}",
                project_name="cap-svc",
                template_root=safe_template,
            )
            (r_dir / "README.md").write_text(f"# Capstone {ver}\n", encoding="utf-8")
            t_sha = compute_governed_tree_sha256(r_dir)
            b_sha = hashlib.sha256((r_dir / "PROOF_BUNDLE.json").read_bytes()).hexdigest()
            nonce = orchestrator.identity_broker.issue_challenge_nonce(proposal_id=f"cap-p-{idx}", ttl_seconds=120)
            sigs = [
                orchestrator.identity_broker.issue_credential(
                    agent_id=aid,
                    role=role,
                    ttl_seconds=120,
                ).sign_proposal_attestation(
                    proposal_id=f"cap-p-{idx}",
                    verdict=AttestationVerdict.APPROVE,
                    artifact_sha256=t_sha,
                    proof_bundle_sha256=b_sha,
                    challenge_nonce=nonce,
                    evidence_summary=f"Approved capstone bundle {ver}.",
                )
                for aid, role in (
                    ("b-cap", SwarmRole.BUILDER),
                    ("v-cap", SwarmRole.INDEPENDENT_VERIFIER),
                    ("r-cap", SwarmRole.ADVERSARIAL_REDTEAM),
                )
            ]
            qd = verify_repository_release(
                repo_root=r_dir,
                bundle_path=r_dir / "PROOF_BUNDLE.json",
                proposal_id=f"cap-p-{idx}",
                challenge_nonce=nonce,
                agent_attestations=sigs,
                identity_broker=orchestrator.identity_broker,
                quorum_gate=orchestrator.quorum_gate,
            )
            bundles.append(
                orchestrator.release_attester.build_attested_release_bundle(
                    repo_root=r_dir,
                    release_version=ver,
                    quorum_decision=qd,
                )
            )

        orchestrator.canary_sentinel.start_canary_rollout(
            rollout_id="cap-rollout-1",
            baseline_bundle=bundles[0],
            canary_bundle=bundles[1],
        )

        # Trigger cross-tenant data bleed in handler output -> intercepted by LiveShadowInvariantVerifier
        # AND automatically rolls back RuntimeCanaryDriftSentinel to v1.0.0!
        inject_bleed_flag[0] = True
        bleed_caught = False
        try:
            orchestrator.execute_governed_tool(
                capability_token=op_token,
                expected_tenant_id="tenant-sovereign",
                session_id="sess-sov-2",
                request_id="req-canary-bleed",
                tool_name="compute_verified_quota",
                arguments={"units": 5, "unit_cost_micros": 100},
            )
        except ShadowCrossTenantBleedError:
            bleed_caught = True
        if not bleed_caught:
            raise SovereignCapstoneGateError("Cross-tenant output bleed was not blocked by LiveShadowInvariantVerifier!")

        rb_snap = orchestrator.canary_sentinel.snapshot()
        if rb_snap.state != RolloutState.ROLLED_BACK or rb_snap.active_primary_version != "v1.0.0":
            raise SovereignCapstoneGateError("Shadow invariant violation did not auto-rollback canary to v1.0.0!")
        orchestrator.canary_sentinel.verify_decision_receipt(snapshot=rb_snap)

    # Synthesize post-incident immunity directly from the real shadow breach & canary rollback forensic ledger!
    contract = orchestrator.synthesize_post_incident_immunity()
    if runtime_secret in contract.generated_test_source:
        raise SovereignCapstoneGateError("Runtime secret leaked into synthesized counterexample contract!")

    entries = orchestrator.audit.snapshot()
    orchestrator.audit.verify_integrity(entries, expected_count=len(entries))

    return {
        "audit_entries_verified": len(entries),
        "canary_final_state": rb_snap.state.value,
        "canary_reverted_to": rb_snap.active_primary_version,
        "immunity_contract_id": contract.contract_id,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run full Phase 1-10 Sovereign North Star capstone gate.")
    parser.add_argument("--self-test", action="store_true", help="Execute deterministic Phase 1-10 self-test.")
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not args.self_test:
        print("[USAGE_ERROR] Pass --self-test to run the Sovereign North Star capstone gate.", file=sys.stderr)
        return 2
    try:
        summary = run_sovereign_capstone_self_test(template_root=REPO_ROOT)
    except SovereignCapstoneGateError as exc:
        print(f"[BLOCKED] {exc}", file=sys.stderr)
        return 1
    print(
        f"[PASS] Sovereign North Star Phase 1-10 gate clean: "
        f"canary={summary['canary_final_state']}->{summary['canary_reverted_to']}, "
        f"immunity_contract={summary['immunity_contract_id']}, "
        f"audit_entries={summary['audit_entries_verified']}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
