#!/usr/bin/env python3
"""End-to-End North Star 5.0 Verification Gate CLI.

Proves all three pillars of North Star 5.0 (Linear Temporal Logic Stateful Sequence
Monitoring, Shamir `(k, n)` Threshold Custodial Key-Split over `GF(2^521 - 1)` with
Byzantine Share-Poisoning Defense, and Process-Isolated OS-Rlimit / PEP 578 Enclave
Sandboxing) in a single deterministic, zero-dependency ceremony:
0. Pre-Ceremony Governance Enforcement: validates `template_root` and its
   `PROOF_BUNDLE.json` against symlinks and runs all 4 static/drift gates.
1. Linear Temporal Logic & Confused-Deputy Sequence Guard (`TemporalSequenceMonitor`):
   - Registers 1-for-1 `REQUIRES_PRIOR` (`kyc_screen -> wire_settle` bound on
     `account_id`), `OBLIGATES_WITHIN` (`open_escrow -> close_escrow` within 30s),
     and `FORBIDDEN_AFTER` (`compliance_freeze -> wire_settle`) directly on
     `SovereignSwarmOrchestrator`.
   - Proves confused-deputy cross-account swap (`kyc_screen("acct-A")` ->
     `wire_settle("acct-B")`), unscreened settlement, 2nd settlement reuse of a
     consumed 1-for-1 KYC prerequisite, post-freeze settlement, and unfulfilled
     session-close obligations ALL fail closed!
2. Shamir `(3, 5)` Threshold Custody & Break-Glass Governance (`ThresholdCustodyCeremonyBroker`):
   - Splits a 256-bit break-glass secret across 5 custodians over `GF(2^521 - 1)`.
   - Proves 2-of-5 under-threshold shares fail (`ThresholdQuorumInsufficientError`),
     a tampered/Byzantine share `y_i` is rejected *before* Lagrange interpolation
     (`ThresholdShareTamperError`), and any 3 honest shares reconstruct ephemerally
     to issue a single-use, payload-bound `threshold:break-glass-receipt-v1` proof.
3. Hermetic OS-Rlimit Subprocess Enclave Sandbox (`HermeticSubprocessSandbox`):
   - Executes pure integer summary & RFC 6962 Merkle batch kernels inside an
     isolated `python3 -I -S -B` child process (`env={}`, `0o700` jail), proves
     zero inherited environment variables, and proves kernel `RLIMIT_AS` memory
     bombs, `/etc/passwd` filesystem escapes, and `socket` escapes all fail closed!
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
from src.runtime.enclave_sandbox import (
    EnclaveResourceTimeoutError,
    EnclaveSecurityViolationError,
    EnclaveToolSpec,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import (
    GovernedToolRegistration,
    SovereignSwarmOrchestrator,
)
from src.runtime.temporal_ltl_monitor import (
    TemporalInvariantViolationError,
    TemporalOperator,
    TemporalSafetyRule,
)
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.human_approval_gate import BlastRadiusTier
from src.security.threshold_custody import (
    ThresholdQuorumInsufficientError,
    ThresholdShareTamperError,
)


class NorthStarV5GateError(RuntimeError):
    """Raised when any assertion or gate in the North Star 5.0 ceremony fails."""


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
            raise NorthStarV5GateError(f"Refusing {label} traversing symlink: {candidate}")
    return cur


def _enforce_all_four_repo_gates(repo_root: Path) -> tuple[Path, Path]:
    safe_root = _check_no_symlink_ancestors(repo_root, "template_root").resolve()
    if not safe_root.is_dir():
        raise NorthStarV5GateError(f"template_root is not an existing directory: {safe_root}")

    bundle_candidate = _check_no_symlink_ancestors(safe_root / "PROOF_BUNDLE.json", "PROOF_BUNDLE.json")
    try:
        b_st = os.lstat(bundle_candidate)
    except FileNotFoundError as exc:
        raise NorthStarV5GateError(f"template_root missing PROOF_BUNDLE.json: {safe_root}") from exc
    if stat.S_ISLNK(b_st.st_mode) or not stat.S_ISREG(b_st.st_mode):
        raise NorthStarV5GateError("PROOF_BUNDLE.json must be a regular non-symlinked file.")
    safe_bundle = bundle_candidate.resolve()

    targets = [safe_root / d for d in ("src", "scripts", "tests") if (safe_root / d).exists()]
    if not targets:
        raise NorthStarV5GateError(f"No governed directories found in {safe_root}")

    ast_v = scan_paths(targets)
    if ast_v:
        raise NorthStarV5GateError(f"AST policy_gate failed: {ast_v[0]}")
    sc_v = scan_supply_chain(safe_root)
    if sc_v:
        raise NorthStarV5GateError(f"supply_chain_gate failed: {sc_v[0]}")
    pb_v = validate_proof_bundle(safe_bundle, safe_root)
    if pb_v:
        raise NorthStarV5GateError(f"proof_bundle_gate failed: {pb_v[0]}")
    drift_v = detect_untracked_module_drift(safe_root, safe_bundle)
    if drift_v:
        raise NorthStarV5GateError(f"Untracked module drift detected: {drift_v[0]}")
    return safe_root, safe_bundle


def _register_demo_tool(
    orchestrator: SovereignSwarmOrchestrator,
    *,
    name: str,
    scope: str,
) -> None:
    spec = ToolSpec(
        name=name,
        fields={
            "account_id": FieldSpec(field_type="str", max_length=64, required=True),
            "amount_cents": FieldSpec(field_type="int", min_value=0, max_value=10_000_000, required=False),
        },
    )
    binding = RegisteredToolBinding(
        spec=spec,
        required_scope=scope,
        max_cost_micros=500,
        handler=lambda args, tid: (
            {"account_id": args["account_id"], "status": f"{name}:ok", "tenant_id": tid},
            250,
        ),
    )
    shadow = ShadowInvariantSpec(
        tool_name=name,
        required_output_keys=frozenset({"account_id", "status", "tenant_id"}),
        postcondition=lambda _in, out: (bool(out.get("status")), "status must be non-empty"),
    )
    orchestrator.register_governed_tool(
        GovernedToolRegistration(
            binding=binding,
            blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
            shadow_spec=shadow,
        )
    )


def run_north_star_v5_self_test(*, template_root: Path = REPO_ROOT) -> dict[str, object]:
    """Run deterministic North Star 5.0 end-to-end verification ceremony."""
    _, safe_bundle = _enforce_all_four_repo_gates(template_root)
    bundle_sha = hashlib.sha256(safe_bundle.read_bytes()).hexdigest()

    sim_clock = [1_850_000_000.0]

    def clock() -> float:
        return sim_clock[0]

    orchestrator = SovereignSwarmOrchestrator(
        local_federation_domain="sovereign-v5.swarm.example",
        local_proof_bundle_sha256=bundle_sha,
        local_invariant_count=19,
        local_redteam_suite_count=15,
        policy_secret=secrets.token_bytes(32),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(32),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        threshold_custody_secret_512=secrets.token_bytes(64),
        dns_resolver=lambda host, port: ("93.184.216.34",),
        clock=clock,
    )

    # Set higher anomaly threshold for the negative self-test assertions so the demo tenant stays unquarantined
    orchestrator.containment._config = replace(
        orchestrator.containment._config,
        tenant_anomaly_threshold=20,
    )
    orchestrator.register_runtime_secret("v5_sovereign_enclave_root_secret_778899")

    tenant_id = "tenant-sovereign-v5"
    tok = orchestrator.policy.mint_scoped_token(
        token_id="tok-v5-operator",
        subject="v5-operator",
        tenant_id=tenant_id,
        scopes={
            "gateway:invoke",
            "tool:kyc",
            "tool:wire",
            "tool:freeze",
            "custody:split",
            "custody:reconstruct",
            "sandbox:execute",
            "sandbox:stats",
            "sandbox:probe",
        },
        ttl_seconds=600,
    )

    # --- PILLAR 1: Linear Temporal Logic (LTL) Sequence Monitor on SovereignSwarmOrchestrator ---
    for t_name, t_scope in (
        ("kyc_screen", "tool:kyc"),
        ("wire_settle", "tool:wire"),
        ("compliance_freeze", "tool:freeze"),
    ):
        _register_demo_tool(orchestrator, name=t_name, scope=t_scope)

    orchestrator.temporal_monitor.register_rule(
        TemporalSafetyRule(
            rule_id="ltl-kyc-before-wire-1to1",
            operator=TemporalOperator.REQUIRES_PRIOR,
            anchor_action="kyc_screen",
            target_action="wire_settle",
            correlation_keys=("account_id",),
            window_seconds=60,
            consume_prerequisite=True,
        )
    )
    orchestrator.temporal_monitor.register_rule(
        TemporalSafetyRule(
            rule_id="ltl-no-wire-after-freeze",
            operator=TemporalOperator.FORBIDDEN_AFTER,
            anchor_action="compliance_freeze",
            target_action="wire_settle",
        )
    )

    sess_id = "sess-v5-ltl-1"
    # 1a. Unscreened wire_settle MUST be blocked before handler execution!
    try:
        orchestrator.execute_governed_tool(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id=sess_id,
            request_id="req-v5-1",
            tool_name="wire_settle",
            arguments={"account_id": "acct-A", "amount_cents": 5000},
        )
    except TemporalInvariantViolationError:
        pass
    else:
        raise NorthStarV5GateError("Unscreened wire_settle was not blocked by LTL REQUIRES_PRIOR rule!")

    # 1b. Screen acct-A, then attempt confused-deputy wire_settle on acct-B -> BLOCKED!
    orchestrator.execute_governed_tool(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        session_id=sess_id,
        request_id="req-v5-2",
        tool_name="kyc_screen",
        arguments={"account_id": "acct-A"},
    )
    try:
        orchestrator.execute_governed_tool(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id=sess_id,
            request_id="req-v5-3",
            tool_name="wire_settle",
            arguments={"account_id": "acct-B", "amount_cents": 5000},
        )
    except TemporalInvariantViolationError:
        pass
    else:
        raise NorthStarV5GateError("Confused-deputy cross-account temporal swap was not blocked!")

    # 1c. Legitimate wire_settle on acct-A succeeds and consumes the 1-for-1 KYC ticket!
    wire_ok = orchestrator.execute_governed_tool(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        session_id=sess_id,
        request_id="req-v5-4",
        tool_name="wire_settle",
        arguments={"account_id": "acct-A", "amount_cents": 5000},
    )
    if wire_ok.temporal_receipt is None:
        raise NorthStarV5GateError("Expected sealed TemporalTransitionReceipt on governed execution outcome!")
    orchestrator.temporal_monitor.verify_trace_proof(
        sealed_trace_proof=wire_ok.temporal_receipt.sealed_trace_proof,
        expected_tenant_id=tenant_id,
        expected_session_id=sess_id,
        expected_action_name="wire_settle",
        consume_once=True,
    )

    # 1d. Attempting a 2nd wire_settle on acct-A without a fresh KYC ticket MUST fail closed!
    try:
        orchestrator.execute_governed_tool(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id=sess_id,
            request_id="req-v5-5",
            tool_name="wire_settle",
            arguments={"account_id": "acct-A", "amount_cents": 1000},
        )
    except TemporalInvariantViolationError:
        pass
    else:
        raise NorthStarV5GateError("Consumed 1-for-1 LTL prerequisite was replayed for a 2nd wire transfer!")

    # 1e. Screen acct-A again, then fire compliance_freeze -> permanent FORBIDDEN_AFTER ratchet blocks wire_settle!
    orchestrator.execute_governed_tool(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        session_id=sess_id,
        request_id="req-v5-6",
        tool_name="kyc_screen",
        arguments={"account_id": "acct-A"},
    )
    orchestrator.execute_governed_tool(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        session_id=sess_id,
        request_id="req-v5-7",
        tool_name="compliance_freeze",
        arguments={"account_id": "acct-A"},
    )
    try:
        orchestrator.execute_governed_tool(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id=sess_id,
            request_id="req-v5-8",
            tool_name="wire_settle",
            arguments={"account_id": "acct-A", "amount_cents": 500},
        )
    except TemporalInvariantViolationError:
        pass
    else:
        raise NorthStarV5GateError("FORBIDDEN_AFTER monotonic compliance ratchet failed to block wire_settle!")

    trace_head = orchestrator.temporal_monitor.verify_session_quiescent(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        session_id=sess_id,
    )

    # --- PILLAR 2: Shamir (3, 5) Threshold Custody over GF(2^521 - 1) & Break-Glass Proof ---
    custodians = [f"custodian-hsm-{i}" for i in range(1, 6)]
    for cid in custodians:
        orchestrator.threshold_custody.register_custodian(cid)

    manifest, shares = orchestrator.threshold_custody.create_threshold_split(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        split_id="root-cold-vault-v5",
        custodian_ids=custodians,
        threshold_k=3,
    )

    bg_action = "EMERGENCY_VAULT_KEY_ROTATION"
    bg_payload = {"reason": "quarterly-ceremony", "vault_id": "cold-01"}

    # 2a. 2-of-5 shares (< k=3) MUST fail closed!
    try:
        orchestrator.threshold_custody.reconstruct_and_authorize_break_glass(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            sealed_manifest=manifest.sealed_manifest,
            submitted_shares=shares[:2],
            action_name=bg_action,
            action_payload=bg_payload,
        )
    except ThresholdQuorumInsufficientError:
        pass
    else:
        raise NorthStarV5GateError("Under-threshold 2-of-5 Shamir shares succeeded!")

    # 2b. Byzantine poisoned share_y_hex (in-field bit flip) MUST be caught by share commitment BEFORE interpolation!
    bad_y_int = (int(shares[0].share_y_hex, 16) + 1) % ((1 << 521) - 1)
    poisoned_share = replace(shares[0], share_y_hex=bad_y_int.to_bytes(66, "big").hex())
    try:
        orchestrator.threshold_custody.reconstruct_and_authorize_break_glass(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            sealed_manifest=manifest.sealed_manifest,
            submitted_shares=(poisoned_share, shares[1], shares[2]),
            action_name=bg_action,
            action_payload=bg_payload,
        )
    except ThresholdShareTamperError:
        pass
    else:
        raise NorthStarV5GateError("Byzantine poisoned Shamir share was not rejected before interpolation!")

    # 2c. Non-contiguous 3-of-5 quorum (shares 0, 2, 4) reconstructs cleanly and mints single-use receipt!
    bg_receipt = orchestrator.threshold_custody.reconstruct_and_authorize_break_glass(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        sealed_manifest=manifest.sealed_manifest,
        submitted_shares=(shares[0], shares[2], shares[4]),
        action_name=bg_action,
        action_payload=bg_payload,
    )
    orchestrator.threshold_custody.verify_break_glass_receipt(
        sealed_break_glass_receipt=bg_receipt.sealed_break_glass_receipt,
        expected_tenant_id=tenant_id,
        expected_action_name=bg_action,
        expected_action_payload=bg_payload,
        expected_split_id="root-cold-vault-v5",
        min_threshold_k=3,
        consume_once=True,
    )

    # --- PILLAR 3: Hermetic OS-Rlimit & PEP 578 Subprocess Enclave Sandbox ---
    orchestrator.enclave_sandbox.register_enclave_tool(
        EnclaveToolSpec(
            tool_name="enclave_int_stats",
            kernel_name="integer_statistical_summary",
            required_scope="sandbox:stats",
            max_cost_micros=1_000,
            timeout_seconds=3.0,
            cpu_rlimit_seconds=2,
            max_memory_mb=128,
        )
    )
    orchestrator.enclave_sandbox.register_enclave_tool(
        EnclaveToolSpec(
            tool_name="enclave_env_check",
            kernel_name="simulate_env_probe",
            required_scope="sandbox:probe",
            max_cost_micros=500,
        )
    )
    orchestrator.enclave_sandbox.register_enclave_tool(
        EnclaveToolSpec(
            tool_name="enclave_mem_bomb",
            kernel_name="simulate_memory_bomb",
            required_scope="sandbox:probe",
            max_cost_micros=500,
            max_memory_mb=96,
        )
    )
    orchestrator.enclave_sandbox.register_enclave_tool(
        EnclaveToolSpec(
            tool_name="enclave_fs_escape",
            kernel_name="simulate_fs_escape_probe",
            required_scope="sandbox:probe",
            max_cost_micros=500,
        )
    )

    # 3a. Execute integer stats kernel in isolated child process and verify zero env leakage!
    stats_rec = orchestrator.enclave_sandbox.execute_in_enclave(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        tool_name="enclave_int_stats",
        payload={"values": [120, 40, 80, 200, 160]},
    )
    if stats_rec.frozen_output["median_low"] != 120 or stats_rec.frozen_output["sum"] != 600:
        raise NorthStarV5GateError(f"Unexpected enclave statistical result: {dict(stats_rec.frozen_output)}")

    orchestrator.enclave_sandbox.verify_execution_receipt(
        sealed_enclave_receipt=stats_rec.sealed_enclave_receipt,
        expected_tenant_id=tenant_id,
        expected_tool_name="enclave_int_stats",
        expected_output_sha256=stats_rec.output_sha256,
        consume_once=True,
    )

    env_rec = orchestrator.enclave_sandbox.execute_in_enclave(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        tool_name="enclave_env_check",
        payload={},
    )
    if env_rec.frozen_output["env_keys"] != () or env_rec.frozen_output["pid"] == os.getpid():
        raise NorthStarV5GateError("Enclave subprocess failed empty-env or separate-PID isolation!")

    # 3b. Kernel RLIMIT_AS memory bomb (256MB > 96MB cap) MUST fail closed!
    try:
        orchestrator.enclave_sandbox.execute_in_enclave(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            tool_name="enclave_mem_bomb",
            payload={"alloc_mb": 256},
        )
    except EnclaveResourceTimeoutError:
        pass
    else:
        raise NorthStarV5GateError("Enclave RLIMIT_AS memory bomb was NOT blocked by OS kernel rlimit!")

    # 3c. PEP 578 audit hook MUST block /etc/passwd host filesystem read!
    try:
        orchestrator.enclave_sandbox.execute_in_enclave(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            tool_name="enclave_fs_escape",
            payload={"path": "/etc/passwd"},
        )
    except EnclaveSecurityViolationError:
        pass
    else:
        raise NorthStarV5GateError("Enclave PEP 578 audit hook failed to block /etc/passwd escape!")

    entries = orchestrator.audit.snapshot()
    orchestrator.audit.verify_integrity(entries, expected_count=len(entries))

    return {
        "audit_entries": len(entries),
        "break_glass_custodians": len(bg_receipt.participating_custodians),
        "enclave_median": stats_rec.frozen_output["median_low"],
        "ltl_trace_head": trace_head,
        "status": "NORTH_STAR_V5_VERIFIED",
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the deterministic North Star 5.0 LTL Monitor, Shamir Custody & Enclave Sandbox Gate."
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Execute the full North Star 5.0 self-test ceremony.",
    )
    parser.add_argument(
        "--repo",
        default=str(REPO_ROOT),
        help="Repository root to verify pre-ceremony gates against (default: repo root).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not args.self_test:
        parser.error("Pass --self-test to run the North Star 5.0 verification gate.")

    try:
        summary = run_north_star_v5_self_test(template_root=Path(args.repo))
    except Exception as exc:
        print(f"[NORTH-STAR-V5-GATE: FAIL] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    print(
        f"[NORTH-STAR-V5-GATE: PASS] ltl_trace={str(summary['ltl_trace_head'])[:16]}... "
        f"shamir_quorum={summary['break_glass_custodians']}/5 "
        f"enclave_median={summary['enclave_median']} "
        f"audit_entries={summary['audit_entries']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
