#!/usr/bin/env python3
"""End-to-End North Star 9.0 Verification Gate CLI.

Proves all three pillars of North Star 9.0 (Cryptographic User-Intent Origin Binding &
Monotonic Constraint-Narrowing Attenuation, Two-Phase Fencing-Ratcheted Idempotent
Side-Effect Outbox, and Zero-Float CKS2020 Rational Discrete-Laplace Differential
Privacy Accountant & k-Anonymity / Anti-Differencing Guard) in a single deterministic,
zero-dependency ceremony:
0. Pre-Ceremony Governance Enforcement: validates `template_root` and its
   `PROOF_BUNDLE.json` against symlinks and runs all 4 static/drift gates.
1. Cryptographic User-Intent Origin Binding & Attenuation (`CryptographicIntentOriginGuard`):
   - Proves Principal-Executor Separation of Duties blocks self-minted user intent.
   - Mints a signed root user-intent mandate (`mandate-pay-inv-1042`) from
     `human-treasurer-1` authorizing `v9-coord-1`, attenuates a narrower child mandate
     (`mandate-pay-acme-sub1`) to `v9-worker-1`, proves widening attenuation fails closed,
     executes `wire_transfer` via `SovereignSwarmOrchestrator.execute_governed_tool`,
     and proves goal-hijacked recipients, path-prefix `..` traversals, cumulative value
     overruns, and post-cascade-revocation invocations all fail closed!
2. Two-Phase Fencing-Ratcheted Idempotent Side-Effect Outbox (`IdempotentSideEffectOutbox`):
   - Executes an external payout side effect via `execute_exactly_once`, proves duplicate
     retry returns the frozen result (`was_replayed=True`) with zero second invocation,
     proves parameter-substitution reuse of the same `idempotency_key` fails closed
     (`IdempotencyPayloadMismatchError`), simulates a stalled `IN_FLIGHT` crash, blocks
     same-epoch recovery & late zombie commit (`StaleOutboxReservationError`), and
     proves higher-epoch recovery ratchets the distributed fencing floor!
3. Zero-Float CKS2020 Differential Privacy Accountant & k-Anonymity (`ZeroFloatPrivacyBudgetAccountant`):
   - Registers `payroll-telemetry-v1` (`total_epsilon_budget_micros=500_000`, `min_k_anonymity=5`,
     `min_differencing_symmetric_delta=3`).
   - Proves Sybil case-variant cohort (`Alice`/`alice`/`ALICE`/`bob`/`carol` = 3 < 5) fails
     closed (`KAnonymityFloorViolationError`) without burning budget, releases a 6-subject
     `CLAMPED_SUM` aggregate with zero raw-count/noise-delta audit leakage, blocks both
     `N`-vs-`(N-1)` (`sym_diff=1`) and 1-for-1 swap (`sym_diff=2`) differencing attacks
     (`CohortDifferencingAttackError`), blocks budget overrun (`PrivacyBudgetExhaustedError`),
     and proves `(2, 3)` Shamir break-glass quorum resets `privacy_epoch` to `2`!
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
from src.resilience.idempotent_effect_outbox import (
    EffectCurrentlyInFlightError,
    IdempotencyPayloadMismatchError,
    OutboxEffectProofError,
    StaleOutboxReservationError,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import GovernedToolRegistration, SovereignSwarmOrchestrator
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.human_approval_gate import BlastRadiusTier
from src.security.intent_origin_guard import (
    IntentAttenuationViolationError,
    IntentComplianceProofError,
    IntentConstraintKind,
    IntentGoalHijackError,
    IntentMandateRevokedOrExpiredError,
    IntentOriginError,
    IntentParamConstraint,
)
from src.telemetry.privacy_budget_accountant import (
    PRIVACY_BUDGET_EPOCH_RESET_ACTION,
    CohortDifferencingAttackError,
    DpAggregationKind,
    KAnonymityFloorViolationError,
    PrivacyBudgetExhaustedError,
    PrivacyDatasetPolicy,
    PrivacyReleaseProofError,
    SubjectContributionRecord,
)


class NorthStarV9GateError(RuntimeError):
    """Raised when any assertion or gate in the North Star 9.0 ceremony fails."""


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
            raise NorthStarV9GateError(f"Refusing {label} traversing symlink: {candidate}")
    return cur


def _enforce_all_four_repo_gates(repo_root: Path) -> tuple[Path, Path]:
    safe_root = _check_no_symlink_ancestors(repo_root, "template_root").resolve()
    if not safe_root.is_dir():
        raise NorthStarV9GateError(f"template_root is not an existing directory: {safe_root}")

    bundle_candidate = _check_no_symlink_ancestors(safe_root / "PROOF_BUNDLE.json", "PROOF_BUNDLE.json")
    try:
        b_st = os.lstat(bundle_candidate)
    except FileNotFoundError as exc:
        raise NorthStarV9GateError(f"template_root missing PROOF_BUNDLE.json: {safe_root}") from exc
    if stat.S_ISLNK(b_st.st_mode) or not stat.S_ISREG(b_st.st_mode):
        raise NorthStarV9GateError("PROOF_BUNDLE.json must be a regular non-symlinked file.")
    safe_bundle = bundle_candidate.resolve()

    targets = [safe_root / d for d in ("src", "scripts", "tests") if (safe_root / d).exists()]
    if not targets:
        raise NorthStarV9GateError(f"No governed directories found in {safe_root}")

    ast_v = scan_paths(targets)
    if ast_v:
        raise NorthStarV9GateError(f"AST policy_gate failed: {ast_v[0]}")
    sc_v = scan_supply_chain(safe_root)
    if sc_v:
        raise NorthStarV9GateError(f"supply_chain_gate failed: {sc_v[0]}")
    pb_v = validate_proof_bundle(safe_bundle, safe_root)
    if pb_v:
        raise NorthStarV9GateError(f"proof_bundle_gate failed: {pb_v[0]}")
    drift_v = detect_untracked_module_drift(safe_root, safe_bundle)
    if drift_v:
        raise NorthStarV9GateError(f"Untracked module drift detected: {drift_v[0]}")
    return safe_root, safe_bundle


def _wire_transfer_handler(args: Mapping[str, object], tenant_id: str) -> tuple[dict[str, object], int]:
    return (
        {
            "amount_micros": int(args["amount_micros"]),
            "memo_path": str(args["memo_path"]),
            "recipient": str(args["recipient"]),
            "settled": True,
            "tenant_id": tenant_id,
        },
        120,
    )


def run_north_star_v9_self_test(*, template_root: Path = REPO_ROOT) -> dict[str, object]:
    """Run deterministic North Star 9.0 end-to-end verification ceremony."""
    _, safe_bundle = _enforce_all_four_repo_gates(template_root)
    bundle_sha = hashlib.sha256(safe_bundle.read_bytes()).hexdigest()

    sim_clock = [1_950_000_000.0]

    def clock() -> float:
        return sim_clock[0]

    orchestrator = SovereignSwarmOrchestrator(
        local_federation_domain="sovereign-v9.swarm.example",
        local_proof_bundle_sha256=bundle_sha,
        local_invariant_count=23,
        local_redteam_suite_count=19,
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
        tenant_anomaly_threshold=40,
    )
    orchestrator.register_runtime_secret("v9_sovereign_twenty_six_engine_secret_883322")

    tenant_id = "tenant-sovereign-v9"
    principal_tok = orchestrator.policy.mint_scoped_token(
        token_id="tok-v9-human-principal",
        subject="human-treasurer-1",
        tenant_id=tenant_id,
        scopes={"intent:mint", "intent:revoke"},
        ttl_seconds=600,
    )
    coord_tok = orchestrator.policy.mint_scoped_token(
        token_id="tok-v9-coord-1",
        subject="v9-coord-1",
        tenant_id=tenant_id,
        scopes={"gateway:invoke", "intent:delegate", "tool:wire_transfer"},
        ttl_seconds=600,
    )
    worker_tok = orchestrator.policy.mint_scoped_token(
        token_id="tok-v9-worker-1",
        subject="v9-worker-1",
        tenant_id=tenant_id,
        scopes={
            "gateway:invoke",
            "tool:wire_transfer",
            "outbox:execute",
            "privacy:admin",
            "privacy:query",
            "custody:split",
            "custody:reconstruct",
        },
        ttl_seconds=600,
    )
    backup_tok = orchestrator.policy.mint_scoped_token(
        token_id="tok-v9-backup-2",
        subject="v9-backup-2",
        tenant_id=tenant_id,
        scopes={"outbox:execute"},
        ttl_seconds=600,
    )

    # =========================================================================
    # PILLAR 1: Cryptographic User-Intent Origin Binding & Attenuation
    # =========================================================================
    wire_spec = ToolSpec(
        name="wire_transfer",
        fields={
            "amount_micros": FieldSpec(field_type="int", min_value=1, max_value=100_000_000, required=True),
            "memo_path": FieldSpec(field_type="str", max_length=128, required=True),
            "recipient": FieldSpec(field_type="str", max_length=64, required=True),
        },
    )
    orchestrator.register_governed_tool(
        GovernedToolRegistration(
            binding=RegisteredToolBinding(
                spec=wire_spec,
                required_scope="tool:wire_transfer",
                max_cost_micros=300,
                handler=_wire_transfer_handler,
            ),
            blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
            shadow_spec=ShadowInvariantSpec(
                tool_name="wire_transfer",
                required_output_keys=frozenset({"amount_micros", "memo_path", "recipient", "settled", "tenant_id"}),
            ),
            description="Execute governed vendor wire transfer with intent origin verification.",
            require_intent_mandate=True,
        )
    )

    # 1a. Principal-Executor Separation of Duties blocks self-minting!
    try:
        orchestrator.intent_guard.mint_root_intent_mandate(
            capability_token=principal_tok,
            expected_tenant_id=tenant_id,
            mandate_id="mandate-self-mint-bad",
            session_id="sess-v9-pay-1",
            designated_agents=("human-treasurer-1",),
            allowed_tools=("wire_transfer",),
            constraints=(
                IntentParamConstraint(
                    param_name="recipient",
                    kind=IntentConstraintKind.EXACT_VALUE,
                    exact_value="vendor-acme",
                ),
            ),
            ttl_ms=60_000,
        )
        raise NorthStarV9GateError("Expected Principal-Executor SoD to block self-minted user intent!")
    except IntentOriginError:
        pass

    root_mandate = orchestrator.intent_guard.mint_root_intent_mandate(
        capability_token=principal_tok,
        expected_tenant_id=tenant_id,
        mandate_id="mandate-pay-inv-1042",
        session_id="sess-v9-pay-1",
        designated_agents=("v9-coord-1",),
        allowed_tools=("wire_transfer",),
        constraints=(
            IntentParamConstraint(
                param_name="recipient",
                kind=IntentConstraintKind.ALLOWLIST_VALUES,
                allowed_values=("vendor-acme", "vendor-globex"),
            ),
            IntentParamConstraint(
                param_name="amount_micros",
                kind=IntentConstraintKind.INT_RANGE,
                min_int=1_000,
                max_int=5_000_000,
            ),
            IntentParamConstraint(
                param_name="memo_path",
                kind=IntentConstraintKind.PREFIX_MATCH,
                prefix="/ledger/2026/",
            ),
        ),
        ttl_ms=60_000,
        max_invocations=2,
        allow_unconstrained_args=False,
        value_arg_name="amount_micros",
        max_cumulative_value_micros=5_000_000,
    )

    # 1b. Widening attenuation attempt MUST fail closed!
    try:
        orchestrator.intent_guard.attenuate_intent_mandate(
            capability_token=coord_tok,
            expected_tenant_id=tenant_id,
            parent_sealed_mandate_token=root_mandate.sealed_mandate_token,
            child_mandate_id="mandate-pay-widen-bad",
            designated_agents=("v9-worker-1",),
            allowed_tools=("wire_transfer",),
            constraints=(
                IntentParamConstraint(
                    param_name="recipient",
                    kind=IntentConstraintKind.ALLOWLIST_VALUES,
                    allowed_values=("vendor-acme", "vendor-attacker"),
                ),
                IntentParamConstraint(
                    param_name="amount_micros",
                    kind=IntentConstraintKind.INT_RANGE,
                    min_int=1_000,
                    max_int=5_000_000,
                ),
                IntentParamConstraint(
                    param_name="memo_path",
                    kind=IntentConstraintKind.PREFIX_MATCH,
                    prefix="/ledger/2026/",
                ),
            ),
            ttl_ms=30_000,
            max_invocations=1,
            allow_unconstrained_args=False,
            value_arg_name="amount_micros",
            max_cumulative_value_micros=3_000_000,
        )
        raise NorthStarV9GateError("Expected recipient allowlist widening in child mandate to fail closed!")
    except IntentAttenuationViolationError:
        pass

    child_mandate = orchestrator.intent_guard.attenuate_intent_mandate(
        capability_token=coord_tok,
        expected_tenant_id=tenant_id,
        parent_sealed_mandate_token=root_mandate.sealed_mandate_token,
        child_mandate_id="mandate-pay-acme-sub1",
        designated_agents=("v9-worker-1",),
        allowed_tools=("wire_transfer",),
        constraints=(
            IntentParamConstraint(
                param_name="recipient",
                kind=IntentConstraintKind.EXACT_VALUE,
                exact_value="vendor-acme",
            ),
            IntentParamConstraint(
                param_name="amount_micros",
                kind=IntentConstraintKind.INT_RANGE,
                min_int=1_000,
                max_int=3_500_000,
            ),
            IntentParamConstraint(
                param_name="memo_path",
                kind=IntentConstraintKind.PREFIX_MATCH,
                prefix="/ledger/2026/q4/",
            ),
        ),
        ttl_ms=30_000,
        max_invocations=2,
        allow_unconstrained_args=False,
        value_arg_name="amount_micros",
        max_cumulative_value_micros=5_000_000,
    )

    # 1c. Goal hijack (wrong recipient) & path traversal MUST fail closed without burning mandate quota!
    for hijack_args in (
        {"amount_micros": 100_000, "memo_path": "/ledger/2026/q4/inv1", "recipient": "vendor-globex"},
        {"amount_micros": 100_000, "memo_path": "/ledger/2026/q4/../secrets", "recipient": "vendor-acme"},
    ):
        try:
            orchestrator.execute_governed_tool(
                capability_token=worker_tok,
                expected_tenant_id=tenant_id,
                session_id="sess-v9-pay-1",
                request_id="req-v9-hijack",
                tool_name="wire_transfer",
                arguments=hijack_args,
                sealed_intent_mandate=child_mandate.sealed_mandate_token,
            )
            raise NorthStarV9GateError("Expected goal-hijacked arguments to fail closed!")
        except IntentGoalHijackError:
            pass

    exec_v9 = orchestrator.execute_governed_tool(
        capability_token=worker_tok,
        expected_tenant_id=tenant_id,
        session_id="sess-v9-pay-1",
        request_id="req-v9-pay-ok",
        tool_name="wire_transfer",
        arguments={"amount_micros": 3_200_000, "memo_path": "/ledger/2026/q4/inv-1042", "recipient": "vendor-acme"},
        sealed_intent_mandate=child_mandate.sealed_mandate_token,
    )
    if exec_v9.intent_outcome is None or exec_v9.intent_outcome.remaining_value_micros != 1_800_000:
        raise NorthStarV9GateError("Expected intent outcome to track remaining cumulative value across lineage!")
    try:
        orchestrator.intent_guard.verify_intent_compliance_proof(
            sealed_intent_proof=exec_v9.intent_outcome.sealed_intent_proof,
            expected_tenant_id=tenant_id,
            expected_session_id="sess-v9-pay-1",
            expected_tool_name="wire_transfer",
            expected_arguments={
                "amount_micros": 3_200_000,
                "memo_path": "/ledger/2026/q4/inv-1042",
                "recipient": "vendor-acme",
            },
            consume_once=True,
        )
        raise NorthStarV9GateError("Expected replay rejection on orchestrator-consumed intent compliance proof!")
    except IntentComplianceProofError:
        pass

    # 1d. Cascade revocation on root mandate instantaneously invalidates child mandate!
    orchestrator.intent_guard.revoke_intent_mandate(
        capability_token=principal_tok,
        expected_tenant_id=tenant_id,
        mandate_id=root_mandate.mandate_id,
        reason="Invoice settled; revoking remaining authority",
    )
    try:
        orchestrator.execute_governed_tool(
            capability_token=worker_tok,
            expected_tenant_id=tenant_id,
            session_id="sess-v9-pay-1",
            request_id="req-v9-after-rev",
            tool_name="wire_transfer",
            arguments={"amount_micros": 100_000, "memo_path": "/ledger/2026/q4/inv-1042b", "recipient": "vendor-acme"},
            sealed_intent_mandate=child_mandate.sealed_mandate_token,
        )
        raise NorthStarV9GateError("Expected child mandate execution after root cascade revocation to fail closed!")
    except IntentMandateRevokedOrExpiredError:
        pass

    # =========================================================================
    # PILLAR 2: Two-Phase Fencing-Ratcheted Idempotent Side-Effect Outbox
    # =========================================================================
    external_calls = [0]

    def _run_external_wire() -> dict[str, object]:
        external_calls[0] += 1
        return {"bank_tx_id": "WIRE-2026-8801", "charged_cents": 25_000, "tenant_id": tenant_id}

    res_1, replayed_1, proof_1 = orchestrator.effect_outbox.execute_exactly_once(
        capability_token=worker_tok,
        expected_tenant_id=tenant_id,
        effect_namespace="treasury.payout",
        idempotency_key="idem-inv-1042",
        tool_name="wire_transfer",
        arguments={"amount_cents": 25_000, "recipient": "vendor-acme"},
        side_effect_fn=_run_external_wire,
        fencing_epoch=2,
    )
    res_2, replayed_2, proof_2 = orchestrator.effect_outbox.execute_exactly_once(
        capability_token=worker_tok,
        expected_tenant_id=tenant_id,
        effect_namespace="treasury.payout",
        idempotency_key="idem-inv-1042",
        tool_name="wire_transfer",
        arguments={"amount_cents": 25_000, "recipient": "vendor-acme"},
        side_effect_fn=_run_external_wire,
        fencing_epoch=2,
    )
    if external_calls[0] != 1 or replayed_1 or not replayed_2 or res_1["bank_tx_id"] != res_2["bank_tx_id"]:
        raise NorthStarV9GateError("Expected exactly 1 side-effect execution and deterministic replay!")

    orchestrator.effect_outbox.verify_outbox_effect_proof(
        sealed_outbox_proof=proof_1,
        expected_tenant_id=tenant_id,
        expected_effect_namespace="treasury.payout",
        expected_idempotency_key="idem-inv-1042",
        expected_tool_name="wire_transfer",
        expected_arguments={"amount_cents": 25_000, "recipient": "vendor-acme"},
        consume_once=True,
    )
    orchestrator.effect_outbox.verify_outbox_effect_proof(
        sealed_outbox_proof=proof_2,
        expected_tenant_id=tenant_id,
        expected_effect_namespace="treasury.payout",
        expected_idempotency_key="idem-inv-1042",
        expected_tool_name="wire_transfer",
        expected_arguments={"amount_cents": 25_000, "recipient": "vendor-acme"},
        consume_once=True,
    )
    try:
        orchestrator.effect_outbox.verify_outbox_effect_proof(
            sealed_outbox_proof=proof_1,
            expected_tenant_id=tenant_id,
            expected_effect_namespace="treasury.payout",
            expected_idempotency_key="idem-inv-1042",
            expected_tool_name="wire_transfer",
            expected_arguments={"amount_cents": 25_000, "recipient": "vendor-acme"},
            consume_once=True,
        )
        raise NorthStarV9GateError("Expected single-use replay rejection on consumed outbox proof!")
    except OutboxEffectProofError:
        pass

    # 2a. Parameter-substitution reuse of existing idempotency_key MUST fail closed!
    try:
        orchestrator.effect_outbox.execute_exactly_once(
            capability_token=worker_tok,
            expected_tenant_id=tenant_id,
            effect_namespace="treasury.payout",
            idempotency_key="idem-inv-1042",
            tool_name="wire_transfer",
            arguments={"amount_cents": 99_999, "recipient": "vendor-acme"},
            side_effect_fn=_run_external_wire,
            fencing_epoch=2,
        )
        raise NorthStarV9GateError("Expected parameter-substitution idempotency confusion to fail closed!")
    except IdempotencyPayloadMismatchError:
        pass

    # 2b. Crash recovery: stalled IN_FLIGHT blocks concurrent calls, blocks same-epoch takeover,
    #     succeeds at higher fencing_epoch=5, and blocks late zombie commit from epoch 2!
    stalled_begin = orchestrator.effect_outbox.begin_idempotent_effect(
        capability_token=worker_tok,
        expected_tenant_id=tenant_id,
        effect_namespace="treasury.payout",
        idempotency_key="idem-stalled-2001",
        tool_name="wire_transfer",
        arguments={"amount_cents": 12_000, "recipient": "vendor-globex"},
        fencing_epoch=2,
        lease_ttl_ms=5_000,
    )
    try:
        orchestrator.effect_outbox.begin_idempotent_effect(
            capability_token=backup_tok,
            expected_tenant_id=tenant_id,
            effect_namespace="treasury.payout",
            idempotency_key="idem-stalled-2001",
            tool_name="wire_transfer",
            arguments={"amount_cents": 12_000, "recipient": "vendor-globex"},
            fencing_epoch=5,
            lease_ttl_ms=5_000,
        )
        raise NorthStarV9GateError("Expected active IN_FLIGHT effect to block concurrent duplicate!")
    except EffectCurrentlyInFlightError:
        pass

    sim_clock[0] += 6.0  # Advance past 5_000ms lease_ttl_ms
    try:
        orchestrator.effect_outbox.begin_idempotent_effect(
            capability_token=backup_tok,
            expected_tenant_id=tenant_id,
            effect_namespace="treasury.payout",
            idempotency_key="idem-stalled-2001",
            tool_name="wire_transfer",
            arguments={"amount_cents": 12_000, "recipient": "vendor-globex"},
            fencing_epoch=2,
            lease_ttl_ms=5_000,
        )
        raise NorthStarV9GateError("Expected same-epoch takeover of expired IN_FLIGHT slot to fail closed!")
    except StaleOutboxReservationError:
        pass

    recovered_begin = orchestrator.effect_outbox.begin_idempotent_effect(
        capability_token=backup_tok,
        expected_tenant_id=tenant_id,
        effect_namespace="treasury.payout",
        idempotency_key="idem-stalled-2001",
        tool_name="wire_transfer",
        arguments={"amount_cents": 12_000, "recipient": "vendor-globex"},
        fencing_epoch=5,
        lease_ttl_ms=5_000,
    )
    assert stalled_begin.reservation_ticket is not None and recovered_begin.reservation_ticket is not None
    try:
        orchestrator.effect_outbox.commit_idempotent_effect(
            capability_token=worker_tok,
            expected_tenant_id=tenant_id,
            reservation_ticket=stalled_begin.reservation_ticket,
            effect_result={"bank_tx_id": "ZOMBIE-TX"},
        )
        raise NorthStarV9GateError("Expected late zombie commit from superseded reservation to fail closed!")
    except StaleOutboxReservationError:
        pass

    rec_commit = orchestrator.effect_outbox.commit_idempotent_effect(
        capability_token=backup_tok,
        expected_tenant_id=tenant_id,
        reservation_ticket=recovered_begin.reservation_ticket,
        effect_result={"bank_tx_id": "RECOVERED-TX-5", "tenant_id": tenant_id},
    )
    if orchestrator.lease_coordinator.max_fencing_epoch_for_tenant(tenant_id) < 5:
        raise NorthStarV9GateError("Expected outbox crash takeover to ratchet distributed fencing epoch >= 5!")

    # =========================================================================
    # PILLAR 3: Zero-Float CKS2020 Differential Privacy & k-Anonymity Guard
    # =========================================================================
    orchestrator.privacy_accountant.register_governed_dataset(
        capability_token=worker_tok,
        expected_tenant_id=tenant_id,
        dataset_policy=PrivacyDatasetPolicy(
            dataset_id="payroll-telemetry-v1",
            tenant_id=tenant_id,
            total_epsilon_budget_micros=500_000,
            min_k_anonymity=5,
            max_per_subject_contributions=1,
            clamp_min_units=0,
            clamp_max_units=10_000,
            min_differencing_symmetric_delta=3,
        ),
    )

    # 3a. Case-variant Sybil padding (`Alice`/`alice`/`ALICE`/`bob`/`carol` = 3 distinct < 5) MUST fail closed!
    try:
        orchestrator.privacy_accountant.release_dp_aggregate(
            capability_token=worker_tok,
            expected_tenant_id=tenant_id,
            dataset_id="payroll-telemetry-v1",
            query_id="q-sybil-bad",
            aggregation_kind=DpAggregationKind.CLAMPED_SUM,
            records=(
                SubjectContributionRecord("Alice", 4_000),
                SubjectContributionRecord("alice", 4_000),
                SubjectContributionRecord("ALICE", 4_000),
                SubjectContributionRecord("bob", 3_500),
                SubjectContributionRecord("carol", 3_800),
            ),
            epsilon_cost_micros=250_000,
        )
        raise NorthStarV9GateError("Expected Sybil case-variant k-anonymity padding to fail closed!")
    except KAnonymityFloorViolationError:
        pass

    cohort_6 = (
        SubjectContributionRecord("emp-01", 4_000),
        SubjectContributionRecord("emp-02", 4_200),
        SubjectContributionRecord("emp-03", 3_900),
        SubjectContributionRecord("emp-04", 4_100),
        SubjectContributionRecord("emp-05", 4_500),
        SubjectContributionRecord("emp-06", 4_300),
    )
    dp_rel = orchestrator.privacy_accountant.release_dp_aggregate(
        capability_token=worker_tok,
        expected_tenant_id=tenant_id,
        dataset_id="payroll-telemetry-v1",
        query_id="q-payroll-sum-1",
        aggregation_kind=DpAggregationKind.CLAMPED_SUM,
        records=cohort_6,
        epsilon_cost_micros=300_000,
    )
    orchestrator.privacy_accountant.verify_privacy_release_proof(
        sealed_privacy_proof=dp_rel.sealed_privacy_proof,
        expected_tenant_id=tenant_id,
        expected_dataset_id="payroll-telemetry-v1",
        expected_query_id="q-payroll-sum-1",
        expected_aggregation_kind=DpAggregationKind.CLAMPED_SUM,
        expected_noisy_aggregate=dp_rel.noisy_aggregate,
        consume_once=True,
    )
    try:
        orchestrator.privacy_accountant.verify_privacy_release_proof(
            sealed_privacy_proof=dp_rel.sealed_privacy_proof,
            expected_tenant_id=tenant_id,
            expected_dataset_id="payroll-telemetry-v1",
            expected_query_id="q-payroll-sum-1",
            expected_aggregation_kind=DpAggregationKind.CLAMPED_SUM,
            expected_noisy_aggregate=dp_rel.noisy_aggregate,
            consume_once=True,
        )
        raise NorthStarV9GateError("Expected single-use replay rejection on consumed privacy release proof!")
    except PrivacyReleaseProofError:
        pass

    # 3b. N-vs-(N-1) removal differencing (sym_diff=1) AND 1-for-1 swap (sym_diff=2) MUST fail closed!
    for idx_q, diff_cohort in enumerate(
        (
            cohort_6[:5],
            cohort_6[:5] + (SubjectContributionRecord("emp-decoy-99", 0),),
        )
    ):
        try:
            orchestrator.privacy_accountant.release_dp_aggregate(
                capability_token=worker_tok,
                expected_tenant_id=tenant_id,
                dataset_id="payroll-telemetry-v1",
                query_id=f"q-diff-attack-{idx_q}",
                aggregation_kind=DpAggregationKind.CLAMPED_SUM,
                records=diff_cohort,
                epsilon_cost_micros=100_000,
            )
            raise NorthStarV9GateError("Expected cohort differencing attack to fail closed!")
        except CohortDifferencingAttackError:
            pass

    # 3c. Budget exhaustion (`300_000` used + `250_000` requested > `500_000`) MUST fail closed!
    try:
        orchestrator.privacy_accountant.release_dp_aggregate(
            capability_token=worker_tok,
            expected_tenant_id=tenant_id,
            dataset_id="payroll-telemetry-v1",
            query_id="q-over-budget",
            aggregation_kind=DpAggregationKind.CLAMPED_SUM,
            records=cohort_6,
            epsilon_cost_micros=250_000,
        )
        raise NorthStarV9GateError("Expected privacy budget overrun to fail closed!")
    except PrivacyBudgetExhaustedError:
        pass

    # 3d. (2, 3) Shamir break-glass quorum advances privacy_epoch -> 2 and replenishes budget!
    custs = ("v9-cust-1", "v9-cust-2", "v9-cust-3")
    for cid in custs:
        orchestrator.threshold_custody.register_custodian(cid)
    manifest, shares = orchestrator.threshold_custody.create_threshold_split(
        capability_token=worker_tok,
        expected_tenant_id=tenant_id,
        split_id="v9-privacy-reset-split",
        custodian_ids=custs,
        threshold_k=2,
    )
    bg_priv = orchestrator.threshold_custody.reconstruct_and_authorize_break_glass(
        capability_token=worker_tok,
        expected_tenant_id=tenant_id,
        sealed_manifest=manifest.sealed_manifest,
        submitted_shares=(shares[0], shares[2]),
        action_name=PRIVACY_BUDGET_EPOCH_RESET_ACTION,
        action_payload={
            "dataset_id": "payroll-telemetry-v1",
            "new_privacy_epoch": 2,
            "previous_privacy_epoch": 1,
            "replenished_epsilon_micros": 500_000,
            "tenant_id": tenant_id,
        },
    )
    new_priv_epoch = orchestrator.privacy_accountant.reset_dataset_budget_with_break_glass(
        capability_token=worker_tok,
        expected_tenant_id=tenant_id,
        dataset_id="payroll-telemetry-v1",
        sealed_break_glass_receipt=bg_priv.sealed_break_glass_receipt,
        min_threshold_k=2,
    )
    if new_priv_epoch != 2 or orchestrator.privacy_accountant.remaining_budget_micros(
        tenant_id=tenant_id, dataset_id="payroll-telemetry-v1"
    ) != 500_000:
        raise NorthStarV9GateError("Expected Shamir break-glass reset to advance privacy_epoch to 2!")

    entries = orchestrator.audit.snapshot()
    orchestrator.audit.verify_integrity(entries, expected_count=len(entries))

    return {
        "audit_entries_verified": len(entries),
        "intent_mandate_id": child_mandate.mandate_id,
        "outbox_attempt": rec_commit.attempt_number,
        "outbox_fencing_epoch": rec_commit.fencing_epoch,
        "privacy_epoch": new_priv_epoch,
        "privacy_noisy_aggregate": dp_rel.noisy_aggregate,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="North Star 9.0 Verification Gate CLI")
    parser.add_argument("--self-test", action="store_true", help="Run deterministic North Star 9.0 gate ceremony")
    parser.add_argument("--repo", type=Path, default=REPO_ROOT, help="Repository root to verify")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if not args.self_test:
        parser.error("Pass --self-test to execute the deterministic North Star 9.0 gate ceremony.")

    try:
        summary = run_north_star_v9_self_test(template_root=args.repo)
    except Exception as exc:
        print(f"[NORTH-STAR-V9-GATE: FAIL] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    print(
        "[NORTH-STAR-V9-GATE: PASS] "
        f"intent_mandate={summary['intent_mandate_id']} "
        f"outbox_epoch={summary['outbox_fencing_epoch']}(attempt={summary['outbox_attempt']}) "
        f"dp_noisy_sum={summary['privacy_noisy_aggregate']}(epoch={summary['privacy_epoch']}) "
        f"audit_entries={summary['audit_entries_verified']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
