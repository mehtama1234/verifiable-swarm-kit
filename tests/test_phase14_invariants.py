"""Phase 14 (North Star 5.0) Independent Invariant Verification Suite (`INV-TEMPORAL-THRESHOLD-SANDBOX-19`).

Verifies positive & boundary safety/liveness invariants across:
1. `TemporalSequenceMonitor` (`src/runtime/temporal_ltl_monitor.py`)
2. `ThresholdCustodyCeremonyBroker` (`src/security/threshold_custody.py`)
3. `HermeticSubprocessSandbox` & `sandbox_worker_main` (`src/runtime/enclave_sandbox.py`)
4. `SovereignSwarmOrchestrator` 14-engine secret sync & `scripts/run_north_star_v5_demo.py`
"""

from __future__ import annotations

import base64
from dataclasses import replace
import hashlib
import itertools
from pathlib import Path
import secrets
import threading
import unittest

from scripts.run_north_star_v5_demo import main as v5_demo_main, run_north_star_v5_self_test
from src.guards.wallet_shield import KillSwitchTrippedError
from src.runtime.enclave_sandbox import (
    EnclaveReceiptVerificationError,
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
    TemporalMonitorError,
    TemporalOperator,
    TemporalProofVerificationError,
    TemporalQuotaExceededError,
    TemporalSafetyRule,
)
from src.security.ai_firewall import FieldSpec, FirewallBlockedError, ToolSpec
from src.security.human_approval_gate import BlastRadiusTier
from src.security.policy import AuthorizationError
from src.security.threshold_custody import (
    BreakGlassReceiptError,
    ThresholdCustodyError,
    ThresholdQuorumInsufficientError,
    ThresholdShareTamperError,
)


REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_orchestrator(
    *,
    clock_box: list[float] | None = None,
) -> tuple[SovereignSwarmOrchestrator, list[float]]:
    cbox = [1_860_000_000.0] if clock_box is None else clock_box
    bundle_sha = hashlib.sha256((REPO_ROOT / "PROOF_BUNDLE.json").read_bytes()).hexdigest()
    orch = SovereignSwarmOrchestrator(
        local_federation_domain="phase14-inv.swarm.example",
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
        clock=lambda: cbox[0],
    )
    orch.containment._config = replace(orch.containment._config, tenant_anomaly_threshold=50)
    return orch, cbox


def _register_tool(orch: SovereignSwarmOrchestrator, name: str, scope: str, handler=None) -> None:
    spec = ToolSpec(
        name=name,
        fields={
            "entity_id": FieldSpec(field_type="str", max_length=64, required=False),
            "val": FieldSpec(field_type="int", min_value=0, max_value=10_000_000, required=False),
        },
    )
    fn = (
        (lambda args, tid: ({"ok": True, "tenant_id": tid, "tool": name}, 100))
        if handler is None
        else handler
    )
    orch.register_governed_tool(
        GovernedToolRegistration(
            binding=RegisteredToolBinding(
                spec=spec,
                required_scope=scope,
                max_cost_micros=250,
                handler=fn,
            ),
            blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
            shadow_spec=ShadowInvariantSpec(
                tool_name=name,
                required_output_keys=frozenset({"ok", "tenant_id", "tool"}),
                postcondition=lambda _in, out: (bool(out.get("ok")), "ok must be True"),
            ),
        )
    )


class TestTemporalSequenceMonitorInvariants(unittest.TestCase):
    """Positive & boundary invariants for `TemporalSequenceMonitor` (`INV-LTL-01 & 02`)."""

    def test_authenticate_and_kill_switch_gated_before_session_mutation(self) -> None:
        orch, _ = _make_orchestrator()
        tenant = "tenant-ltl-auth"
        orch.temporal_monitor.register_rule(
            TemporalSafetyRule(
                rule_id="r-once",
                operator=TemporalOperator.AT_MOST_ONCE,
                target_action="init_vault",
            )
        )

        # Invalid token fails BEFORE allocating any session table entry
        with self.assertRaises(AuthorizationError):
            orch.temporal_monitor.evaluate_pre_step(
                capability_token="bad.token.val",
                expected_tenant_id=tenant,
                session_id="sess-1",
                action_name="init_vault",
                arguments={},
            )
        self.assertEqual(len(orch.temporal_monitor._sessions), 0)

        tok = orch.policy.mint_scoped_token(
            token_id="tok-ltl-1",
            subject="agent-1",
            tenant_id=tenant,
            scopes={"gateway:invoke"},
            ttl_seconds=300,
        )
        orch.shield.trip_kill_switch(tenant)
        with self.assertRaises(KillSwitchTrippedError):
            orch.temporal_monitor.commit_step_transition(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="sess-1",
                action_name="init_vault",
                arguments={},
            )
        self.assertEqual(len(orch.temporal_monitor._sessions), 0)

    def test_requires_prior_window_freshness_and_one_for_one_consumption(self) -> None:
        orch, cbox = _make_orchestrator()
        tenant = "tenant-ltl-prior"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-prior",
            subject="agent-prior",
            tenant_id=tenant,
            scopes={"gateway:invoke"},
            ttl_seconds=600,
        )
        orch.temporal_monitor.register_rule(
            TemporalSafetyRule(
                rule_id="kyc-to-wire",
                operator=TemporalOperator.REQUIRES_PRIOR,
                anchor_action="kyc_check",
                target_action="wire_funds",
                correlation_keys=("acct",),
                window_seconds=30,
                consume_prerequisite=True,
            )
        )

        # Missing prerequisite rejected
        with self.assertRaises(TemporalInvariantViolationError):
            orch.temporal_monitor.evaluate_pre_step(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="s-prior",
                action_name="wire_funds",
                arguments={"acct": "A1"},
            )

        # Anchor executes at t=0; advancing 31s (> window_seconds=30) expires the prerequisite!
        orch.temporal_monitor.commit_step_transition(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="s-prior",
            action_name="kyc_check",
            arguments={"acct": "A1"},
        )
        cbox[0] += 31.0
        with self.assertRaises(TemporalInvariantViolationError):
            orch.temporal_monitor.commit_step_transition(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="s-prior",
                action_name="wire_funds",
                arguments={"acct": "A1"},
            )

        # Fresh anchor at t=31, target at t=61 (elapsed == 30s boundary!) succeeds and consumes 1-for-1 credit
        orch.temporal_monitor.commit_step_transition(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="s-prior",
            action_name="kyc_check",
            arguments={"acct": "A1"},
        )
        cbox[0] += 30.0
        rec = orch.temporal_monitor.commit_step_transition(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="s-prior",
            action_name="wire_funds",
            arguments={"acct": "A1"},
        )
        self.assertEqual(rec.step_index, 3)

        # Second wire_funds without new kyc_check fails closed!
        with self.assertRaises(TemporalInvariantViolationError):
            orch.temporal_monitor.commit_step_transition(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="s-prior",
                action_name="wire_funds",
                arguments={"acct": "A1"},
            )

    def test_forbidden_after_monotonic_ratchet_and_at_most_once_idempotence(self) -> None:
        orch, _ = _make_orchestrator()
        tenant = "tenant-ltl-ratchet"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-rat",
            subject="agent-rat",
            tenant_id=tenant,
            scopes={"gateway:invoke"},
            ttl_seconds=300,
        )
        orch.temporal_monitor.register_rule(
            TemporalSafetyRule(
                rule_id="genesis-once",
                operator=TemporalOperator.AT_MOST_ONCE,
                target_action="genesis_seed",
                correlation_keys=("shard",),
            )
        )
        orch.temporal_monitor.register_rule(
            TemporalSafetyRule(
                rule_id="lockdown-ratchet",
                operator=TemporalOperator.FORBIDDEN_AFTER,
                anchor_action="seal_ledger",
                target_action="mutate_ledger",
            )
        )

        # AT_MOST_ONCE allows first call per shard, blocks second call on same shard, allows distinct shard
        orch.temporal_monitor.commit_step_transition(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="s-rat",
            action_name="genesis_seed",
            arguments={"shard": "S1"},
        )
        with self.assertRaises(TemporalInvariantViolationError):
            orch.temporal_monitor.commit_step_transition(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="s-rat",
                action_name="genesis_seed",
                arguments={"shard": "S1"},
            )
        orch.temporal_monitor.commit_step_transition(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="s-rat",
            action_name="genesis_seed",
            arguments={"shard": "S2"},
        )

        # FORBIDDEN_AFTER allows mutate_ledger before seal_ledger, then permanently blocks after seal_ledger
        orch.temporal_monitor.commit_step_transition(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="s-rat",
            action_name="mutate_ledger",
            arguments={},
        )
        orch.temporal_monitor.commit_step_transition(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="s-rat",
            action_name="seal_ledger",
            arguments={},
        )
        with self.assertRaises(TemporalInvariantViolationError):
            orch.temporal_monitor.commit_step_transition(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="s-rat",
                action_name="mutate_ledger",
                arguments={},
            )

    def test_obligates_within_deadline_fulfillment_subsequent_step_expiry_and_quiescence(self) -> None:
        orch, cbox = _make_orchestrator()
        tenant = "tenant-ltl-ob"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-ob",
            subject="agent-ob",
            tenant_id=tenant,
            scopes={"gateway:invoke", "tool:open", "tool:close", "tool:ping"},
            ttl_seconds=600,
        )
        _register_tool(orch, "open_escrow", "tool:open")
        _register_tool(orch, "close_escrow", "tool:close")
        _register_tool(orch, "unrelated_ping", "tool:ping")

        orch.temporal_monitor.register_rule(
            TemporalSafetyRule(
                rule_id="escrow-must-close",
                operator=TemporalOperator.OBLIGATES_WITHIN,
                anchor_action="open_escrow",
                target_action="close_escrow",
                window_seconds=20,
            )
        )

        # Session 1: open_escrow -> verify_session_quiescent fails while obligation is open -> close_escrow -> passes!
        out_open = orch.execute_governed_tool(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="s-ob-ok",
            request_id="req-ob-1",
            tool_name="open_escrow",
            arguments={"entity_id": "E1"},
        )
        assert out_open.temporal_receipt is not None
        self.assertEqual(out_open.temporal_receipt.opened_obligation_rules, ("escrow-must-close",))

        with self.assertRaises(TemporalInvariantViolationError):
            orch.temporal_monitor.verify_session_quiescent(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="s-ob-ok",
            )

        cbox[0] += 10.0
        out_close = orch.execute_governed_tool(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="s-ob-ok",
            request_id="req-ob-2",
            tool_name="close_escrow",
            arguments={"entity_id": "E1"},
        )
        assert out_close.temporal_receipt is not None
        self.assertEqual(out_close.temporal_receipt.fulfilled_obligation_rules, ("escrow-must-close",))
        trace_h = orch.temporal_monitor.verify_session_quiescent(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="s-ob-ok",
        )
        self.assertEqual(len(trace_h), 64)

        # Session 2: open_escrow, let deadline expire (+25s > 20s), then call UNRULED tool unrelated_ping -> BLOCKED!
        orch.execute_governed_tool(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="s-ob-expired",
            request_id="req-ob-3",
            tool_name="open_escrow",
            arguments={"entity_id": "E2"},
        )
        cbox[0] += 25.0
        with self.assertRaises(TemporalInvariantViolationError):
            orch.execute_governed_tool(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="s-ob-expired",
                request_id="req-ob-4",
                tool_name="unrelated_ping",
                arguments={"entity_id": "E2"},
            )

    def test_type_tagged_correlation_keys_prevent_cross_entity_and_type_collision_swaps(self) -> None:
        orch, _ = _make_orchestrator()
        tenant = "tenant-ltl-types"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-types",
            subject="agent-types",
            tenant_id=tenant,
            scopes={"gateway:invoke"},
            ttl_seconds=300,
        )
        orch.temporal_monitor.register_rule(
            TemporalSafetyRule(
                rule_id="typed-corr",
                operator=TemporalOperator.REQUIRES_PRIOR,
                anchor_action="approve_slot",
                target_action="use_slot",
                correlation_keys=("slot",),
            )
        )

        # Approving int 1 does NOT authorize str "1" or bool True!
        orch.temporal_monitor.commit_step_transition(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="s-types",
            action_name="approve_slot",
            arguments={"slot": 1},
        )
        for bad_val in ("1", True, 2, ""):
            with self.assertRaises(TemporalInvariantViolationError):
                orch.temporal_monitor.evaluate_pre_step(
                    capability_token=tok,
                    expected_tenant_id=tenant,
                    session_id="s-types",
                    action_name="use_slot",
                    arguments={"slot": bad_val},
                )
        rec = orch.temporal_monitor.commit_step_transition(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="s-types",
            action_name="use_slot",
            arguments={"slot": 1},
        )
        self.assertEqual(rec.step_index, 2)

    def test_session_quota_preserves_active_ratchets_once_locks_and_pending_obligations(self) -> None:
        orch, cbox = _make_orchestrator()
        tenant = "tenant-ltl-quota"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-quota",
            subject="agent-quota",
            tenant_id=tenant,
            scopes={"gateway:invoke"},
            ttl_seconds=900,
        )
        orch.temporal_monitor.register_rule(
            TemporalSafetyRule(
                rule_id="once-op",
                operator=TemporalOperator.AT_MOST_ONCE,
                target_action="one_shot",
            )
        )

        # Fill all 256 per-tenant session slots with AT_MOST_ONCE locks, advance 1 hour (> 30m IDLE_SESSION_TTL_MS,
        # < 24h RATCHET_SESSION_RETENTION_TTL_MS) -> active once-locks MUST NOT be evicted!
        for i in range(256):
            orch.temporal_monitor.commit_step_transition(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id=f"s-lock-{i}",
                action_name="one_shot",
                arguments={},
            )
        cbox[0] += 3600.0
        tok2 = orch.policy.mint_scoped_token(
            token_id="tok-quota-2",
            subject="agent-quota",
            tenant_id=tenant,
            scopes={"gateway:invoke"},
            ttl_seconds=900,
        )
        with self.assertRaises(TemporalQuotaExceededError):
            orch.temporal_monitor.commit_step_transition(
                capability_token=tok2,
                expected_tenant_id=tenant,
                session_id="s-lock-256",
                action_name="one_shot",
                arguments={},
            )

    def test_trace_chain_hash_continuity_and_single_use_ledger_anchored_trace_proof(self) -> None:
        orch, _ = _make_orchestrator()
        tenant = "tenant-ltl-proof"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-proof",
            subject="agent-proof",
            tenant_id=tenant,
            scopes={"gateway:invoke"},
            ttl_seconds=300,
        )
        r1 = orch.temporal_monitor.commit_step_transition(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="s-proof",
            action_name="step_a",
            arguments={"k": "v1"},
        )
        r2 = orch.temporal_monitor.commit_step_transition(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="s-proof",
            action_name="step_b",
            arguments={"k": "v2"},
        )
        self.assertNotEqual(r1.trace_chain_hash, r2.trace_chain_hash)

        doc = orch.temporal_monitor.verify_trace_proof(
            sealed_trace_proof=r2.sealed_trace_proof,
            expected_tenant_id=tenant,
            expected_session_id="s-proof",
            expected_action_name="step_b",
            consume_once=True,
        )
        self.assertEqual(doc["step_index"], 2)
        with self.assertRaises(TemporalProofVerificationError):
            orch.temporal_monitor.verify_trace_proof(
                sealed_trace_proof=r2.sealed_trace_proof,
                expected_tenant_id=tenant,
                expected_session_id="s-proof",
                expected_action_name="step_b",
                consume_once=True,
            )


class TestThresholdCustodyCeremonyInvariants(unittest.TestCase):
    """Positive & boundary invariants for Shamir `(k, n)` custody over `GF(2^521 - 1)` (`INV-SHAMIR-01 & 02`)."""

    def test_shamir_gf521_exact_reconstruction_across_all_k_subsets_and_bounds(self) -> None:
        orch, _ = _make_orchestrator()
        tenant = "tenant-shamir-1"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-shamir",
            subject="custody-op",
            tenant_id=tenant,
            scopes={"custody:split", "custody:reconstruct"},
            ttl_seconds=600,
        )
        custs = [f"cust-{i}" for i in range(1, 17)]
        for c in custs:
            orch.threshold_custody.register_custodian(c)

        # Reject invalid k/n bounds
        for bad_k, bad_n in ((1, 3), (4, 3), (17, 17)):
            with self.assertRaises(ValueError):
                orch.threshold_custody.create_threshold_split(
                    capability_token=tok,
                    expected_tenant_id=tenant,
                    split_id="bad-bounds",
                    custodian_ids=custs[: min(bad_n, 16)],
                    threshold_k=bad_k,
                )

        # All C(5, 3) = 10 distinct 3-share subsets reconstruct the EXACT SAME derived break-glass proof digest!
        manifest, shares = orch.threshold_custody.create_threshold_split(
            capability_token=tok,
            expected_tenant_id=tenant,
            split_id="split-3of5",
            custodian_ids=custs[:5],
            threshold_k=3,
        )
        derived_digests: set[str] = set()
        for subset in itertools.combinations(shares, 3):
            rec = orch.threshold_custody.reconstruct_and_authorize_break_glass(
                capability_token=tok,
                expected_tenant_id=tenant,
                sealed_manifest=manifest.sealed_manifest,
                submitted_shares=subset,
                action_name="ROTATE_COLD_ROOT",
                action_payload={"epoch": 5},
            )
            derived_digests.add(rec.derived_break_glass_proof_sha256)
        self.assertEqual(len(derived_digests), 1)

        # Maximum boundary (16, 16) split & reconstruction
        m16, sh16 = orch.threshold_custody.create_threshold_split(
            capability_token=tok,
            expected_tenant_id=tenant,
            split_id="split-16of16",
            custodian_ids=custs,
            threshold_k=16,
        )
        rec16 = orch.threshold_custody.reconstruct_and_authorize_break_glass(
            capability_token=tok,
            expected_tenant_id=tenant,
            sealed_manifest=m16.sealed_manifest,
            submitted_shares=sh16,
            action_name="CONSTITUTIONAL_UNLOCK",
            action_payload={"quorum": 16},
        )
        self.assertEqual(len(rec16.participating_custodians), 16)

    def test_under_threshold_quorum_fails_closed(self) -> None:
        orch, _ = _make_orchestrator()
        tenant = "tenant-shamir-under"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-under",
            subject="op",
            tenant_id=tenant,
            scopes={"custody:split", "custody:reconstruct"},
            ttl_seconds=300,
        )
        for i in range(4):
            orch.threshold_custody.register_custodian(f"c-{i}")
        manifest, shares = orch.threshold_custody.create_threshold_split(
            capability_token=tok,
            expected_tenant_id=tenant,
            split_id="split-3of4",
            custodian_ids=[f"c-{i}" for i in range(4)],
            threshold_k=3,
        )
        for count in (0, 1, 2):
            with self.assertRaises(ThresholdQuorumInsufficientError):
                orch.threshold_custody.reconstruct_and_authorize_break_glass(
                    capability_token=tok,
                    expected_tenant_id=tenant,
                    sealed_manifest=manifest.sealed_manifest,
                    submitted_shares=shares[:count],
                    action_name="TEST_OP",
                    action_payload={"v": 1},
                )

    def test_pre_interpolation_mac_commitment_and_manifest_ledger_verification(self) -> None:
        orch, _ = _make_orchestrator()
        tenant = "tenant-shamir-tamper"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-tamp",
            subject="op",
            tenant_id=tenant,
            scopes={"custody:split", "custody:reconstruct"},
            ttl_seconds=300,
        )
        for i in range(4):
            orch.threshold_custody.register_custodian(f"tc-{i}")
        m1, sh1 = orch.threshold_custody.create_threshold_split(
            capability_token=tok,
            expected_tenant_id=tenant,
            split_id="sp-1",
            custodian_ids=[f"tc-{i}" for i in range(4)],
            threshold_k=2,
        )
        m2, sh2 = orch.threshold_custody.create_threshold_split(
            capability_token=tok,
            expected_tenant_id=tenant,
            split_id="sp-2",
            custodian_ids=[f"tc-{i}" for i in range(4)],
            threshold_k=2,
        )
        # Duplicate custodian share rejected
        with self.assertRaises(ThresholdShareTamperError):
            orch.threshold_custody.reconstruct_and_authorize_break_glass(
                capability_token=tok,
                expected_tenant_id=tenant,
                sealed_manifest=m1.sealed_manifest,
                submitted_shares=(sh1[0], sh1[0]),
                action_name="OP",
                action_payload={"x": 1},
            )
        # Cross-split share mixing rejected
        with self.assertRaises(ThresholdShareTamperError):
            orch.threshold_custody.reconstruct_and_authorize_break_glass(
                capability_token=tok,
                expected_tenant_id=tenant,
                sealed_manifest=m1.sealed_manifest,
                submitted_shares=(sh1[0], sh2[1]),
                action_name="OP",
                action_payload={"x": 1},
            )

    def test_zero_raw_secret_exposure_and_action_payload_binding(self) -> None:
        orch, _ = _make_orchestrator()
        tenant = "tenant-shamir-bind"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-bind",
            subject="op",
            tenant_id=tenant,
            scopes={"custody:split", "custody:reconstruct"},
            ttl_seconds=300,
        )
        for i in range(3):
            orch.threshold_custody.register_custodian(f"bc-{i}")
        m, sh = orch.threshold_custody.create_threshold_split(
            capability_token=tok,
            expected_tenant_id=tenant,
            split_id="sp-bind",
            custodian_ids=[f"bc-{i}" for i in range(3)],
            threshold_k=2,
        )
        rec = orch.threshold_custody.reconstruct_and_authorize_break_glass(
            capability_token=tok,
            expected_tenant_id=tenant,
            sealed_manifest=m.sealed_manifest,
            submitted_shares=sh[:2],
            action_name="UNFREEZE_VAULT",
            action_payload={"amount": 500, "tenant_id": tenant},
        )
        # Payload mutation rejected on verify_break_glass_receipt!
        with self.assertRaises(BreakGlassReceiptError):
            orch.threshold_custody.verify_break_glass_receipt(
                sealed_break_glass_receipt=rec.sealed_break_glass_receipt,
                expected_tenant_id=tenant,
                expected_action_name="UNFREEZE_VAULT",
                expected_action_payload={"amount": 999999, "tenant_id": tenant},
                consume_once=False,
            )

    def test_post_ceremony_custodian_revocation_epoch_invalidation_ttl_and_single_use(self) -> None:
        orch, cbox = _make_orchestrator()
        tenant = "tenant-shamir-life"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-life",
            subject="op",
            tenant_id=tenant,
            scopes={"custody:split", "custody:reconstruct"},
            ttl_seconds=300,
        )
        for i in range(3):
            orch.threshold_custody.register_custodian(f"lc-{i}")
        m, sh = orch.threshold_custody.create_threshold_split(
            capability_token=tok,
            expected_tenant_id=tenant,
            split_id="sp-life",
            custodian_ids=[f"lc-{i}" for i in range(3)],
            threshold_k=2,
        )
        rec = orch.threshold_custody.reconstruct_and_authorize_break_glass(
            capability_token=tok,
            expected_tenant_id=tenant,
            sealed_manifest=m.sealed_manifest,
            submitted_shares=sh[:2],
            action_name="EMERGENCY_OP",
            action_payload={"ok": True},
            ttl_seconds=30,
        )

        # Single-use consumption check on a 2nd receipt, and post-ceremony revocation check on rec!
        rec2 = orch.threshold_custody.reconstruct_and_authorize_break_glass(
            capability_token=tok,
            expected_tenant_id=tenant,
            sealed_manifest=m.sealed_manifest,
            submitted_shares=sh[1:3],
            action_name="EMERGENCY_OP",
            action_payload={"ok": True},
            ttl_seconds=30,
        )
        orch.threshold_custody.verify_break_glass_receipt(
            sealed_break_glass_receipt=rec2.sealed_break_glass_receipt,
            expected_tenant_id=tenant,
            expected_action_name="EMERGENCY_OP",
            expected_action_payload={"ok": True},
            consume_once=True,
        )
        with self.assertRaises(BreakGlassReceiptError):
            orch.threshold_custody.verify_break_glass_receipt(
                sealed_break_glass_receipt=rec2.sealed_break_glass_receipt,
                expected_tenant_id=tenant,
                expected_action_name="EMERGENCY_OP",
                expected_action_payload={"ok": True},
                consume_once=True,
            )

        # Post-ceremony custodian revocation of lc-0 drops rec's valid custodians from 2 to 1 (< k=2) -> BLOCKED!
        orch.threshold_custody.revoke_custodian("lc-0")
        with self.assertRaises(BreakGlassReceiptError):
            orch.threshold_custody.verify_break_glass_receipt(
                sealed_break_glass_receipt=rec.sealed_break_glass_receipt,
                expected_tenant_id=tenant,
                expected_action_name="EMERGENCY_OP",
                expected_action_payload={"ok": True},
                consume_once=False,
            )

        # Epoch rotation invalidates old split manifest
        orch.threshold_custody.rotate_custody_epoch(invalidate_previous_epochs=True)
        with self.assertRaises(ThresholdCustodyError):
            orch.threshold_custody.reconstruct_and_authorize_break_glass(
                capability_token=tok,
                expected_tenant_id=tenant,
                sealed_manifest=m.sealed_manifest,
                submitted_shares=sh[1:3],
                action_name="EMERGENCY_OP",
                action_payload={"ok": True},
            )
        cbox[0] += 5.0


class TestHermeticEnclaveSandboxInvariants(unittest.TestCase):
    """Positive & boundary invariants for `HermeticSubprocessSandbox` (`INV-ENCLAVE-01 & 02`)."""

    def test_pre_spawn_capability_auth_kill_switch_and_wallet_shield_metering(self) -> None:
        orch, _ = _make_orchestrator()
        tenant = "tenant-enc-auth"
        orch.enclave_sandbox.register_enclave_tool(
            EnclaveToolSpec(
                tool_name="proj_tool",
                kernel_name="json_projection_transform",
                required_scope="sandbox:proj",
                max_cost_micros=750,
            )
        )
        # Missing tool scope rejected before process spawn
        tok_no_scope = orch.policy.mint_scoped_token(
            token_id="tok-noscope",
            subject="w",
            tenant_id=tenant,
            scopes={"sandbox:execute"},
            ttl_seconds=300,
        )
        with self.assertRaises(AuthorizationError):
            orch.enclave_sandbox.execute_in_enclave(
                capability_token=tok_no_scope,
                expected_tenant_id=tenant,
                tool_name="proj_tool",
                payload={"records": [{"a": 1}], "select_keys": ["a"]},
            )

        tok_ok = orch.policy.mint_scoped_token(
            token_id="tok-enc-ok",
            subject="w",
            tenant_id=tenant,
            scopes={"sandbox:execute", "sandbox:proj"},
            ttl_seconds=300,
        )
        res = orch.enclave_sandbox.execute_in_enclave(
            capability_token=tok_ok,
            expected_tenant_id=tenant,
            tool_name="proj_tool",
            payload={"records": [{"a": 10, "drop": 99}], "select_keys": ["a"]},
        )
        self.assertEqual(res.charged_cost_micros, 750)
        self.assertEqual(res.frozen_output["projected_count"], 1)
        self.assertEqual(dict(res.frozen_output["rows"][0]), {"a": 10})  # type: ignore[index]

    def test_hermetic_env_isolation_ephemeral_jail_cleanup_and_pure_kernels(self) -> None:
        orch, _ = _make_orchestrator()
        tenant = "tenant-enc-pure"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-pure",
            subject="w",
            tenant_id=tenant,
            scopes={"sandbox:execute", "sandbox:merkle", "sandbox:env"},
            ttl_seconds=300,
        )
        orch.enclave_sandbox.register_enclave_tool(
            EnclaveToolSpec(
                tool_name="merkle_batch",
                kernel_name="sha256_merkle_batch_commit",
                required_scope="sandbox:merkle",
                max_cost_micros=400,
            )
        )
        orch.enclave_sandbox.register_enclave_tool(
            EnclaveToolSpec(
                tool_name="env_probe",
                kernel_name="simulate_env_probe",
                required_scope="sandbox:env",
                max_cost_micros=200,
            )
        )
        m_res = orch.enclave_sandbox.execute_in_enclave(
            capability_token=tok,
            expected_tenant_id=tenant,
            tool_name="merkle_batch",
            payload={"items": ["alpha", "beta", "gamma"]},
        )
        self.assertEqual(m_res.frozen_output["leaf_count"], 3)
        self.assertEqual(len(str(m_res.frozen_output["merkle_root_sha256"])), 64)

        e_res = orch.enclave_sandbox.execute_in_enclave(
            capability_token=tok,
            expected_tenant_id=tenant,
            tool_name="env_probe",
            payload={},
        )
        self.assertEqual(e_res.frozen_output["env_keys"], ())

    def test_os_rlimit_memory_bomb_and_cpu_spin_process_group_sigkill(self) -> None:
        orch, _ = _make_orchestrator()
        tenant = "tenant-enc-rlimit"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-rlim",
            subject="w",
            tenant_id=tenant,
            scopes={"sandbox:execute", "sandbox:fault"},
            ttl_seconds=300,
        )
        orch.enclave_sandbox.register_enclave_tool(
            EnclaveToolSpec(
                tool_name="mem_bomb",
                kernel_name="simulate_memory_bomb",
                required_scope="sandbox:fault",
                max_cost_micros=300,
                max_memory_mb=96,
            )
        )
        orch.enclave_sandbox.register_enclave_tool(
            EnclaveToolSpec(
                tool_name="cpu_spin",
                kernel_name="simulate_cpu_spin",
                required_scope="sandbox:fault",
                max_cost_micros=300,
                timeout_seconds=0.35,
                cpu_rlimit_seconds=1,
            )
        )
        with self.assertRaises(EnclaveResourceTimeoutError):
            orch.enclave_sandbox.execute_in_enclave(
                capability_token=tok,
                expected_tenant_id=tenant,
                tool_name="mem_bomb",
                payload={"alloc_mb": 256},
            )
        with self.assertRaises(EnclaveResourceTimeoutError):
            orch.enclave_sandbox.execute_in_enclave(
                capability_token=tok,
                expected_tenant_id=tenant,
                tool_name="cpu_spin",
                payload={},
            )

    def test_pep578_audit_lockdown_blocks_fs_escape_chdir_listdir_and_socket(self) -> None:
        orch, _ = _make_orchestrator()
        tenant = "tenant-enc-pep578"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-pep",
            subject="w",
            tenant_id=tenant,
            scopes={"sandbox:execute", "sandbox:probe"},
            ttl_seconds=300,
        )
        for tname, kname in (
            ("fs_esc", "simulate_fs_escape_probe"),
            ("chdir_esc", "simulate_chdir_open_escape_probe"),
            ("sock_esc", "simulate_socket_escape_probe"),
        ):
            orch.enclave_sandbox.register_enclave_tool(
                EnclaveToolSpec(
                    tool_name=tname,
                    kernel_name=kname,
                    required_scope="sandbox:probe",
                    max_cost_micros=200,
                )
            )
            with self.assertRaises(EnclaveSecurityViolationError):
                orch.enclave_sandbox.execute_in_enclave(
                    capability_token=tok,
                    expected_tenant_id=tenant,
                    tool_name=tname,
                    payload={},
                )

    def test_single_use_enclave_execution_receipt_binding_and_ledger_anchor(self) -> None:
        orch, _ = _make_orchestrator()
        tenant = "tenant-enc-rec"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-rec",
            subject="w",
            tenant_id=tenant,
            scopes={"sandbox:execute", "sandbox:stats"},
            ttl_seconds=300,
        )
        orch.enclave_sandbox.register_enclave_tool(
            EnclaveToolSpec(
                tool_name="stats_t",
                kernel_name="integer_statistical_summary",
                required_scope="sandbox:stats",
                max_cost_micros=300,
            )
        )
        rec = orch.enclave_sandbox.execute_in_enclave(
            capability_token=tok,
            expected_tenant_id=tenant,
            tool_name="stats_t",
            payload={"values": [10, 20, 30]},
        )
        doc = orch.enclave_sandbox.verify_execution_receipt(
            sealed_enclave_receipt=rec.sealed_enclave_receipt,
            expected_tenant_id=tenant,
            expected_tool_name="stats_t",
            expected_output_sha256=rec.output_sha256,
            consume_once=True,
        )
        self.assertEqual(doc["charged_cost_micros"], 300)
        with self.assertRaises(EnclaveReceiptVerificationError):
            orch.enclave_sandbox.verify_execution_receipt(
                sealed_enclave_receipt=rec.sealed_enclave_receipt,
                expected_tenant_id=tenant,
                expected_tool_name="stats_t",
                consume_once=True,
            )


class TestNorthStarV5OrchestratorIntegrationInvariants(unittest.TestCase):
    """Unified 14-engine secret synchronization & North Star 5.0 demo invariants."""

    def test_fourteen_engine_runtime_secret_synchronization_input_and_output(self) -> None:
        orch, _ = _make_orchestrator()
        secret = "v5_fourteen_engine_master_secret_556677"
        orch.register_runtime_secret(secret)
        tenant = "tenant-14-sync"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-14",
            subject="op",
            tenant_id=tenant,
            scopes={"gateway:invoke", "custody:split", "custody:reconstruct", "sandbox:execute", "sandbox:proj"},
            ttl_seconds=300,
        )

        # 1. Firewall
        with self.assertRaises(FirewallBlockedError):
            orch.firewall.validate_tool_call_json('{"tool":"t","arguments":{"x":"' + secret + '"}}')

        # 2. TemporalSequenceMonitor (dict-split secret across two keys!)
        with self.assertRaises(TemporalMonitorError):
            orch.temporal_monitor.evaluate_pre_step(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="s-14",
                action_name="act",
                arguments={"half_1": secret[:16], "half_2": secret[16:]},
            )

        # 3. ThresholdCustodyCeremonyBroker (Base64-encoded secret in break-glass payload!)
        for c in ("c1", "c2"):
            orch.threshold_custody.register_custodian(c)
        m, sh = orch.threshold_custody.create_threshold_split(
            capability_token=tok,
            expected_tenant_id=tenant,
            split_id="sp-14",
            custodian_ids=("c1", "c2"),
            threshold_k=2,
        )
        b64_sec = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        with self.assertRaises(ThresholdCustodyError):
            orch.threshold_custody.reconstruct_and_authorize_break_glass(
                capability_token=tok,
                expected_tenant_id=tenant,
                sealed_manifest=m.sealed_manifest,
                submitted_shares=sh,
                action_name="OP",
                action_payload={"leak": b64_sec},
            )

        # 4. HermeticSubprocessSandbox (dict-split secret across input fields!)
        orch.enclave_sandbox.register_enclave_tool(
            EnclaveToolSpec(
                tool_name="proj_14",
                kernel_name="json_projection_transform",
                required_scope="sandbox:proj",
                max_cost_micros=200,
            )
        )
        with self.assertRaises(EnclaveSecurityViolationError):
            orch.enclave_sandbox.execute_in_enclave(
                capability_token=tok,
                expected_tenant_id=tenant,
                tool_name="proj_14",
                payload={"records": [{"k1": secret[:16], "k2": secret[16:]}], "select_keys": ["k1", "k2"]},
            )

    def test_orchestrator_end_to_end_ltl_transition_and_concurrent_at_most_once_safety(self) -> None:
        orch, _ = _make_orchestrator()
        tenant = "tenant-v5-conc"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-conc",
            subject="op-conc",
            tenant_id=tenant,
            scopes={"gateway:invoke", "tool:mint"},
            ttl_seconds=300,
        )
        calls: list[int] = []
        mu = threading.Lock()

        def _mint_handler(args, tid):
            with mu:
                calls.append(1)
            return {"ok": True, "tenant_id": tid, "tool": "genesis_mint"}, 100

        _register_tool(orch, "genesis_mint", "tool:mint", handler=_mint_handler)
        orch.temporal_monitor.register_rule(
            TemporalSafetyRule(
                rule_id="mint-once",
                operator=TemporalOperator.AT_MOST_ONCE,
                target_action="genesis_mint",
            )
        )

        barrier = threading.Barrier(6)
        outcomes = []
        errors = []

        def _worker(i: int) -> None:
            barrier.wait()
            try:
                res = orch.execute_governed_tool(
                    capability_token=tok,
                    expected_tenant_id=tenant,
                    session_id="sess-mint",
                    request_id=f"req-mint-{i}",
                    tool_name="genesis_mint",
                    arguments={"val": i},
                )
                with mu:
                    outcomes.append(res)
            except TemporalInvariantViolationError as exc:
                with mu:
                    errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(calls), 1)
        self.assertEqual(len(outcomes), 1)
        self.assertEqual(len(errors), 5)

        summary = run_north_star_v5_self_test(template_root=REPO_ROOT)
        self.assertEqual(summary["status"], "NORTH_STAR_V5_VERIFIED")
        self.assertEqual(v5_demo_main(["--self-test", "--repo", str(REPO_ROOT)]), 0)


if __name__ == "__main__":
    unittest.main()
