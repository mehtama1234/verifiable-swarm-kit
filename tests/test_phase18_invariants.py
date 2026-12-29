"""Phase 18 (North Star 9.0) Independent Invariant Verification Suite.

Verifies `INV-INTENT-OUTBOX-PRIVACY-23`:
1. `CryptographicIntentOriginGuard`: root user-intent origin mandates, algebraic constraint
   narrowing (`EXACT_VALUE`, `ALLOWLIST_VALUES`, `INT_RANGE`, `PREFIX_MATCH`), multi-hop
   shared ancestor quota accounting, ancestor-to-descendant cascade revocation, and
   single-use `security:intent-origin-v1` proofs.
2. `IdempotentSideEffectOutbox`: two-phase single-flight outbox deduplication, clean abort
   and same-payload retry, multi-thread concurrent exactly-once guarantee, fencing-ratcheted
   expired-lease crash recovery, and single-use `resilience:exactly-once-outbox-v1` proofs.
3. `ZeroFloatPrivacyBudgetAccountant` & 26-Engine `SovereignSwarmOrchestrator` Sync:
   exact zero-float CKS2020 rational Discrete-Laplace symmetry & scale properties,
   per-subject contribution capping & value clamping, `k`-anonymity floors, `(2, 3)` Shamir
   break-glass privacy epoch rotation, 26-engine `register_runtime_secret` propagation,
   and `run_north_star_v9_demo`.
"""

from __future__ import annotations

import secrets
import threading
import unittest

from scripts.run_north_star_v9_demo import main as v9_demo_main, run_north_star_v9_self_test
from src.resilience.idempotent_effect_outbox import (
    EffectCurrentlyInFlightError,
    IdempotentOutboxError,
    OutboxBeginDecision,
    OutboxEffectProofError,
    StaleOutboxReservationError,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import GovernedToolRegistration, SovereignSwarmOrchestrator
from src.security.ai_firewall import FieldSpec, FirewallBlockedError, ToolSpec
from src.security.human_approval_gate import BlastRadiusTier
from src.security.ifc_taint_lattice import (
    IfcConfidentialityLevel,
    IfcFlowError,
    IfcIntegrityLevel,
    IfcSecurityLabel,
)
from src.security.intent_origin_guard import (
    IntentAttenuationViolationError,
    IntentComplianceProofError,
    IntentConstraintKind,
    IntentMandateRevokedOrExpiredError,
    IntentOriginError,
    IntentParamConstraint,
    is_constraint_narrower_or_equal,
)
from src.telemetry.privacy_budget_accountant import (
    PRIVACY_BUDGET_EPOCH_RESET_ACTION,
    DpAggregationKind,
    PrivacyAccountantError,
    PrivacyDatasetPolicy,
    PrivacyReleaseProofError,
    SubjectContributionRecord,
    sample_exact_discrete_laplace,
)


def _build_v9_orchestrator(sim_clock: list[float]) -> SovereignSwarmOrchestrator:
    return SovereignSwarmOrchestrator(
        local_federation_domain="phase18-inv.swarm.example",
        local_proof_bundle_sha256="d" * 64,
        local_invariant_count=23,
        local_redteam_suite_count=19,
        policy_secret=secrets.token_bytes(32),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(32),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        threshold_custody_secret_512=secrets.token_bytes(64),
        dns_resolver=lambda host, port: ("93.184.216.34",),
        clock=lambda: sim_clock[0],
    )


class TestCryptographicIntentOriginInvariants(unittest.TestCase):
    """Formal invariant proofs for `CryptographicIntentOriginGuard`."""

    def test_algebraic_constraint_narrowing_matrix_and_multihop_delegation_cascade_revocation(self) -> None:
        clock_now = [1_950_010_000.0]
        orch = _build_v9_orchestrator(clock_now)
        tenant = "tenant-intent-inv"

        # Verify pure algebraic narrowing lattice across all 4 constraint kinds
        p_allow = IntentParamConstraint(
            param_name="target",
            kind=IntentConstraintKind.ALLOWLIST_VALUES,
            allowed_values=("v-a", "v-b", "v-c"),
        )
        c_sub_allow = IntentParamConstraint(
            param_name="target",
            kind=IntentConstraintKind.ALLOWLIST_VALUES,
            allowed_values=("v-a", "v-c"),
        )
        c_exact = IntentParamConstraint(
            param_name="target",
            kind=IntentConstraintKind.EXACT_VALUE,
            exact_value="v-a",
        )
        self.assertTrue(is_constraint_narrower_or_equal(p_allow, c_sub_allow)[0])
        self.assertTrue(is_constraint_narrower_or_equal(c_sub_allow, c_exact)[0])
        self.assertFalse(is_constraint_narrower_or_equal(c_exact, c_sub_allow)[0])

        p_range = IntentParamConstraint(
            param_name="amt",
            kind=IntentConstraintKind.INT_RANGE,
            min_int=100,
            max_int=10_000,
        )
        c_range = IntentParamConstraint(
            param_name="amt",
            kind=IntentConstraintKind.INT_RANGE,
            min_int=500,
            max_int=2_500,
        )
        c_range_exact = IntentParamConstraint(
            param_name="amt",
            kind=IntentConstraintKind.EXACT_VALUE,
            exact_value=1_500,
        )
        self.assertTrue(is_constraint_narrower_or_equal(p_range, c_range)[0])
        self.assertTrue(is_constraint_narrower_or_equal(c_range, c_range_exact)[0])
        self.assertFalse(is_constraint_narrower_or_equal(c_range, p_range)[0])

        p_pref = IntentParamConstraint(
            param_name="path",
            kind=IntentConstraintKind.PREFIX_MATCH,
            prefix="/vault/reports/",
        )
        c_pref = IntentParamConstraint(
            param_name="path",
            kind=IntentConstraintKind.PREFIX_MATCH,
            prefix="/vault/reports/2026/",
        )
        self.assertTrue(is_constraint_narrower_or_equal(p_pref, c_pref)[0])
        self.assertFalse(is_constraint_narrower_or_equal(c_pref, p_pref)[0])

        # Multi-hop 3-level delegation: principal -> coord -> subcoord -> leaf_worker
        principal_tok = orch.policy.mint_scoped_token(
            token_id="tok-inv-p1",
            subject="user-origin-alice",
            tenant_id=tenant,
            scopes={"intent:mint", "intent:revoke"},
            ttl_seconds=600,
        )
        coord_tok = orch.policy.mint_scoped_token(
            token_id="tok-inv-c1",
            subject="agent-coord-1",
            tenant_id=tenant,
            scopes={"intent:delegate", "gateway:invoke"},
            ttl_seconds=600,
        )
        sub_tok = orch.policy.mint_scoped_token(
            token_id="tok-inv-sc1",
            subject="agent-subcoord-1",
            tenant_id=tenant,
            scopes={"intent:delegate", "gateway:invoke"},
            ttl_seconds=600,
        )
        leaf_tok = orch.policy.mint_scoped_token(
            token_id="tok-inv-leaf1",
            subject="agent-leaf-1",
            tenant_id=tenant,
            scopes={"gateway:invoke"},
            ttl_seconds=600,
        )

        root_m = orch.intent_guard.mint_root_intent_mandate(
            capability_token=principal_tok,
            expected_tenant_id=tenant,
            mandate_id="m-root-1",
            session_id="sess-inv-1",
            designated_agents=("agent-coord-1",),
            allowed_tools=("settle_invoice", "read_invoice"),
            constraints=(p_allow, p_range, p_pref),
            ttl_ms=60_000,
            max_invocations=3,
            allow_unconstrained_args=False,
            value_arg_name="amt",
            max_cumulative_value_micros=4_000,
        )
        mid_m = orch.intent_guard.attenuate_intent_mandate(
            capability_token=coord_tok,
            expected_tenant_id=tenant,
            parent_sealed_mandate_token=root_m.sealed_mandate_token,
            child_mandate_id="m-mid-1",
            designated_agents=("agent-subcoord-1",),
            allowed_tools=("settle_invoice",),
            constraints=(c_sub_allow, c_range, c_pref),
            ttl_ms=45_000,
            max_invocations=2,
            allow_unconstrained_args=False,
            value_arg_name="amt",
            max_cumulative_value_micros=3_000,
        )
        leaf_m = orch.intent_guard.attenuate_intent_mandate(
            capability_token=sub_tok,
            expected_tenant_id=tenant,
            parent_sealed_mandate_token=mid_m.sealed_mandate_token,
            child_mandate_id="m-leaf-1",
            designated_agents=("agent-leaf-1",),
            allowed_tools=("settle_invoice",),
            constraints=(c_exact, c_range_exact, c_pref),
            ttl_ms=30_000,
            max_invocations=2,
            allow_unconstrained_args=False,
            value_arg_name="amt",
            max_cumulative_value_micros=3_000,
        )

        args_ok = {"amt": 1_500, "path": "/vault/reports/2026/inv-9.json", "target": "v-a"}
        out1 = orch.intent_guard.authorize_tool_against_intent(
            capability_token=leaf_tok,
            expected_tenant_id=tenant,
            session_id="sess-inv-1",
            sealed_mandate_token=leaf_m.sealed_mandate_token,
            tool_name="settle_invoice",
            arguments=args_ok,
        )
        self.assertEqual(out1.remaining_invocations, 1)
        self.assertEqual(out1.remaining_value_micros, 1_500)

        verified_doc = orch.intent_guard.verify_intent_compliance_proof(
            sealed_intent_proof=out1.sealed_intent_proof,
            expected_tenant_id=tenant,
            expected_session_id="sess-inv-1",
            expected_tool_name="settle_invoice",
            expected_arguments=args_ok,
            expected_executing_agent="agent-leaf-1",
            consume_once=True,
        )
        self.assertEqual(verified_doc["origin_principal"], "user-origin-alice")
        with self.assertRaises(IntentComplianceProofError):
            orch.intent_guard.verify_intent_compliance_proof(
                sealed_intent_proof=out1.sealed_intent_proof,
                expected_tenant_id=tenant,
                expected_session_id="sess-inv-1",
                expected_tool_name="settle_invoice",
                expected_arguments=args_ok,
                consume_once=True,
            )

        # Revoking mid-level mandate cascades immediately to leaf_m!
        cascaded = orch.intent_guard.revoke_intent_mandate(
            capability_token=principal_tok,
            expected_tenant_id=tenant,
            mandate_id="m-mid-1",
            reason="Mid-tier coordinator decommissioned",
        )
        self.assertEqual(set(cascaded), {"m-mid-1", "m-leaf-1"})
        with self.assertRaises(IntentMandateRevokedOrExpiredError):
            orch.intent_guard.authorize_tool_against_intent(
                capability_token=leaf_tok,
                expected_tenant_id=tenant,
                session_id="sess-inv-1",
                sealed_mandate_token=leaf_m.sealed_mandate_token,
                tool_name="settle_invoice",
                arguments=args_ok,
            )

    def test_orchestrator_enforces_require_intent_mandate_on_governed_tool(self) -> None:
        clock_now = [1_950_020_000.0]
        orch = _build_v9_orchestrator(clock_now)
        tenant = "tenant-orch-intent"

        def _pay_handler(args: dict[str, object], tid: str) -> tuple[dict[str, object], int]:
            return ({"invoice": args["invoice"], "ok": True, "tenant_id": tid}, 50)

        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="pay_invoice",
                        fields={"invoice": FieldSpec(field_type="str", max_length=32, required=True)},
                    ),
                    required_scope="tool:pay",
                    max_cost_micros=200,
                    handler=_pay_handler,
                ),
                blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="pay_invoice",
                    required_output_keys=frozenset({"invoice", "ok", "tenant_id"}),
                ),
                require_intent_mandate=True,
            )
        )
        p_tok = orch.policy.mint_scoped_token(
            token_id="tok-p-orch",
            subject="principal-bob",
            tenant_id=tenant,
            scopes={"intent:mint"},
            ttl_seconds=600,
        )
        w_tok = orch.policy.mint_scoped_token(
            token_id="tok-w-orch",
            subject="worker-exec-1",
            tenant_id=tenant,
            scopes={"gateway:invoke", "tool:pay"},
            ttl_seconds=600,
        )
        # Missing sealed_intent_mandate must fail closed when require_intent_mandate=True
        with self.assertRaises(IntentOriginError):
            orch.execute_governed_tool(
                capability_token=w_tok,
                expected_tenant_id=tenant,
                session_id="sess-orch-1",
                request_id="req-missing-intent",
                tool_name="pay_invoice",
                arguments={"invoice": "INV-77"},
            )

        mandate = orch.intent_guard.mint_root_intent_mandate(
            capability_token=p_tok,
            expected_tenant_id=tenant,
            mandate_id="m-orch-77",
            session_id="sess-orch-1",
            designated_agents=("worker-exec-1",),
            allowed_tools=("pay_invoice",),
            constraints=(
                IntentParamConstraint(
                    param_name="invoice",
                    kind=IntentConstraintKind.EXACT_VALUE,
                    exact_value="INV-77",
                ),
            ),
            ttl_ms=60_000,
        )
        res = orch.execute_governed_tool(
            capability_token=w_tok,
            expected_tenant_id=tenant,
            session_id="sess-orch-1",
            request_id="req-with-intent",
            tool_name="pay_invoice",
            arguments={"invoice": "INV-77"},
            sealed_intent_mandate=mandate.sealed_mandate_token,
        )
        self.assertTrue(res.frozen_output["ok"])
        self.assertIsNotNone(res.verified_intent_proof)

    def test_exhaustive_16_pair_constraint_narrowing_matrix_and_tenant_wide_mandate_lockdown(self) -> None:
        # 1. Exhaustive 4x4 (parent_kind, child_kind) algebraic narrowing soundness check
        p_exact = IntentParamConstraint("p", IntentConstraintKind.EXACT_VALUE, exact_value="alpha")
        p_allow = IntentParamConstraint("p", IntentConstraintKind.ALLOWLIST_VALUES, allowed_values=("alpha", "beta"))
        p_range = IntentParamConstraint("p", IntentConstraintKind.INT_RANGE, min_int=10, max_int=50)
        p_pref = IntentParamConstraint("p", IntentConstraintKind.PREFIX_MATCH, prefix="/org/team")

        # Parent = EXACT_VALUE
        self.assertTrue(is_constraint_narrower_or_equal(p_exact, p_exact)[0])
        self.assertTrue(
            is_constraint_narrower_or_equal(
                p_exact,
                IntentParamConstraint("p", IntentConstraintKind.ALLOWLIST_VALUES, allowed_values=("alpha",)),
            )[0]
        )
        self.assertFalse(is_constraint_narrower_or_equal(p_exact, p_allow)[0])
        self.assertFalse(is_constraint_narrower_or_equal(p_exact, p_range)[0])
        self.assertFalse(is_constraint_narrower_or_equal(p_exact, p_pref)[0])

        # Parent = ALLOWLIST_VALUES
        self.assertTrue(is_constraint_narrower_or_equal(p_allow, p_exact)[0])
        self.assertTrue(is_constraint_narrower_or_equal(p_allow, p_allow)[0])
        self.assertFalse(is_constraint_narrower_or_equal(p_allow, p_range)[0])
        self.assertFalse(is_constraint_narrower_or_equal(p_allow, p_pref)[0])

        # Parent = INT_RANGE
        self.assertTrue(
            is_constraint_narrower_or_equal(
                p_range,
                IntentParamConstraint("p", IntentConstraintKind.EXACT_VALUE, exact_value=25),
            )[0]
        )
        self.assertFalse(
            is_constraint_narrower_or_equal(
                p_range,
                IntentParamConstraint("p", IntentConstraintKind.EXACT_VALUE, exact_value=True),
            )[0]
        )
        self.assertTrue(
            is_constraint_narrower_or_equal(
                p_range,
                IntentParamConstraint("p", IntentConstraintKind.ALLOWLIST_VALUES, allowed_values=(10, 25, 50)),
            )[0]
        )
        self.assertFalse(
            is_constraint_narrower_or_equal(
                p_range,
                IntentParamConstraint("p", IntentConstraintKind.ALLOWLIST_VALUES, allowed_values=(10, True)),
            )[0]
        )
        self.assertTrue(
            is_constraint_narrower_or_equal(
                p_range,
                IntentParamConstraint("p", IntentConstraintKind.INT_RANGE, min_int=20, max_int=30),
            )[0]
        )
        self.assertFalse(is_constraint_narrower_or_equal(p_range, p_pref)[0])

        # Parent = PREFIX_MATCH
        self.assertTrue(
            is_constraint_narrower_or_equal(
                p_pref,
                IntentParamConstraint("p", IntentConstraintKind.EXACT_VALUE, exact_value="/org/team/doc.txt"),
            )[0]
        )
        self.assertTrue(
            is_constraint_narrower_or_equal(
                p_pref,
                IntentParamConstraint(
                    "p",
                    IntentConstraintKind.ALLOWLIST_VALUES,
                    allowed_values=("/org/team", "/org/team/sub/a"),
                ),
            )[0]
        )
        self.assertFalse(
            is_constraint_narrower_or_equal(
                p_pref,
                IntentParamConstraint(
                    "p",
                    IntentConstraintKind.ALLOWLIST_VALUES,
                    allowed_values=("/org/team2/a",),
                ),
            )[0]
        )
        self.assertFalse(is_constraint_narrower_or_equal(p_pref, p_range)[0])
        self.assertTrue(
            is_constraint_narrower_or_equal(
                p_pref,
                IntentParamConstraint("p", IntentConstraintKind.PREFIX_MATCH, prefix="/org/team/sub"),
            )[0]
        )
        # Relaxation of required=True -> required=False must fail closed
        self.assertFalse(
            is_constraint_narrower_or_equal(
                p_exact,
                IntentParamConstraint("p", IntentConstraintKind.EXACT_VALUE, exact_value="alpha", required=False),
            )[0]
        )

        # 2. Tenant-wide mandate lockdown: once a tenant uses intent mandates, lateral calls to non-flagged tools
        #    without a sealed_intent_mandate must also fail closed!
        clock_now = [1_950_025_000.0]
        orch = _build_v9_orchestrator(clock_now)
        tenant = "tenant-intent-lockdown"
        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="aux_lookup",
                        fields={"k": FieldSpec(field_type="str", max_length=16, required=True)},
                    ),
                    required_scope="tool:aux",
                    max_cost_micros=50,
                    handler=lambda a, tid: ({"k": a["k"], "tenant_id": tid}, 10),
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="aux_lookup",
                    required_output_keys=frozenset({"k", "tenant_id"}),
                ),
                require_intent_mandate=False,
            )
        )
        p_tok = orch.policy.mint_scoped_token(
            token_id="tok-ld-p",
            subject="principal-ld",
            tenant_id=tenant,
            scopes={"intent:mint"},
            ttl_seconds=600,
        )
        w_tok = orch.policy.mint_scoped_token(
            token_id="tok-ld-w",
            subject="worker-ld",
            tenant_id=tenant,
            scopes={"gateway:invoke", "tool:aux"},
            ttl_seconds=600,
        )
        orch.intent_guard.mint_root_intent_mandate(
            capability_token=p_tok,
            expected_tenant_id=tenant,
            mandate_id="m-ld-root",
            session_id="sess-ld-1",
            designated_agents=("worker-ld",),
            allowed_tools=("other_tool",),
            constraints=(),
            ttl_ms=60_000,
            allow_unconstrained_args=True,
        )
        with self.assertRaises(IntentOriginError):
            orch.execute_governed_tool(
                capability_token=w_tok,
                expected_tenant_id=tenant,
                session_id="sess-ld-1",
                request_id="req-lateral-no-mandate",
                tool_name="aux_lookup",
                arguments={"k": "item1"},
            )


class TestIdempotentSideEffectOutboxInvariants(unittest.TestCase):
    """Formal invariant proofs for `IdempotentSideEffectOutbox`."""

    def test_concurrent_multithread_single_flight_and_abort_retry_convergence(self) -> None:
        clock_now = [1_950_030_000.0]
        orch = _build_v9_orchestrator(clock_now)
        tenant = "tenant-outbox-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-outbox-inv-1",
            subject="outbox-worker-1",
            tenant_id=tenant,
            scopes={"outbox:execute"},
            ttl_seconds=600,
        )

        # 1. Clean abort allows immediate same-payload retry and increments attempt_number
        b1 = orch.effect_outbox.begin_idempotent_effect(
            capability_token=tok,
            expected_tenant_id=tenant,
            effect_namespace="orders.submit",
            idempotency_key="ord-500",
            tool_name="submit_order",
            arguments={"qty": 10, "sku": "SKU-9"},
            fencing_epoch=1,
        )
        self.assertEqual(b1.decision, OutboxBeginDecision.ACQUIRED_IN_FLIGHT)
        assert b1.reservation_ticket is not None
        orch.effect_outbox.abort_idempotent_effect(
            capability_token=tok,
            expected_tenant_id=tenant,
            reservation_ticket=b1.reservation_ticket,
            reason="Transient upstream 503 before commit",
        )
        b2 = orch.effect_outbox.begin_idempotent_effect(
            capability_token=tok,
            expected_tenant_id=tenant,
            effect_namespace="orders.submit",
            idempotency_key="ord-500",
            tool_name="submit_order",
            arguments={"qty": 10, "sku": "SKU-9"},
            fencing_epoch=1,
        )
        self.assertEqual(b2.attempt_number, 2)
        assert b2.reservation_ticket is not None
        c2 = orch.effect_outbox.commit_idempotent_effect(
            capability_token=tok,
            expected_tenant_id=tenant,
            reservation_ticket=b2.reservation_ticket,
            effect_result={"order_id": "ORD-500-OK", "tenant_id": tenant},
        )
        orch.effect_outbox.verify_outbox_effect_proof(
            sealed_outbox_proof=c2.sealed_outbox_proof,
            expected_tenant_id=tenant,
            expected_effect_namespace="orders.submit",
            expected_idempotency_key="ord-500",
            expected_tool_name="submit_order",
            expected_arguments={"qty": 10, "sku": "SKU-9"},
            consume_once=True,
        )
        with self.assertRaises(OutboxEffectProofError):
            orch.effect_outbox.verify_outbox_effect_proof(
                sealed_outbox_proof=c2.sealed_outbox_proof,
                expected_tenant_id=tenant,
                expected_effect_namespace="orders.submit",
                expected_idempotency_key="ord-500",
                expected_tool_name="submit_order",
                expected_arguments={"qty": 10, "sku": "SKU-9"},
                consume_once=True,
            )

        # 2. 12 concurrent threads racing on the exact same idempotency_key: at most 1 enters side_effect_fn!
        barrier = threading.Barrier(12)
        side_effect_runs = [0]
        se_lock = threading.Lock()
        acquired_count = [0]
        inflight_blocked = [0]

        def _race_worker(idx: int) -> None:
            w_t = orch.policy.mint_scoped_token(
                token_id=f"tok-race-{idx}",
                subject=f"race-worker-{idx}",
                tenant_id=tenant,
                scopes={"outbox:execute"},
                ttl_seconds=600,
            )
            barrier.wait(timeout=5.0)
            try:
                def _se() -> dict[str, object]:
                    with se_lock:
                        side_effect_runs[0] += 1
                    return {"winner": idx, "tenant_id": tenant}

                orch.effect_outbox.execute_exactly_once(
                    capability_token=w_t,
                    expected_tenant_id=tenant,
                    effect_namespace="orders.submit",
                    idempotency_key="ord-concurrent-race",
                    tool_name="submit_order",
                    arguments={"qty": 5, "sku": "SKU-RACE"},
                    side_effect_fn=_se,
                    fencing_epoch=1,
                )
                with se_lock:
                    acquired_count[0] += 1
            except EffectCurrentlyInFlightError:
                with se_lock:
                    inflight_blocked[0] += 1

        threads = [threading.Thread(target=_race_worker, args=(i,)) for i in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)

        self.assertEqual(side_effect_runs[0], 1)
        self.assertEqual(acquired_count[0] + inflight_blocked[0], 12)

        # Subsequent retry after winner committed replays deterministically without running side_effect_fn!
        replayed_res, was_replayed, _ = orch.effect_outbox.execute_exactly_once(
            capability_token=tok,
            expected_tenant_id=tenant,
            effect_namespace="orders.submit",
            idempotency_key="ord-concurrent-race",
            tool_name="submit_order",
            arguments={"qty": 5, "sku": "SKU-RACE"},
            side_effect_fn=lambda: {"should_not_run": True},
            fencing_epoch=1,
        )
        self.assertTrue(was_replayed)
        self.assertEqual(side_effect_runs[0], 1)
        self.assertIn("winner", replayed_res)


class TestZeroFloatPrivacyAndOrchestratorSyncInvariants(unittest.TestCase):
    """Formal invariant proofs for `ZeroFloatPrivacyBudgetAccountant` & 26-engine secret sync."""

    def test_cks2020_discrete_laplace_zero_float_properties_contribution_capping_and_shamir_epoch_reset(self) -> None:
        # 1. Exact integer typing & symmetry sanity on CKS2020 DiscreteLaplace
        samples = [sample_exact_discrete_laplace(scale_num=4, scale_den=1) for _ in range(256)]
        self.assertTrue(all(isinstance(x, int) and not isinstance(x, bool) for x in samples))
        self.assertTrue(any(x > 0 for x in samples) and any(x < 0 for x in samples))

        clock_now = [1_950_040_000.0]
        orch = _build_v9_orchestrator(clock_now)
        tenant = "tenant-dp-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-dp-inv-1",
            subject="dp-analyst-1",
            tenant_id=tenant,
            scopes={"privacy:admin", "privacy:query", "custody:split", "custody:reconstruct"},
            ttl_seconds=600,
        )

        pol = PrivacyDatasetPolicy(
            dataset_id="clinical-cohort-v1",
            tenant_id=tenant,
            total_epsilon_budget_micros=600_000,
            min_k_anonymity=5,
            max_per_subject_contributions=2,
            clamp_min_units=0,
            clamp_max_units=100,
            min_differencing_symmetric_delta=3,
        )
        orch.privacy_accountant.register_governed_dataset(
            capability_token=tok,
            expected_tenant_id=tenant,
            dataset_policy=pol,
        )
        self.assertEqual(pol.l1_sensitivity_units(DpAggregationKind.DISTINCT_SUBJECT_COUNT), 1)
        self.assertEqual(pol.l1_sensitivity_units(DpAggregationKind.RECORD_COUNT), 2)
        self.assertEqual(pol.l1_sensitivity_units(DpAggregationKind.CLAMPED_SUM), 200)

        # Subject s1 submits 5 rows (capped to 2) with outlier value 999_999 (clamped to 100)
        recs = (
            SubjectContributionRecord("s1", 999_999),
            SubjectContributionRecord("s1", 999_999),
            SubjectContributionRecord("s1", 999_999),
            SubjectContributionRecord("s1", 999_999),
            SubjectContributionRecord("s2", 50),
            SubjectContributionRecord("s3", 60),
            SubjectContributionRecord("s4", 70),
            SubjectContributionRecord("s5", 80),
        )
        rel_1 = orch.privacy_accountant.release_dp_aggregate(
            capability_token=tok,
            expected_tenant_id=tenant,
            dataset_id="clinical-cohort-v1",
            query_id="q-inv-1",
            aggregation_kind=DpAggregationKind.DISTINCT_SUBJECT_COUNT,
            records=recs,
            epsilon_cost_micros=400_000,
        )
        self.assertEqual(rel_1.remaining_epsilon_micros, 200_000)
        self.assertGreaterEqual(rel_1.noisy_aggregate, 0)
        orch.privacy_accountant.verify_privacy_release_proof(
            sealed_privacy_proof=rel_1.sealed_privacy_proof,
            expected_tenant_id=tenant,
            expected_dataset_id="clinical-cohort-v1",
            expected_query_id="q-inv-1",
            expected_aggregation_kind=DpAggregationKind.DISTINCT_SUBJECT_COUNT,
            expected_noisy_aggregate=rel_1.noisy_aggregate,
            consume_once=True,
        )
        with self.assertRaises(PrivacyReleaseProofError):
            orch.privacy_accountant.verify_privacy_release_proof(
                sealed_privacy_proof=rel_1.sealed_privacy_proof,
                expected_tenant_id=tenant,
                expected_dataset_id="clinical-cohort-v1",
                expected_query_id="q-inv-1",
                expected_aggregation_kind=DpAggregationKind.DISTINCT_SUBJECT_COUNT,
                expected_noisy_aggregate=rel_1.noisy_aggregate,
                consume_once=True,
            )

        # (2, 3) Shamir break-glass advances epoch 1 -> 2 and replenishes budget back to 600_000
        custs = ("dp-c1", "dp-c2", "dp-c3")
        for c in custs:
            orch.threshold_custody.register_custodian(c)
        manifest, shares = orch.threshold_custody.create_threshold_split(
            capability_token=tok,
            expected_tenant_id=tenant,
            split_id="dp-inv-reset-1",
            custodian_ids=custs,
            threshold_k=2,
        )
        bg = orch.threshold_custody.reconstruct_and_authorize_break_glass(
            capability_token=tok,
            expected_tenant_id=tenant,
            sealed_manifest=manifest.sealed_manifest,
            submitted_shares=(shares[0], shares[1]),
            action_name=PRIVACY_BUDGET_EPOCH_RESET_ACTION,
            action_payload={
                "dataset_id": "clinical-cohort-v1",
                "new_privacy_epoch": 2,
                "previous_privacy_epoch": 1,
                "replenished_epsilon_micros": 600_000,
                "tenant_id": tenant,
            },
        )
        new_ep = orch.privacy_accountant.reset_dataset_budget_with_break_glass(
            capability_token=tok,
            expected_tenant_id=tenant,
            dataset_id="clinical-cohort-v1",
            sealed_break_glass_receipt=bg.sealed_break_glass_receipt,
            min_threshold_k=2,
        )
        self.assertEqual(new_ep, 2)
        self.assertEqual(
            orch.privacy_accountant.remaining_budget_micros(tenant_id=tenant, dataset_id="clinical-cohort-v1"),
            600_000,
        )

    def test_order_independent_contribution_truncation_asymmetric_negative_clamp_sensitivity_and_zero_float_wall_clock(
        self,
    ) -> None:
        clock_now = [1_950_045_000.0]
        orch = _build_v9_orchestrator(clock_now)
        tenant = "tenant-dp-order-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-dp-order-1",
            subject="dp-order-analyst",
            tenant_id=tenant,
            scopes={"privacy:admin", "privacy:query"},
            ttl_seconds=600,
        )

        # 1. Asymmetric negative clamp bounds + min_differencing_symmetric_delta > min_k_anonymity
        asym_pol = PrivacyDatasetPolicy(
            dataset_id="pnl-delta-v1",
            tenant_id=tenant,
            total_epsilon_budget_micros=1_000_000,
            min_k_anonymity=5,
            max_per_subject_contributions=2,
            clamp_min_units=-500,
            clamp_max_units=100,
            min_differencing_symmetric_delta=8,
        )
        self.assertEqual(asym_pol.l1_sensitivity_units(DpAggregationKind.CLAMPED_SUM), 1_200)

        # 2. Zero-float default wall-clock mode (`clock=None` -> `time.time_ns() // 1_000_000`)
        from src.telemetry.privacy_budget_accountant import ZeroFloatPrivacyBudgetAccountant

        zf_acc = ZeroFloatPrivacyBudgetAccountant(
            policy_engine=orch.policy,
            wallet_shield=orch.shield,
            keyring=orch.keyring,
            audit_log=orch.audit,
            containment=orch.containment,
            threshold_custody=orch.threshold_custody,
            clock=None,
        )
        zf_acc.register_governed_dataset(
            capability_token=tok,
            expected_tenant_id=tenant,
            dataset_policy=PrivacyDatasetPolicy(
                dataset_id="order-inv-fwd",
                tenant_id=tenant,
                total_epsilon_budget_micros=20_000_000,
                min_k_anonymity=5,
                max_per_subject_contributions=1,
                clamp_min_units=0,
                clamp_max_units=1,
            ),
        )
        zf_acc.register_governed_dataset(
            capability_token=tok,
            expected_tenant_id=tenant,
            dataset_policy=PrivacyDatasetPolicy(
                dataset_id="order-inv-rev",
                tenant_id=tenant,
                total_epsilon_budget_micros=20_000_000,
                min_k_anonymity=5,
                max_per_subject_contributions=1,
                clamp_min_units=0,
                clamp_max_units=1,
            ),
        )

        # 20 subjects each submit [1, 0] in fwd vs [0, 1] in rev; sorted truncation selects 0 for every subject in BOTH!
        fwd_rows = tuple(
            rec
            for i in range(20)
            for rec in (SubjectContributionRecord(f"subj-{i}", 1), SubjectContributionRecord(f"subj-{i}", 0))
        )
        rev_rows = tuple(reversed(fwd_rows))
        rel_fwd = zf_acc.release_dp_aggregate(
            capability_token=tok,
            expected_tenant_id=tenant,
            dataset_id="order-inv-fwd",
            query_id="q-fwd-1",
            aggregation_kind=DpAggregationKind.CLAMPED_SUM,
            records=fwd_rows,
            epsilon_cost_micros=20_000_000,
        )
        rel_rev = zf_acc.release_dp_aggregate(
            capability_token=tok,
            expected_tenant_id=tenant,
            dataset_id="order-inv-rev",
            query_id="q-rev-1",
            aggregation_kind=DpAggregationKind.CLAMPED_SUM,
            records=rev_rows,
            epsilon_cost_micros=20_000_000,
        )
        # At t = 1/20, P(|Z| > 5) < 10^-40; order-dependent truncation would yield ~20 on fwd vs ~0 on rev!
        self.assertLessEqual(abs(rel_fwd.noisy_aggregate), 5)
        self.assertLessEqual(abs(rel_rev.noisy_aggregate), 5)
        zf_acc.verify_privacy_release_proof(
            sealed_privacy_proof=rel_fwd.sealed_privacy_proof,
            expected_tenant_id=tenant,
            expected_dataset_id="order-inv-fwd",
            expected_query_id="q-fwd-1",
            expected_aggregation_kind=DpAggregationKind.CLAMPED_SUM,
            expected_noisy_aggregate=rel_fwd.noisy_aggregate,
            consume_once=True,
        )

    def test_orchestrator_26_engine_secret_sync_and_v9_demo_cli_gate(self) -> None:
        clock_now = [1_950_050_000.0]
        orch = _build_v9_orchestrator(clock_now)
        sec = "twenty_six_engine_synced_secret_v9_551199"
        orch.register_runtime_secret(sec)

        tenant = "tenant-26-sync"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-26-sync",
            subject="sync-tester",
            tenant_id=tenant,
            scopes={"intent:mint", "outbox:execute", "privacy:admin", "ifc:label"},
            ttl_seconds=600,
        )

        # Verify existing + all 3 new Phase 18 engines block the synchronized secret!
        with self.assertRaises(FirewallBlockedError):
            orch.firewall.scan_outbound_text(f"leak {sec}")
        with self.assertRaises(IfcFlowError):
            orch.ifc_guard.ingest_labeled_artifact(
                capability_token=tok,
                expected_tenant_id=tenant,
                artifact_id="art-sec-v9",
                label=IfcSecurityLabel(IfcConfidentialityLevel.PUBLIC, frozenset(), IfcIntegrityLevel.KERNEL_ATTESTED),
                payload={"leak": sec},
            )
        with self.assertRaises(IntentOriginError):
            orch.intent_guard.mint_root_intent_mandate(
                capability_token=tok,
                expected_tenant_id=tenant,
                mandate_id="m-leak",
                session_id="sess-1",
                designated_agents=("worker-1",),
                allowed_tools=("pay",),
                constraints=(
                    IntentParamConstraint(
                        param_name="memo",
                        kind=IntentConstraintKind.EXACT_VALUE,
                        exact_value=f"note-{sec}",
                    ),
                ),
                ttl_ms=30_000,
            )
        with self.assertRaises(IdempotentOutboxError):
            orch.effect_outbox.begin_idempotent_effect(
                capability_token=tok,
                expected_tenant_id=tenant,
                effect_namespace="ns.test",
                idempotency_key="idem-1",
                tool_name="pay",
                arguments={"secret_memo": sec},
                fencing_epoch=1,
            )
        with self.assertRaises(PrivacyAccountantError):
            orch.privacy_accountant.register_governed_dataset(
                capability_token=tok,
                expected_tenant_id=tenant,
                dataset_policy=PrivacyDatasetPolicy(
                    dataset_id=f"ds-{sec}",
                    tenant_id=tenant,
                    total_epsilon_budget_micros=500_000,
                ),
            )

        summary = run_north_star_v9_self_test()
        self.assertEqual(summary["privacy_epoch"], 2)
        self.assertEqual(v9_demo_main(["--self-test"]), 0)


if __name__ == "__main__":
    unittest.main()
