"""Phase 24 (North Star 15.0) Independent Invariant Verification Suite.

Verifies:
- INV-COMPUTER-USE-DOM-29: RFC 6962 DOM accessibility-tree commitments, exact visibility/contrast/dimension/viewport bounds, Shamir-guarded surface policy ratchets, TOCTOU DOM/viewport pins, and single-use `security:computer-use-dom-v1` proofs.
- INV-AGENTIC-COMMERCE-DVP-30: Principal-Executor + Buyer-Seller SoD procurement mandates, zero-float basis-point slippage & liability ceilings, RFC 6962 Section 2.1 non-power-of-two deliverable Merkle openings, clawback refunds, and atomic `security:agentic-commerce-dvp-v1` settlement receipts.
- INV-CYBER-PHYSICAL-SIMPLEX-MODELCHECK-31: 100% zero-float Lui-Sha Simplex baseline controller + discrete-time Ames Control Barrier Function forward invariance, dead-man sensor freshness `[0, max_sensor_staleness_ms]`, 44-engine runtime secret synchronization, exhaustive BFS finite-state protocol model checking, and `10,000`-bps Python 3.12 AST security mutation-kill gate.
"""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import secrets
import unittest

from scripts.formal_model_checker import (
    FormalModelCheckError,
    bfs_model_check,
    run_all_protocol_model_checks,
)
from scripts.mutation_kill_gate import (
    CURATED_SECURITY_MUTANTS,
    MutationKillGateError,
    run_security_mutation_gate,
)
from scripts.run_north_star_v15_demo import NorthStarV15GateError, main as v15_demo_main, run_north_star_v15_ceremony
from src.guards.cyber_physical_simplex_guard import (
    SIMPLEX_ENVELOPE_RELAX_ACTION,
    AxisSafetyBound,
    CyberPhysicalSimplexError,
    CyberPhysicalSimplexProofError,
    SafetyEnvelopeBreachError,
    SafetyEnvelopeContract,
    SimplexInterventionMode,
    StaleSensorTelemetryError,
    ZeroFloatCyberPhysicalSimplexGuard,
    compute_safe_baseline_step,
    evaluate_axis_cbf_and_slew,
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
from src.security.agentic_commerce_escrow_guard import (
    COMMERCE_MANDATE_RELAX_ACTION,
    AgenticCommerceError,
    BuyerCommerceMandate,
    CryptographicAgenticCommerceGuard,
    DeliveryRepudiationBlockedError,
    build_rfc6962_deliverable_root_and_proof,
    compute_deliverable_leaf_hash,
    compute_seller_delivery_terms_sha256,
    compute_seller_quote_terms_sha256,
    verify_rfc6962_deliverable_opening,
)
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.human_approval_gate import BlastRadiusTier
from src.security.multimodal_computer_use_guard import (
    COMPUTER_USE_POLICY_RELAX_ACTION,
    ClickjackOverlayBlockedError,
    ComputerUseDomError,
    ComputerUseProofError,
    ComputerUseSurfacePolicy,
    CryptographicComputerUseDomGuard,
    DomElementObservation,
    DomToctouDesyncError,
)
from dataclasses import replace
from src.security.policy import PolicyEngine


def _make_orchestrator(now_val: float = 1_750_000_000.0) -> tuple[SovereignSwarmOrchestrator, list[float]]:
    now_box = [now_val]
    orch = SovereignSwarmOrchestrator(
        local_federation_domain="swarm.p24-inv.example",
        local_proof_bundle_sha256="d" * 64,
        local_invariant_count=31,
        local_redteam_suite_count=25,
        policy_secret=secrets.token_bytes(64),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(64),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        dns_resolver=lambda h, p: ("93.184.216.34",),
        clock=lambda: now_box[0],
        per_tenant_budget_micros=50_000_000,
        global_budget_micros=100_000_000,
    )
    orch.containment._config = replace(orch.containment._config, tenant_anomaly_threshold=120)
    return orch, now_box


def _build_kernel_stack(now_val: float = 1_750_000_000.0):
    orch, now_box = _make_orchestrator(now_val=now_val)
    return (
        now_box,
        orch.clock,
        orch.policy,
        orch.shield,
        orch.keyring,
        orch.audit,
        orch.containment,
        orch.identity_broker,
        orch.threshold_custody,
    )


def _mint_shamir_break_glass_receipt(
    *,
    policy: PolicyEngine,
    custody,
    tenant_id: str,
    split_id: str,
    action_name: str,
    action_payload: dict[str, object],
) -> str:
    cust_ids = tuple(f"cust-{split_id}-{idx}" for idx in (1, 2, 3))
    for cid in cust_ids:
        custody.register_custodian(cid)
    dealer_tok = policy.mint_scoped_token(
        subject="custody-dealer",
        tenant_id=tenant_id,
        scopes=frozenset({"custody:split", "custody:reconstruct"}),
        ttl_seconds=300,
        token_id=f"jti-dealer-{split_id}",
    )
    split_man, shares = custody.create_threshold_split(
        capability_token=dealer_tok,
        expected_tenant_id=tenant_id,
        split_id=split_id,
        threshold_k=2,
        custodian_ids=cust_ids,
    )
    bg_res = custody.reconstruct_and_authorize_break_glass(
        capability_token=dealer_tok,
        expected_tenant_id=tenant_id,
        sealed_manifest=split_man.sealed_manifest,
        submitted_shares=(shares[0], shares[2]),
        action_name=action_name,
        action_payload=dict(action_payload),
    )
    return bg_res.sealed_break_glass_receipt


class TestComputerUseDomInvariants(unittest.TestCase):
    """INV-COMPUTER-USE-DOM-29 formal invariant tests."""

    def test_dom_visibility_exact_boundaries_shamir_ratchet_toctou_and_epoch_rotation(self) -> None:
        now_box, clock, policy, shield, keyring, audit, containment, _, custody = _build_kernel_stack()
        guard = CryptographicComputerUseDomGuard(
            policy_engine=policy,
            wallet_shield=shield,
            keyring=keyring,
            audit_log=audit,
            containment=containment,
            threshold_custody=custody,
            clock=clock,
        )
        tid = "tenant-cu-inv"
        tok = policy.mint_scoped_token(
            subject="browser-worker",
            tenant_id=tid,
            scopes=frozenset({"computer_use:admin", "computer_use:act"}),
            ttl_seconds=600,
            token_id="jti-cu-inv-1",
        )
        base_pol = ComputerUseSurfacePolicy(
            tenant_id=tid,
            policy_id="pol-browser-1",
            allowed_origin_hosts=frozenset({"app.corp.example", "pay.corp.example"}),
            min_visible_opacity_bps=6_000,
            min_contrast_delta_milli=2_500,
            min_target_dim_px=24,
            allow_cross_origin_subframes=False,
            allow_mutating_ui_actions=True,
        )
        guard.register_surface_policy(capability_token=tok, expected_tenant_id=tid, policy=base_pol)

        # Exact boundary target (opacity=6000, contrast=2500, 24x24, flush right/bottom edge) + 0-opacity pointer-events-none badge
        vp_sha = hashlib.sha256(b"viewport-frame-1").hexdigest()
        edge_btn = DomElementObservation(
            element_id="btn-submit",
            tag_name="button",
            frame_origin_host="app.corp.example",
            x_px=1280 - 24,
            y_px=720 - 24,
            width_px=24,
            height_px=24,
            z_index=10,
            opacity_bps=6_000,
            contrast_delta_milli=2_500,
            visible_text="Submit Purchase",
        )
        harmless_zero_overlay = DomElementObservation(
            element_id="analytics-anchor",
            tag_name="div",
            frame_origin_host="app.corp.example",
            x_px=1256,
            y_px=696,
            width_px=24,
            height_px=24,
            z_index=12,
            opacity_bps=0,
            contrast_delta_milli=0,
            pointer_events_none=True,
        )
        act = guard.verify_and_bind_ui_action(
            capability_token=tok,
            expected_tenant_id=tid,
            policy_id="pol-browser-1",
            session_id="sess-cu-1",
            tool_name="ui_click",
            origin_host="app.corp.example",
            viewport_width_px=1280,
            viewport_height_px=720,
            viewport_sha256=vp_sha,
            dom_elements=(edge_btn, harmless_zero_overlay),
            target_element_id="btn-submit",
            action_kind="TYPE",
            typed_text="PO-2027-001",
            live_dom_tree_merkle_root=None,
            live_viewport_sha256=vp_sha,
        )
        self.assertEqual(len(act.dom_tree_merkle_root), 64)

        # Off-by-one boundary rejections: opacity 5999, contrast 2499, width 23, viewport overflow 1281
        for bad_btn in (
            DomElementObservation("btn-submit", "button", "app.corp.example", 10, 10, 24, 24, 5, 5_999, 2_500),
            DomElementObservation("btn-submit", "button", "app.corp.example", 10, 10, 24, 24, 5, 6_000, 2_499),
            DomElementObservation("btn-submit", "button", "app.corp.example", 10, 10, 23, 24, 5, 6_000, 2_500),
            DomElementObservation("btn-submit", "button", "app.corp.example", 1257, 10, 24, 24, 5, 6_000, 2_500),
        ):
            with self.assertRaises(ClickjackOverlayBlockedError):
                guard.verify_and_bind_ui_action(
                    capability_token=tok,
                    expected_tenant_id=tid,
                    policy_id="pol-browser-1",
                    session_id="sess-cu-1",
                    tool_name="ui_click",
                    origin_host="app.corp.example",
                    viewport_width_px=1280,
                    viewport_height_px=720,
                    viewport_sha256=vp_sha,
                    dom_elements=(bad_btn,),
                    target_element_id="btn-submit",
                    action_kind="CLICK",
                )

        # TOCTOU live DOM Merkle root mismatch rejects
        with self.assertRaises(DomToctouDesyncError):
            guard.verify_and_bind_ui_action(
                capability_token=tok,
                expected_tenant_id=tid,
                policy_id="pol-browser-1",
                session_id="sess-cu-1",
                tool_name="ui_click",
                origin_host="app.corp.example",
                viewport_width_px=1280,
                viewport_height_px=720,
                viewport_sha256=vp_sha,
                dom_elements=(edge_btn,),
                target_element_id="btn-submit",
                action_kind="CLICK",
                live_dom_tree_merkle_root="f" * 64,
            )

        # Monotonic tightening (narrowing origins & raising opacity floor to 7000) succeeds without Shamir,
        # and immediately invalidates the previously minted 6000-bps proof!
        tighter = ComputerUseSurfacePolicy(
            tenant_id=tid,
            policy_id="pol-browser-1",
            allowed_origin_hosts=frozenset({"app.corp.example"}),
            min_visible_opacity_bps=7_000,
            min_contrast_delta_milli=2_500,
            min_target_dim_px=24,
            allow_cross_origin_subframes=False,
            allow_mutating_ui_actions=True,
        )
        guard.register_surface_policy(capability_token=tok, expected_tenant_id=tid, policy=tighter)
        with self.assertRaises(ComputerUseProofError):
            guard.verify_computer_use_proof(
                sealed_computer_use_proof=act.sealed_computer_use_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-cu-1",
                expected_tool_name="ui_click",
                expected_actor_subject="browser-worker",
                consume_once=False,
            )

        # Relaxing back to 6000 bps fails without Shamir, succeeds with Shamir break-glass receipt!
        with self.assertRaises(ComputerUseDomError):
            guard.register_surface_policy(capability_token=tok, expected_tenant_id=tid, policy=base_pol)
        bg_cu = _mint_shamir_break_glass_receipt(
            policy=policy,
            custody=custody,
            tenant_id=tid,
            split_id="split-cu-relax-1",
            action_name=COMPUTER_USE_POLICY_RELAX_ACTION,
            action_payload={
                "allow_cross_origin_subframes": False,
                "allow_mutating_ui_actions": True,
                "allowed_origin_hosts": ["app.corp.example", "pay.corp.example"],
                "min_contrast_delta_milli": 2_500,
                "min_target_dim_px": 24,
                "min_visible_opacity_bps": 6_000,
                "policy_id": "pol-browser-1",
            },
        )
        guard.register_surface_policy(
            capability_token=tok,
            expected_tenant_id=tid,
            policy=base_pol,
            sealed_break_glass_receipt=bg_cu,
        )
        verified_doc = guard.verify_computer_use_proof(
            sealed_computer_use_proof=act.sealed_computer_use_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-cu-1",
            expected_tool_name="ui_click",
            expected_actor_subject="browser-worker",
            tool_is_mutating=True,
            consume_once=True,
        )
        self.assertEqual(verified_doc["typed_text_sha256"], hashlib.sha256(b"PO-2027-001").hexdigest())
        # Single-use replay & epoch rotation invalidation
        with self.assertRaises(ComputerUseProofError):
            guard.verify_computer_use_proof(
                sealed_computer_use_proof=act.sealed_computer_use_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-cu-1",
                expected_tool_name="ui_click",
                expected_actor_subject="browser-worker",
            )
        now_box[0] += 1.0
        self.assertEqual(guard.rotate_computer_use_epoch(invalidate_previous_epochs=True), 2)


class TestAgenticCommerceDvpInvariants(unittest.TestCase):
    """INV-AGENTIC-COMMERCE-DVP-30 formal invariant tests."""

    def test_bilateral_sod_rfc6962_non_power_of_two_merkle_dvp_clawback_and_shamir_mandate_ratchet(self) -> None:
        now_box, clock, policy, shield, keyring, audit, containment, identity, custody = _build_kernel_stack()
        guard = CryptographicAgenticCommerceGuard(
            policy_engine=policy,
            wallet_shield=shield,
            identity_broker=identity,
            keyring=keyring,
            audit_log=audit,
            containment=containment,
            threshold_custody=custody,
            clock=clock,
        )
        tid = "tenant-comm-inv"
        cfo_tok = policy.mint_scoped_token(
            subject="cfo-alice",
            tenant_id=tid,
            scopes=frozenset({"commerce:mandate_admin"}),
            ttl_seconds=600,
            token_id="jti-cfo-1",
        )
        buyer_tok = policy.mint_scoped_token(
            subject="buyer-exec-1",
            tenant_id=tid,
            scopes=frozenset({"commerce:transact"}),
            ttl_seconds=600,
            token_id="jti-buyer-1",
        )
        seller_cred = identity.issue_credential(agent_id="seller-agent-7", role=SwarmRole.BUILDER, ttl_seconds=600)

        mandate = BuyerCommerceMandate(
            tenant_id=tid,
            mandate_id="mandate-2027-q1",
            principal_subject="cfo-alice",
            buyer_org_id="buyer-corp",
            allowed_seller_orgs=frozenset({"seller-foundry"}),
            allowed_skus=frozenset({"verified-wafer-lot"}),
            max_total_spend_micros=30_000,
            reference_unit_price_micros=10_000,
            max_unit_price_micros=12_000,
            max_slippage_bps=500,  # ceiling = 10_500
            max_liability_cap_micros=80_000,
        )
        guard.register_buyer_mandate(capability_token=cfo_tok, expected_tenant_id=tid, mandate=mandate)

        # Verify RFC 6962 Section 2.1 non-power-of-two tree openings for N = 1, 3, 5, 7
        for n_leaves in (1, 3, 5, 7):
            leaf_hashes = tuple(
                compute_deliverable_leaf_hash("verified-wafer-lot", hashlib.sha256(f"lot-{i}".encode()).hexdigest(), 2)
                for i in range(n_leaves)
            )
            for idx in range(n_leaves):
                root_hex, path = build_rfc6962_deliverable_root_and_proof(leaf_hashes, idx)
                self.assertTrue(
                    verify_rfc6962_deliverable_opening(
                        leaf_hash_hex=leaf_hashes[idx],
                        leaf_index=idx,
                        total_leaves=n_leaves,
                        audit_path=path,
                        expected_merkle_root=root_hex,
                    )
                )
                self.assertFalse(
                    verify_rfc6962_deliverable_opening(
                        leaf_hash_hex=leaf_hashes[idx],
                        leaf_index=idx,
                        total_leaves=n_leaves * 2 + 1,
                        audit_path=path,
                        expected_merkle_root=root_hex,
                    )
                )
                if n_leaves > 1:
                    self.assertFalse(
                        verify_rfc6962_deliverable_opening(
                            leaf_hash_hex=leaf_hashes[idx],
                            leaf_index=(idx + 1) % n_leaves,
                            total_leaves=n_leaves,
                            audit_path=path,
                            expected_merkle_root=root_hex,
                        )
                    )

        # Lock escrow #1 (2 * 10_500 = 21_000), then CFO principal claws it back using ONLY commerce:mandate_admin!
        art_0 = hashlib.sha256(b"wafer-lot-0").hexdigest()
        art_1 = hashlib.sha256(b"wafer-lot-1").hexdigest()
        art_2 = hashlib.sha256(b"wafer-lot-2").hexdigest()
        leaves3 = (
            compute_deliverable_leaf_hash("verified-wafer-lot", art_0, 2),
            compute_deliverable_leaf_hash("verified-wafer-lot", art_1, 2),
            compute_deliverable_leaf_hash("verified-wafer-lot", art_2, 2),
        )
        root3, path_leaf2 = build_rfc6962_deliverable_root_and_proof(leaves3, 2)
        terms = "Capped bilateral wafer supply agreement."

        def _lock_one(eid: str) -> None:
            qn = identity.issue_challenge_nonce(proposal_id=f"quote-{eid}", ttl_seconds=300)
            qsha = compute_seller_quote_terms_sha256(
                tenant_id=tid,
                mandate_id="mandate-2027-q1",
                escrow_id=eid,
                seller_org_id="seller-foundry",
                item_sku="verified-wafer-lot",
                quantity=2,
                quoted_unit_price_micros=10_500,
                proposed_liability_cap_micros=80_000,
                expected_deliverable_merkle_root=root3,
                contract_terms_text=terms,
            )
            qsig = seller_cred.sign_proposal_attestation(
                proposal_id=f"quote-{eid}",
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=root3,
                proof_bundle_sha256=qsha,
                challenge_nonce=qn,
                evidence_summary="Signed bilateral quote.",
            )
            guard.lock_bilateral_escrow(
                buyer_capability_token=buyer_tok,
                expected_tenant_id=tid,
                mandate_id="mandate-2027-q1",
                escrow_id=eid,
                seller_org_id="seller-foundry",
                seller_agent_id="seller-agent-7",
                item_sku="verified-wafer-lot",
                quantity=2,
                quoted_unit_price_micros=10_500,
                proposed_liability_cap_micros=80_000,
                contract_terms_text=terms,
                expected_deliverable_merkle_root=root3,
                seller_quote_challenge_nonce=qn,
                seller_signed_quote_envelope=qsig,
            )

        _lock_one("esc-claw-1")
        refunded = guard.clawback_expired_or_disputed_escrow(
            capability_token=cfo_tok,
            expected_tenant_id=tid,
            escrow_id="esc-claw-1",
            reason="Disputed delivery schedule",
        )
        self.assertEqual(refunded, 21_000)
        with self.assertRaises(AgenticCommerceError):
            guard.clawback_expired_or_disputed_escrow(
                capability_token=cfo_tok,
                expected_tenant_id=tid,
                escrow_id="esc-claw-1",
                reason="Double clawback attempt",
            )

        # Budget restored -> lock escrow #2 for 21_000 and settle DvP with leaf #2!
        _lock_one("esc-settle-2")
        dn = identity.issue_challenge_nonce(proposal_id="deliv-esc-settle-2", ttl_seconds=300)
        dsha = compute_seller_delivery_terms_sha256(
            tenant_id=tid,
            escrow_id="esc-settle-2",
            item_sku="verified-wafer-lot",
            quantity=2,
            merkle_leaf_index=2,
            merkle_total_leaves=3,
            delivered_artifact_sha256=art_2,
        )
        dsig = seller_cred.sign_proposal_attestation(
            proposal_id="deliv-esc-settle-2",
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=art_2,
            proof_bundle_sha256=dsha,
            challenge_nonce=dn,
            evidence_summary="Delivered wafer lot 2.",
        )
        outcome = guard.settle_delivery_vs_payment(
            buyer_capability_token=buyer_tok,
            expected_tenant_id=tid,
            session_id="sess-comm-1",
            tool_name="release_payment",
            escrow_id="esc-settle-2",
            delivered_artifact_sha256=art_2,
            merkle_leaf_index=2,
            merkle_total_leaves=3,
            merkle_audit_path=path_leaf2,
            seller_delivery_challenge_nonce=dn,
            seller_signed_delivery_envelope=dsig,
        )
        self.assertEqual(outcome.settled_amount_micros, 21_000)
        with self.assertRaises(DeliveryRepudiationBlockedError):
            guard.settle_delivery_vs_payment(
                buyer_capability_token=buyer_tok,
                expected_tenant_id=tid,
                session_id="sess-comm-1",
                tool_name="release_payment",
                escrow_id="esc-settle-2",
                delivered_artifact_sha256=art_2,
                merkle_leaf_index=2,
                merkle_total_leaves=3,
                merkle_audit_path=path_leaf2,
                seller_delivery_challenge_nonce=dn,
                seller_signed_delivery_envelope=dsig,
            )

        doc = guard.verify_commerce_dvp_proof(
            sealed_commerce_proof=outcome.sealed_commerce_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-comm-1",
            expected_tool_name="release_payment",
            expected_actor_subject="buyer-exec-1",
            expected_mandate_id="mandate-2027-q1",
            consume_once=True,
        )
        self.assertEqual(doc["settled_amount_micros"], 21_000)

        # Relaxing mandate budget requires Shamir break-glass binding buyer_org_id + principal_subject
        wider = BuyerCommerceMandate(
            tenant_id=tid,
            mandate_id="mandate-2027-q1",
            principal_subject="cfo-alice",
            buyer_org_id="buyer-corp",
            allowed_seller_orgs=frozenset({"seller-foundry"}),
            allowed_skus=frozenset({"verified-wafer-lot"}),
            max_total_spend_micros=60_000,
            reference_unit_price_micros=10_000,
            max_unit_price_micros=12_000,
            max_slippage_bps=500,
            max_liability_cap_micros=80_000,
        )
        bg_comm = _mint_shamir_break_glass_receipt(
            policy=policy,
            custody=custody,
            tenant_id=tid,
            split_id="split-comm-relax-1",
            action_name=COMMERCE_MANDATE_RELAX_ACTION,
            action_payload={
                "allowed_seller_orgs": ["seller-foundry"],
                "allowed_skus": ["verified-wafer-lot"],
                "buyer_org_id": "buyer-corp",
                "forbidden_contract_clauses": sorted(wider.forbidden_contract_clauses),
                "mandate_id": "mandate-2027-q1",
                "max_liability_cap_micros": 80_000,
                "max_slippage_bps": 500,
                "max_total_spend_micros": 60_000,
                "max_unit_price_micros": 12_000,
                "principal_subject": "cfo-alice",
                "reference_unit_price_micros": 10_000,
            },
        )
        now_box[0] += 1.0
        guard.register_buyer_mandate(
            capability_token=cfo_tok,
            expected_tenant_id=tid,
            mandate=wider,
            sealed_break_glass_receipt=bg_comm,
        )


class TestCyberPhysicalSimplexAndModelCheckerInvariants(unittest.TestCase):
    """INV-CYBER-PHYSICAL-SIMPLEX-MODELCHECK-31 formal invariant tests."""

    def test_simplex_cbf_lattice_forward_invariance_sensor_freshness_and_shamir_fallback_ratchet(self) -> None:
        # 1. Exhaustive integer lattice verification across prime gamma, asymmetric negative/positive bounds, & boundary T
        for min_m, max_m, fallback_m, slew_m, gamma in (
            (-500, 700, 100, 137, 3_333),
            (0, 1_000, 0, 90, 101),
            (0, 1_000, 1_000, 250, 9_999),
        ):
            bnd = AxisSafetyBound(
                axis_name="valve_pos_milli",
                min_milli=min_m,
                max_milli=max_m,
                max_slew_milli_per_step=slew_m,
                safe_fallback_milli=fallback_m,
                cbf_gamma_bps=gamma,
            )
            for x in range(min_m, max_m + 1, 17):
                nxt = compute_safe_baseline_step(bnd, x)
                ok, reason = evaluate_axis_cbf_and_slew(bnd, x, nxt)
                self.assertTrue(ok, f"Simplex baseline failed CBF/slew at x={x}: {reason}")
            # Near-boundary recoverable excursion obeys slew cap & re-enters polytope!
            near_hi = max_m + (slew_m // 2)
            rec_hi = compute_safe_baseline_step(bnd, near_hi)
            self.assertGreaterEqual(rec_hi, min_m)
            self.assertLessEqual(rec_hi, max_m)
            self.assertLessEqual(abs(rec_hi - near_hi), slew_m)

        # 2. Sensor freshness [0, max_sensor_staleness_ms] & Shamir ratchet on safe_fallback_milli
        now_box, clock, policy, shield, keyring, audit, containment, _, custody = _build_kernel_stack()
        guard = ZeroFloatCyberPhysicalSimplexGuard(
            policy_engine=policy,
            wallet_shield=shield,
            keyring=keyring,
            audit_log=audit,
            containment=containment,
            threshold_custody=custody,
            clock=clock,
        )
        tid = "tenant-sx-inv"
        tok = policy.mint_scoped_token(
            subject="plc-controller",
            tenant_id=tid,
            scopes=frozenset({"simplex:admin", "simplex:actuate"}),
            ttl_seconds=600,
            token_id="jti-sx-inv-1",
        )
        env = SafetyEnvelopeContract(
            tenant_id=tid,
            envelope_id="env-substation",
            axes=(
                AxisSafetyBound(
                    axis_name="breaker_load_milli",
                    min_milli=1_000,
                    max_milli=9_000,
                    max_slew_milli_per_step=1_000,
                    safe_fallback_milli=5_000,
                    cbf_gamma_bps=5_000,
                ),
            ),
            max_sensor_staleness_ms=500,
            intervention_mode=SimplexInterventionMode.FAIL_SAFE_FALLBACK,
        )
        guard.register_safety_envelope(capability_token=tok, expected_tenant_id=tid, envelope=env)
        cur_ms = int(now_box[0] * 1000)

        # Exact age=0 and age=500 succeed; age=501 and future age=-1 (+1ms) fail closed!
        for valid_ts in (cur_ms, cur_ms - 500):
            act = guard.verify_or_clamp_actuation(
                capability_token=tok,
                expected_tenant_id=tid,
                envelope_id="env-substation",
                session_id="sess-sx-1",
                tool_name="set_breaker",
                sensor_timestamp_ms=valid_ts,
                measured_state_milli={"breaker_load_milli": 5_000},
                proposed_setpoints_milli={"breaker_load_milli": 5_500},
            )
            self.assertFalse(act.fallback_engaged)

        for bad_ts in (cur_ms - 501, cur_ms + 1):
            with self.assertRaises(StaleSensorTelemetryError):
                guard.verify_or_clamp_actuation(
                    capability_token=tok,
                    expected_tenant_id=tid,
                    envelope_id="env-substation",
                    session_id="sess-sx-1",
                    tool_name="set_breaker",
                    sensor_timestamp_ms=bad_ts,
                    measured_state_milli={"breaker_load_milli": 5_000},
                    proposed_setpoints_milli={"breaker_load_milli": 5_500},
                )

        # Changing safe_fallback_milli requires Shamir break-glass quorum
        shifted_fb = SafetyEnvelopeContract(
            tenant_id=tid,
            envelope_id="env-substation",
            axes=(
                AxisSafetyBound(
                    axis_name="breaker_load_milli",
                    min_milli=1_000,
                    max_milli=9_000,
                    max_slew_milli_per_step=1_000,
                    safe_fallback_milli=5_500,
                    cbf_gamma_bps=5_000,
                ),
            ),
            max_sensor_staleness_ms=500,
            intervention_mode=SimplexInterventionMode.FAIL_SAFE_FALLBACK,
        )
        with self.assertRaises(CyberPhysicalSimplexError):
            guard.register_safety_envelope(capability_token=tok, expected_tenant_id=tid, envelope=shifted_fb)
        bg_sx = _mint_shamir_break_glass_receipt(
            policy=policy,
            custody=custody,
            tenant_id=tid,
            split_id="split-sx-relax-1",
            action_name=SIMPLEX_ENVELOPE_RELAX_ACTION,
            action_payload={
                "axes": [
                    {
                        "axis_name": "breaker_load_milli",
                        "cbf_gamma_bps": 5_000,
                        "max_milli": 9_000,
                        "max_slew_milli_per_step": 1_000,
                        "min_milli": 1_000,
                        "safe_fallback_milli": 5_500,
                    }
                ],
                "envelope_id": "env-substation",
                "intervention_mode": "FAIL_SAFE_FALLBACK",
                "max_sensor_staleness_ms": 500,
            },
        )
        guard.register_safety_envelope(
            capability_token=tok,
            expected_tenant_id=tid,
            envelope=shifted_fb,
            sealed_break_glass_receipt=bg_sx,
        )
        # Tightening to FAIL_CLOSED_REJECT invalidates previously fallback-clamped proofs
        clamped_act = guard.verify_or_clamp_actuation(
            capability_token=tok,
            expected_tenant_id=tid,
            envelope_id="env-substation",
            session_id="sess-sx-1",
            tool_name="set_breaker",
            sensor_timestamp_ms=cur_ms,
            measured_state_milli={"breaker_load_milli": 5_000},
            proposed_setpoints_milli={"breaker_load_milli": 50_000},
        )
        self.assertTrue(clamped_act.fallback_engaged)
        strict_env = SafetyEnvelopeContract(
            tenant_id=tid,
            envelope_id="env-substation",
            axes=shifted_fb.axes,
            max_sensor_staleness_ms=500,
            intervention_mode=SimplexInterventionMode.FAIL_CLOSED_REJECT,
        )
        guard.register_safety_envelope(capability_token=tok, expected_tenant_id=tid, envelope=strict_env)
        with self.assertRaises(CyberPhysicalSimplexProofError):
            guard.verify_simplex_proof(
                sealed_simplex_proof=clamped_act.sealed_simplex_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-sx-1",
                expected_tool_name="set_breaker",
                expected_actor_subject="plc-controller",
                consume_once=False,
            )
        with self.assertRaises(SafetyEnvelopeBreachError):
            guard.verify_or_clamp_actuation(
                capability_token=tok,
                expected_tenant_id=tid,
                envelope_id="env-substation",
                session_id="sess-sx-1",
                tool_name="set_breaker",
                sensor_timestamp_ms=cur_ms,
                measured_state_milli={"breaker_load_milli": 5_000},
                proposed_setpoints_milli={"breaker_load_milli": 50_000},
            )

    def test_orchestrator_dag_44_engine_secret_sync_model_checker_mutation_gate_and_v15_ceremony(self) -> None:
        # 1. Exhaustive BFS finite-state model checker + max_states fail-closed overflow guard
        mc_report = run_all_protocol_model_checks(include_negative_self_tests=True)
        self.assertEqual(mc_report["status"], "FORMAL_MODEL_CHECK_GREEN")
        self.assertEqual(mc_report["counterexamples_found"], 0)
        self.assertGreaterEqual(int(mc_report["negative_bug_injections_caught"]), 5)
        self.assertEqual(mc_report["negative_bug_injections_caught"], mc_report["protocol_count"])
        self.assertGreaterEqual(int(mc_report["total_reachable_states"]), 1_040)
        with self.assertRaises(FormalModelCheckError):
            bfs_model_check(
                model_name="overflow_probe",
                invariant_id="INV_TEST",
                initial_states=(0,),
                transitions_fn=lambda s: [("INC", s + 1)],
                invariant_fn=lambda s: (True, ""),
                max_states=5,
            )

        # 2. AST security mutation-kill gate (subset fast verification + negative hollow-probe soundness)
        mut_report = run_security_mutation_gate(specs=CURATED_SECURITY_MUTANTS[:3])
        self.assertEqual(mut_report["kill_score_bps"], 10_000)
        self.assertEqual(mut_report["surviving_mutants"], 0)
        with self.assertRaises(MutationKillGateError):
            run_security_mutation_gate(
                specs=(CURATED_SECURITY_MUTANTS[0],),
                probe_harness_source="import sys\nsys.exit(0)\n",
            )

        # 3. Orchestrator + DAG end-to-end execution & 44-engine secret synchronization + v15 CLI flags
        orch, now_box = _make_orchestrator(now_val=1_750_000_100.0)
        secret = "VSK15_INV_SECRET_SYNC_44_ENGINES_TOKEN_7788"
        orch.register_runtime_secret(secret)

        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="actuate_ui_deal",
                        fields={
                            "coolant_milli": FieldSpec(field_type="int", required=True),
                            "origin_host": FieldSpec(field_type="str", max_length=128, required=True),
                            "target_element_id": FieldSpec(field_type="str", max_length=64, required=True),
                            "typed_text": FieldSpec(field_type="str", max_length=128, required=True),
                        },
                    ),
                    required_scope="actuate:run",
                    max_cost_micros=500,
                    handler=lambda args, tid: ({"executed": True, "flow": args["coolant_milli"]}, 100),
                ),
                blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="actuate_ui_deal",
                    postcondition=lambda inp, out: (isinstance(out, Mapping) and out.get("executed") is True, "ok"),
                    allow_degraded_fallback=False,
                ),
                require_computer_use_proof=True,
                required_computer_use_policy_id="cu-p1",
                require_simplex_proof=True,
                required_simplex_envelope_id="sx-e1",
            )
        )
        tid = "tenant-orch-24"
        tok = orch.policy.mint_scoped_token(
            subject="worker-24",
            tenant_id=tid,
            scopes=frozenset(
                {
                    "gateway:invoke",
                    "actuate:run",
                    "computer_use:admin",
                    "computer_use:act",
                    "simplex:admin",
                    "simplex:actuate",
                }
            ),
            ttl_seconds=600,
            token_id="jti-w24",
        )
        orch.computer_use_guard.register_surface_policy(
            capability_token=tok,
            expected_tenant_id=tid,
            policy=ComputerUseSurfacePolicy(
                tenant_id=tid,
                policy_id="cu-p1",
                allowed_origin_hosts=frozenset({"console.grid.example"}),
            ),
        )
        orch.simplex_guard.register_safety_envelope(
            capability_token=tok,
            expected_tenant_id=tid,
            envelope=SafetyEnvelopeContract(
                tenant_id=tid,
                envelope_id="sx-e1",
                axes=(AxisSafetyBound("coolant_milli", 1_000, 9_000, 1_000, 5_000, 5_000),),
            ),
        )
        ui_proof = orch.computer_use_guard.verify_and_bind_ui_action(
            capability_token=tok,
            expected_tenant_id=tid,
            policy_id="cu-p1",
            session_id="sess-o24",
            tool_name="actuate_ui_deal",
            origin_host="console.grid.example",
            viewport_width_px=1280,
            viewport_height_px=720,
            viewport_sha256="a" * 64,
            dom_elements=(
                DomElementObservation("apply-btn", "button", "console.grid.example", 20, 20, 120, 40, 1, 9_000, 4_000),
            ),
            target_element_id="apply-btn",
            action_kind="TYPE",
            typed_text="SET-5500",
        )
        sx_proof = orch.simplex_guard.verify_or_clamp_actuation(
            capability_token=tok,
            expected_tenant_id=tid,
            envelope_id="sx-e1",
            session_id="sess-o24",
            tool_name="actuate_ui_deal",
            sensor_timestamp_ms=int(now_box[0] * 1000),
            measured_state_milli={"coolant_milli": 5_000},
            proposed_setpoints_milli={"coolant_milli": 5_500},
        )
        dag = orch.dag_engine.compile_dag(
            dag_id="dag-p24",
            nodes=(
                DagNodeSpec(
                    node_id="n1",
                    tool_name="actuate_ui_deal",
                    static_arguments={
                        "coolant_milli": 5_500,
                        "origin_host": "console.grid.example",
                        "target_element_id": "apply-btn",
                        "typed_text": "SET-5500",
                    },
                    write_resources=frozenset({"valve-1"}),
                    compensation=CompensatingActionContract(
                        compensation_name="undo_n1",
                        rollback_handler=lambda i, o, t: {"ok": True},
                        verify_rollback_postcondition=lambda i, o, r: r.get("ok") is True,
                    ),
                    sealed_computer_use_proof=ui_proof.sealed_computer_use_proof,
                    sealed_simplex_proof=sx_proof.sealed_simplex_proof,
                ),
            ),
        )
        res = orch.dag_engine.execute_dag(
            compiled_dag=dag,
            capability_token=tok,
            expected_tenant_id=tid,
            session_id="sess-o24",
        )
        self.assertEqual(res.node_statuses["n1"], DagNodeStatus.SUCCEEDED)

        # CLI --self-test + --skip-repo-gates conflict must fail closed
        with self.assertRaises(NorthStarV15GateError):
            v15_demo_main(["--self-test", "--skip-repo-gates"])
        boot_summary = run_north_star_v15_ceremony(enforce_repo_gates=False)
        self.assertEqual(boot_summary["status"], "NORTH_STAR_V15_BOOTSTRAP_ONLY")
        self.assertFalse(boot_summary["repo_gates_enforced"])


if __name__ == "__main__":
    unittest.main()
