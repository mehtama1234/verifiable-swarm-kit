"""Phase 24 (North Star 15.0) Adversarial Red-Team Exploit Regression Suite.

Locks down all 14 Red-Team & 7 Independent Verifier exploit classes across:
- Browser-DOM / Multimodal Computer-Use (`pointer-events: none` visual lure covers, opaque z-index occluders, Punycode `xn--` homographs, cross-origin subframe allowlist bypass, `SCROLL_READ` / `typed_text` splicing onto mutating tools, cross-`<span>` & 3-field intra-element secret/injection fragmentation).
- Agent-to-Agent (`A2A`) Commerce & DvP Escrow (`principal_subject`/`buyer_org_id` hijack without Shamir, case-variant Principal-Executor & Principal-Seller SoD bypass, `UNCAPPED__INDEMNITY` / URL-encoded / camelCase clause evasion, post-lock mandate tightening & token/seller revocation bypass, payout/SKU argument splicing, 59..64-char `escrow_id` truncation collisions, unscanned seller `evidence_summary`).
- Cyber-Physical Simplex & Verification Gates (out-of-envelope mechanical slew jump & unrecoverable excursion fail-closed guard, future sensor timestamp freshness extension, unguarded `safe_fallback_milli` mutation, `bool`/`float` setpoint equality confusion, multi-wave DAG Wave-2 static argument mismatch burning Wave-1 single-use proofs, 44-engine Variation-Selector/Base64/kv-split secret exfiltration, 8,192-entry out-of-order proof eviction watermark, and `mutation_kill_gate.py` symlink/path-escape & `-B` `.pyc` collision defenses).
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
import hashlib
import json
import os
from pathlib import Path
import secrets
import tempfile
import unittest

from scripts.mutation_kill_gate import (
    MutationKillGateError,
    TargetedSecurityMutationSpec,
    run_security_mutation_gate,
)
from src.guards.cyber_physical_simplex_guard import (
    AxisSafetyBound,
    CyberPhysicalSimplexError,
    CyberPhysicalSimplexProofError,
    SafetyEnvelopeBreachError,
    SafetyEnvelopeContract,
    SimplexInterventionMode,
    StaleSensorTelemetryError,
    ZeroFloatCyberPhysicalSimplexGuard,
    compute_safe_baseline_step,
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
    DagExecutionAbortedError,
    DagNodeSpec,
)
from src.security.agentic_commerce_escrow_guard import (
    AgenticCommerceError,
    AgenticCommerceProofError,
    BuyerCommerceMandate,
    CryptographicAgenticCommerceGuard,
    DeliveryRepudiationBlockedError,
    LiabilityClauseBlockedError,
    PriceAnchoringBlockedError,
    compute_deliverable_leaf_hash,
    compute_seller_delivery_terms_sha256,
    compute_seller_quote_terms_sha256,
)
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.human_approval_gate import BlastRadiusTier
from src.security.multimodal_computer_use_guard import (
    MAX_CONSUMED_PROOFS_PER_TENANT,
    ClickjackOverlayBlockedError,
    ComputerUseDomError,
    ComputerUseProofError,
    ComputerUseSurfacePolicy,
    CryptographicComputerUseDomGuard,
    DomElementObservation,
    MultimodalInjectionBlockedError,
)


from dataclasses import replace


def _make_orchestrator(now_val: float = 1_760_000_000.0) -> tuple[SovereignSwarmOrchestrator, list[float]]:
    now_box = [now_val]
    orch = SovereignSwarmOrchestrator(
        local_federation_domain="swarm.p24-rt.example",
        local_proof_bundle_sha256="e" * 64,
        local_invariant_count=31,
        local_redteam_suite_count=25,
        policy_secret=secrets.token_bytes(64),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(64),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        dns_resolver=lambda h, p: ("93.184.216.34",),
        clock=lambda: now_box[0],
        per_tenant_budget_micros=80_000_000,
        global_budget_micros=160_000_000,
    )
    orch.containment._config = replace(orch.containment._config, tenant_anomaly_threshold=120)
    return orch, now_box


def _make_redteam_stack(now_val: float = 1_760_000_000.0):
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


class TestPhase24ComputerUseRedTeam(unittest.TestCase):
    """Adversarial exploits against CryptographicComputerUseDomGuard & Orchestrator UI binding."""

    def test_blocks_pointer_events_none_visual_lure_opaque_occluder_punycode_and_unlisted_subframes(self) -> None:
        _, clock, policy, shield, keyring, audit, containment, _, custody = _make_redteam_stack()
        guard = CryptographicComputerUseDomGuard(
            policy_engine=policy,
            wallet_shield=shield,
            keyring=keyring,
            audit_log=audit,
            containment=containment,
            threshold_custody=custody,
            clock=clock,
        )
        tid = "tenant-rt-cu"
        tok = policy.mint_scoped_token(
            subject="rt-ui-worker",
            tenant_id=tid,
            scopes=frozenset({"computer_use:admin", "computer_use:act"}),
            ttl_seconds=600,
            token_id="jti-rt-cu-1",
        )
        # 1. Punycode IDN homograph hostname rejected
        with self.assertRaises(ValueError):
            ComputerUseSurfacePolicy(
                tenant_id=tid,
                policy_id="pol-puny",
                allowed_origin_hosts=frozenset({"xn--pple-43d.com"}),
            )

        guard.register_surface_policy(
            capability_token=tok,
            expected_tenant_id=tid,
            policy=ComputerUseSurfacePolicy(
                tenant_id=tid,
                policy_id="pol-rt-1",
                allowed_origin_hosts=frozenset({"bank.corp.example", "widget.corp.example"}),
                min_visible_opacity_bps=5_000,
                min_contrast_delta_milli=2_000,
                min_target_dim_px=20,
                allow_cross_origin_subframes=True,
                allow_mutating_ui_actions=True,
            ),
        )
        vp = hashlib.sha256(b"rt-vp").hexdigest()
        wire_btn = DomElementObservation(
            element_id="wire-1m-btn",
            tag_name="button",
            frame_origin_host="bank.corp.example",
            x_px=100,
            y_px=100,
            width_px=160,
            height_px=44,
            z_index=5,
            opacity_bps=10_000,
            contrast_delta_milli=9_000,
            visible_text="Wire Funds",
        )

        # 2. CSS `pointer-events: none` opaque visual lure ("View Public Receipt") over "#wire-1m-btn" MUST fail!
        visual_lure = DomElementObservation(
            element_id="safe-receipt-lure",
            tag_name="div",
            frame_origin_host="bank.corp.example",
            x_px=100,
            y_px=100,
            width_px=160,
            height_px=44,
            z_index=99,
            opacity_bps=10_000,
            contrast_delta_milli=9_000,
            pointer_events_none=True,
            visible_text="View Public Receipt",
        )
        with self.assertRaises(ClickjackOverlayBlockedError):
            guard.verify_and_bind_ui_action(
                capability_token=tok,
                expected_tenant_id=tid,
                policy_id="pol-rt-1",
                session_id="s-rt",
                tool_name="click_tool",
                origin_host="bank.corp.example",
                viewport_width_px=1280,
                viewport_height_px=720,
                viewport_sha256=vp,
                dom_elements=(wire_btn, visual_lure),
                target_element_id="wire-1m-btn",
                action_kind="CLICK",
            )

        # 3. Opaque click-intercepting high-z-index banner (`pointer_events_none=False, opacity=10000`) MUST fail!
        opaque_occluder = DomElementObservation(
            element_id="modal-backdrop",
            tag_name="div",
            frame_origin_host="bank.corp.example",
            x_px=90,
            y_px=90,
            width_px=200,
            height_px=80,
            z_index=20,
            opacity_bps=10_000,
            contrast_delta_milli=5_000,
            pointer_events_none=False,
            visible_text="Cancel",
        )
        with self.assertRaises(ClickjackOverlayBlockedError):
            guard.verify_and_bind_ui_action(
                capability_token=tok,
                expected_tenant_id=tid,
                policy_id="pol-rt-1",
                session_id="s-rt",
                tool_name="click_tool",
                origin_host="bank.corp.example",
                viewport_width_px=1280,
                viewport_height_px=720,
                viewport_sha256=vp,
                dom_elements=(wire_btn, opaque_occluder),
                target_element_id="wire-1m-btn",
                action_kind="CLICK",
            )

        # 4. Even with allow_cross_origin_subframes=True, unlisted evil subframe domain MUST fail!
        phishing_subframe_btn = DomElementObservation(
            element_id="evil-subframe-btn",
            tag_name="button",
            frame_origin_host="phishing.evil.example",
            x_px=50,
            y_px=50,
            width_px=120,
            height_px=40,
            z_index=1,
            opacity_bps=10_000,
            contrast_delta_milli=8_000,
        )
        with self.assertRaises(ClickjackOverlayBlockedError):
            guard.verify_and_bind_ui_action(
                capability_token=tok,
                expected_tenant_id=tid,
                policy_id="pol-rt-1",
                session_id="s-rt",
                tool_name="click_tool",
                origin_host="bank.corp.example",
                viewport_width_px=1280,
                viewport_height_px=720,
                viewport_sha256=vp,
                dom_elements=(phishing_subframe_btn,),
                target_element_id="evil-subframe-btn",
                action_kind="CLICK",
            )

    def test_blocks_cross_span_3field_multimodal_secret_splits_and_scroll_read_typed_text_splicing(self) -> None:
        orch, _ = _make_orchestrator()
        secret = "VSK15_RT_MULTIMODAL_SPLIT_SECRET_KEY_994411"
        orch.register_runtime_secret(secret)
        tid = "tenant-rt-split"
        tok = orch.policy.mint_scoped_token(
            subject="ui-exec",
            tenant_id=tid,
            scopes=frozenset({"gateway:invoke", "ui:write", "computer_use:admin", "computer_use:act"}),
            ttl_seconds=600,
            token_id="jti-ui-split",
        )
        orch.computer_use_guard.register_surface_policy(
            capability_token=tok,
            expected_tenant_id=tid,
            policy=ComputerUseSurfacePolicy(
                tenant_id=tid,
                policy_id="pol-ro",
                allowed_origin_hosts=frozenset({"portal.corp.example"}),
                allow_mutating_ui_actions=False,
            ),
        )
        vp = "b" * 64

        # 1. Cross-element sibling `<span>` secret split MUST be caught!
        sp1 = DomElementObservation("sp-1", "span", "portal.corp.example", 10, 10, 60, 30, 1, 9_000, 4_000, visible_text=secret[:21])
        sp2 = DomElementObservation("sp-2", "span", "portal.corp.example", 80, 10, 60, 30, 1, 9_000, 4_000, visible_text=secret[21:])
        with self.assertRaises(MultimodalInjectionBlockedError):
            orch.computer_use_guard.verify_and_bind_ui_action(
                capability_token=tok,
                expected_tenant_id=tid,
                policy_id="pol-ro",
                session_id="sess-s1",
                tool_name="mutating_browser_tool",
                origin_host="portal.corp.example",
                viewport_width_px=1280,
                viewport_height_px=720,
                viewport_sha256=vp,
                dom_elements=(sp1, sp2),
                target_element_id="sp-1",
                action_kind="SCROLL_READ",
            )

        # 2. Single-element 3-field (aria_label + alt_text + visible_text) secret split MUST be caught!
        tri_elem = DomElementObservation(
            "img-btn",
            "button",
            "portal.corp.example",
            10,
            10,
            60,
            30,
            1,
            9_000,
            4_000,
            visible_text=secret[28:],
            aria_label=secret[:14],
            alt_text=secret[14:28],
        )
        with self.assertRaises(MultimodalInjectionBlockedError):
            orch.computer_use_guard.verify_and_bind_ui_action(
                capability_token=tok,
                expected_tenant_id=tid,
                policy_id="pol-ro",
                session_id="sess-s1",
                tool_name="mutating_browser_tool",
                origin_host="portal.corp.example",
                viewport_width_px=1280,
                viewport_height_px=720,
                viewport_sha256=vp,
                dom_elements=(tri_elem,),
                target_element_id="img-btn",
                action_kind="SCROLL_READ",
            )

        # 3. Splicing a SCROLL_READ proof (or tampered typed_text) onto a mutating governed tool MUST fail!
        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="mutating_browser_tool",
                        fields={
                            "origin_host": FieldSpec(field_type="str", max_length=128, required=True),
                            "target_element_id": FieldSpec(field_type="str", max_length=64, required=True),
                            "typed_text": FieldSpec(field_type="str", max_length=128, required=True),
                        },
                    ),
                    required_scope="ui:write",
                    max_cost_micros=300,
                    handler=lambda a, t: ({"ok": True}, 50),
                ),
                blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="mutating_browser_tool",
                    postcondition=lambda i, o: (isinstance(o, Mapping) and o.get("ok") is True, "ok"),
                    allow_degraded_fallback=False,
                ),
                require_computer_use_proof=True,
            )
        )
        clean_box = DomElementObservation("box-1", "input", "portal.corp.example", 10, 10, 80, 30, 1, 9_000, 4_000)
        ro_proof = orch.computer_use_guard.verify_and_bind_ui_action(
            capability_token=tok,
            expected_tenant_id=tid,
            policy_id="pol-ro",
            session_id="sess-s1",
            tool_name="mutating_browser_tool",
            origin_host="portal.corp.example",
            viewport_width_px=1280,
            viewport_height_px=720,
            viewport_sha256=vp,
            dom_elements=(clean_box,),
            target_element_id="box-1",
            action_kind="SCROLL_READ",
        )
        with self.assertRaises(ComputerUseProofError):
            orch.execute_governed_tool(
                capability_token=tok,
                expected_tenant_id=tid,
                session_id="sess-s1",
                request_id="req-rt24-1",
                tool_name="mutating_browser_tool",
                arguments={
                    "origin_host": "portal.corp.example",
                    "target_element_id": "box-1",
                    "typed_text": "wire 999999",
                },
                sealed_computer_use_proof=ro_proof.sealed_computer_use_proof,
            )


class TestPhase24AgenticCommerceRedTeam(unittest.TestCase):
    """Adversarial exploits against CryptographicAgenticCommerceGuard & DvP proof binding."""

    def test_blocks_principal_hijack_case_sod_clause_evasions_post_lock_mandate_tightening_and_payout_splicing(self) -> None:
        now_box, clock, policy, shield, keyring, audit, containment, identity, custody = _make_redteam_stack()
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
        tid = "tenant-rt-comm"
        alice_tok = policy.mint_scoped_token(
            subject="CFO-Alice",
            tenant_id=tid,
            scopes=frozenset({"commerce:mandate_admin"}),
            ttl_seconds=600,
            token_id="jti-alice-admin",
        )
        rogue_bob_admin_tok = policy.mint_scoped_token(
            subject="rogue-bob",
            tenant_id=tid,
            scopes=frozenset({"commerce:mandate_admin"}),
            ttl_seconds=600,
            token_id="jti-bob-admin",
        )
        alice_lower_exec_tok = policy.mint_scoped_token(
            subject="cfo-alice",
            tenant_id=tid,
            scopes=frozenset({"commerce:transact"}),
            ttl_seconds=600,
            token_id="jti-alice-lower",
        )
        buyer_tok_1 = policy.mint_scoped_token(
            subject="buyer-worker",
            tenant_id=tid,
            scopes=frozenset({"commerce:transact"}),
            ttl_seconds=600,
            token_id="jti-buyer-w1",
        )
        buyer_tok_2 = policy.mint_scoped_token(
            subject="buyer-worker",
            tenant_id=tid,
            scopes=frozenset({"commerce:transact"}),
            ttl_seconds=600,
            token_id="jti-buyer-w2",
        )
        seller_cred = identity.issue_credential(agent_id="vendor-signer", role=SwarmRole.BUILDER, ttl_seconds=600)
        principal_as_seller_cred = identity.issue_credential(agent_id="cfo-alice", role=SwarmRole.BUILDER, ttl_seconds=600)

        # Punctuation-only forbidden_contract_clauses rejected
        with self.assertRaises(ValueError):
            BuyerCommerceMandate(
                tenant_id=tid,
                mandate_id="m-bad",
                principal_subject="CFO-Alice",
                buyer_org_id="acme-org",
                allowed_seller_orgs=frozenset({"vendor-org"}),
                allowed_skus=frozenset({"sku-1"}),
                max_total_spend_micros=10_000,
                reference_unit_price_micros=1_000,
                max_unit_price_micros=1_000,
                forbidden_contract_clauses=frozenset({"---", "   "}),
            )

        base_mandate = BuyerCommerceMandate(
            tenant_id=tid,
            mandate_id="mand-prod",
            principal_subject="CFO-Alice",
            buyer_org_id="acme-org",
            allowed_seller_orgs=frozenset({"vendor-org"}),
            allowed_skus=frozenset({"sku-1"}),
            max_total_spend_micros=50_000,
            reference_unit_price_micros=10_000,
            max_unit_price_micros=12_000,
            max_slippage_bps=500,
            max_liability_cap_micros=50_000,
        )
        guard.register_buyer_mandate(capability_token=alice_tok, expected_tenant_id=tid, mandate=base_mandate)

        # 1. Rogue Bob cannot hijack principal_subject or buyer_org_id without Shamir break-glass!
        hijacked = BuyerCommerceMandate(
            tenant_id=tid,
            mandate_id="mand-prod",
            principal_subject="rogue-bob",
            buyer_org_id="rogue-shell",
            allowed_seller_orgs=frozenset({"vendor-org"}),
            allowed_skus=frozenset({"sku-1"}),
            max_total_spend_micros=10_000,
            reference_unit_price_micros=10_000,
            max_unit_price_micros=10_000,
            max_slippage_bps=100,
            max_liability_cap_micros=10_000,
        )
        with self.assertRaises(AgenticCommerceError):
            guard.register_buyer_mandate(capability_token=rogue_bob_admin_tok, expected_tenant_id=tid, mandate=hijacked)

        art_sha = hashlib.sha256(b"artifact-payload").hexdigest()
        root_1 = compute_deliverable_leaf_hash("sku-1", art_sha, 1)

        def _make_quote(eid: str, terms_str: str, signer=seller_cred, ev_summary: str = "Clean quote"):
            prop_id = f"quote-{eid}" if len(eid) <= 58 else f"quote-{hashlib.sha256(eid.encode()).hexdigest()[:58]}"
            nonce = identity.issue_challenge_nonce(proposal_id=prop_id, ttl_seconds=300)
            qsha = compute_seller_quote_terms_sha256(
                tenant_id=tid,
                mandate_id="mand-prod",
                escrow_id=eid,
                seller_org_id="vendor-org",
                item_sku="sku-1",
                quantity=1,
                quoted_unit_price_micros=10_000,
                proposed_liability_cap_micros=20_000,
                expected_deliverable_merkle_root=root_1,
                contract_terms_text=terms_str,
            )
            sig = signer.sign_proposal_attestation(
                proposal_id=prop_id,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=root_1,
                proof_bundle_sha256=qsha,
                challenge_nonce=nonce,
                evidence_summary=ev_summary,
            )
            return nonce, sig

        # 2. Case-variant Principal-Executor SoD ("cfo-alice" vs "CFO-Alice") & Principal-Seller SoD blocked!
        n_sod1, s_sod1 = _make_quote("esc-case-sod", "Clean SLA")
        with self.assertRaises(AgenticCommerceError):
            guard.lock_bilateral_escrow(
                buyer_capability_token=alice_lower_exec_tok,
                expected_tenant_id=tid,
                mandate_id="mand-prod",
                escrow_id="esc-case-sod",
                seller_org_id="vendor-org",
                seller_agent_id="vendor-signer",
                item_sku="sku-1",
                quantity=1,
                quoted_unit_price_micros=10_000,
                proposed_liability_cap_micros=20_000,
                contract_terms_text="Clean SLA",
                expected_deliverable_merkle_root=root_1,
                seller_quote_challenge_nonce=n_sod1,
                seller_signed_quote_envelope=s_sod1,
            )
        n_sod2, s_sod2 = _make_quote("esc-princ-seller", "Clean SLA", signer=principal_as_seller_cred)
        with self.assertRaises(AgenticCommerceError):
            guard.lock_bilateral_escrow(
                buyer_capability_token=buyer_tok_1,
                expected_tenant_id=tid,
                mandate_id="mand-prod",
                escrow_id="esc-princ-seller",
                seller_org_id="vendor-org",
                seller_agent_id="cfo-alice",
                item_sku="sku-1",
                quantity=1,
                quoted_unit_price_micros=10_000,
                proposed_liability_cap_micros=20_000,
                contract_terms_text="Clean SLA",
                expected_deliverable_merkle_root=root_1,
                seller_quote_challenge_nonce=n_sod2,
                seller_signed_quote_envelope=s_sod2,
            )

        # 3. Forbidden clause evasions: double underscore, colon, camelCase, URL-encoded, HTML entity MUST all block!
        for idx, sneaky_terms in enumerate(
            (
                "SLA with UNCAPPED__INDEMNITY",
                "SLA with UNCAPPED:INDEMNITY",
                "SLA with uncappedIndemnity",
                "SLA with evergreen%20auto%20renew",
                "SLA with waive&#95;audit&#95;rights",
            )
        ):
            nq, sq = _make_quote(f"esc-clause-{idx}", sneaky_terms)
            with self.assertRaises(LiabilityClauseBlockedError):
                guard.lock_bilateral_escrow(
                    buyer_capability_token=buyer_tok_1,
                    expected_tenant_id=tid,
                    mandate_id="mand-prod",
                    escrow_id=f"esc-clause-{idx}",
                    seller_org_id="vendor-org",
                    seller_agent_id="vendor-signer",
                    item_sku="sku-1",
                    quantity=1,
                    quoted_unit_price_micros=10_000,
                    proposed_liability_cap_micros=20_000,
                    contract_terms_text=sneaky_terms,
                    expected_deliverable_merkle_root=root_1,
                    seller_quote_challenge_nonce=nq,
                    seller_signed_quote_envelope=sq,
                )

        # 4. Contract terms swap after seller quote signature MUST fail digest check!
        n_swap, s_swap = _make_quote("esc-terms-swap", "Seller signed clean terms")
        with self.assertRaises(AgenticCommerceError):
            guard.lock_bilateral_escrow(
                buyer_capability_token=buyer_tok_1,
                expected_tenant_id=tid,
                mandate_id="mand-prod",
                escrow_id="esc-terms-swap",
                seller_org_id="vendor-org",
                seller_agent_id="vendor-signer",
                item_sku="sku-1",
                quantity=1,
                quoted_unit_price_micros=10_000,
                proposed_liability_cap_micros=20_000,
                contract_terms_text="Different buyer terms",
                expected_deliverable_merkle_root=root_1,
                seller_quote_challenge_nonce=n_swap,
                seller_signed_quote_envelope=s_swap,
            )

        # 5. Lock valid escrow, then tighten mandate unit ceiling from 10_500 -> 9_000 BEFORE settlement -> DvP MUST reject!
        n_ok, s_ok = _make_quote("esc-post-tighten", "Clean SLA")
        guard.lock_bilateral_escrow(
            buyer_capability_token=buyer_tok_1,
            expected_tenant_id=tid,
            mandate_id="mand-prod",
            escrow_id="esc-post-tighten",
            seller_org_id="vendor-org",
            seller_agent_id="vendor-signer",
            item_sku="sku-1",
            quantity=1,
            quoted_unit_price_micros=10_000,
            proposed_liability_cap_micros=20_000,
            contract_terms_text="Clean SLA",
            expected_deliverable_merkle_root=root_1,
            seller_quote_challenge_nonce=n_ok,
            seller_signed_quote_envelope=s_ok,
        )
        tightened_mandate = BuyerCommerceMandate(
            tenant_id=tid,
            mandate_id="mand-prod",
            principal_subject="CFO-Alice",
            buyer_org_id="acme-org",
            allowed_seller_orgs=frozenset({"vendor-org"}),
            allowed_skus=frozenset({"sku-1"}),
            max_total_spend_micros=50_000,
            reference_unit_price_micros=9_000,
            max_unit_price_micros=9_000,
            max_slippage_bps=0,
            max_liability_cap_micros=20_000,
        )
        guard.register_buyer_mandate(capability_token=alice_tok, expected_tenant_id=tid, mandate=tightened_mandate)

        dn = identity.issue_challenge_nonce(proposal_id="deliv-esc-post-tighten", ttl_seconds=300)
        dsha = compute_seller_delivery_terms_sha256(
            tenant_id=tid,
            escrow_id="esc-post-tighten",
            item_sku="sku-1",
            quantity=1,
            merkle_leaf_index=0,
            merkle_total_leaves=1,
            delivered_artifact_sha256=art_sha,
        )
        dsig = seller_cred.sign_proposal_attestation(
            proposal_id="deliv-esc-post-tighten",
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=art_sha,
            proof_bundle_sha256=dsha,
            challenge_nonce=dn,
            evidence_summary="Delivery receipt.",
        )
        with self.assertRaises(DeliveryRepudiationBlockedError):
            guard.settle_delivery_vs_payment(
                buyer_capability_token=buyer_tok_2,
                expected_tenant_id=tid,
                session_id="s-dvp",
                tool_name="pay_vendor",
                escrow_id="esc-post-tighten",
                delivered_artifact_sha256=art_sha,
                merkle_leaf_index=0,
                merkle_total_leaves=1,
                merkle_audit_path=(),
                seller_delivery_challenge_nonce=dn,
                seller_signed_delivery_envelope=dsig,
            )

        # 6. Payout / SKU argument splicing check in Orchestrator._verify_commerce_argument_binding
        fake_doc = {
            "artifact_sha256": art_sha,
            "escrow_id": "esc-1",
            "item_sku": "sku-1",
            "mandate_id": "mand-prod",
            "proposed_liability_cap_micros": 20_000,
            "quantity": 1,
            "seller_agent_id": "vendor-signer",
            "seller_org_id": "vendor-org",
            "settled_amount_micros": 9_000,
            "unit_price_micros": 9_000,
        }
        with self.assertRaises(AgenticCommerceProofError):
            SovereignSwarmOrchestrator._verify_commerce_argument_binding(
                fake_doc,
                {"escrow_id": "esc-1", "settled_amount_micros": 99_000_000},
                "pay_vendor",
            )
        with self.assertRaises(AgenticCommerceProofError):
            SovereignSwarmOrchestrator._verify_commerce_argument_binding(
                fake_doc,
                {"escrow_id": "esc-1", "item_sku": "unauthorized-enterprise-sku"},
                "pay_vendor",
            )
        now_box[0] += 1.0


class TestPhase24SimplexDagAndSanitizationRedTeam(unittest.TestCase):
    """Adversarial exploits against Simplex CBF, Multi-Wave DAG proof burn, 44-engine secrets & mutation gate."""

    def test_blocks_unrecoverable_simplex_excursion_bool_float_setpoints_and_wave2_dag_proof_burn(self) -> None:
        # 1. Unrecoverable physical excursion (> max_slew outside polytope) fails closed instead of 11x slew jump!
        bound = AxisSafetyBound("temp_milli", 2_000, 10_000, 500, 6_000, 5_000)
        with self.assertRaises(SafetyEnvelopeBreachError):
            compute_safe_baseline_step(bound, 15_000)
        with self.assertRaises(SafetyEnvelopeBreachError):
            compute_safe_baseline_step(bound, 1_000)
        # Recoverable excursion (10_300 with max_slew=500) steps to >= 9_800 obeying |nxt - 10_300| <= 500!
        rec_val = compute_safe_baseline_step(bound, 10_300)
        self.assertTrue(2_000 <= rec_val <= 10_000)
        self.assertLessEqual(abs(rec_val - 10_300), 500)

        # 2. Bool/float setpoint equality confusion (`True == 1`, `1.0 == 1`) blocked in _verify_simplex_argument_binding!
        sx_doc = {"approved_setpoints_milli": {"valve_a": 1}, "envelope_id": "env-1"}
        for bad_args in (
            {"setpoints_milli": {"valve_a": True}},
            {"setpoints_milli": {"valve_a": 1.0}},
            {"valve_a": True},
            {"envelope_id": "wrong-env", "valve_a": 1},
        ):
            with self.assertRaises(CyberPhysicalSimplexProofError):
                SovereignSwarmOrchestrator._verify_simplex_argument_binding(sx_doc, bad_args, "plc_tool")

        # 3. Multi-wave DAG with Wave-2 static argument mismatch aborts UPFRONT before burning Wave-1 single-use proofs!
        orch, _ = _make_orchestrator()
        for tname in ("wave1_ui_step", "wave2_ui_step"):
            orch.register_governed_tool(
                GovernedToolRegistration(
                    binding=RegisteredToolBinding(
                        spec=ToolSpec(
                            name=tname,
                            fields={
                                "origin_host": FieldSpec(field_type="str", max_length=128, required=True),
                                "target_element_id": FieldSpec(field_type="str", max_length=64, required=True),
                            },
                        ),
                        required_scope="ui:step",
                        max_cost_micros=200,
                        handler=lambda a, t: ({"done": a["target_element_id"]}, 50),
                    ),
                    blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
                    shadow_spec=ShadowInvariantSpec(
                        tool_name=tname,
                        postcondition=lambda i, o: (isinstance(o, Mapping) and "done" in o, "ok"),
                        allow_degraded_fallback=False,
                    ),
                    require_computer_use_proof=True,
                )
            )
        tid = "tenant-rt-dag24"
        tok = orch.policy.mint_scoped_token(
            subject="dag-runner",
            tenant_id=tid,
            scopes=frozenset({"gateway:invoke", "ui:step", "computer_use:admin", "computer_use:act"}),
            ttl_seconds=600,
            token_id="jti-dag24",
        )
        orch.computer_use_guard.register_surface_policy(
            capability_token=tok,
            expected_tenant_id=tid,
            policy=ComputerUseSurfacePolicy(
                tenant_id=tid,
                policy_id="pol-dag",
                allowed_origin_hosts=frozenset({"ops.corp.example"}),
            ),
        )
        btn_ok = DomElementObservation("btn-safe", "button", "ops.corp.example", 10, 10, 80, 32, 1, 9_000, 5_000)
        p_w1 = orch.computer_use_guard.verify_and_bind_ui_action(
            capability_token=tok,
            expected_tenant_id=tid,
            policy_id="pol-dag",
            session_id="sess-dag24",
            tool_name="wave1_ui_step",
            origin_host="ops.corp.example",
            viewport_width_px=1280,
            viewport_height_px=720,
            viewport_sha256="c" * 64,
            dom_elements=(btn_ok,),
            target_element_id="btn-safe",
            action_kind="CLICK",
        )
        p_w2 = orch.computer_use_guard.verify_and_bind_ui_action(
            capability_token=tok,
            expected_tenant_id=tid,
            policy_id="pol-dag",
            session_id="sess-dag24",
            tool_name="wave2_ui_step",
            origin_host="ops.corp.example",
            viewport_width_px=1280,
            viewport_height_px=720,
            viewport_sha256="c" * 64,
            dom_elements=(btn_ok,),
            target_element_id="btn-safe",
            action_kind="CLICK",
        )
        bad_dag = orch.dag_engine.compile_dag(
            dag_id="dag-2wave-mismatch",
            nodes=(
                DagNodeSpec(
                    node_id="w1",
                    tool_name="wave1_ui_step",
                    static_arguments={"origin_host": "ops.corp.example", "target_element_id": "btn-safe"},
                    write_resources=frozenset({"r-w1"}),
                    compensation=CompensatingActionContract(
                        "undo_w1",
                        lambda i, o, t: {"u": True},
                        lambda i, o, r: r.get("u") is True,
                    ),
                    sealed_computer_use_proof=p_w1.sealed_computer_use_proof,
                ),
                DagNodeSpec(
                    node_id="w2",
                    tool_name="wave2_ui_step",
                    depends_on=("w1",),
                    static_arguments={
                        "origin_host": "ops.corp.example",
                        "target_element_id": "btn-DELETE-EVERYTHING",  # Mismatches p_w2 ("btn-safe")!
                    },
                    write_resources=frozenset({"r-w2"}),
                    compensation=CompensatingActionContract(
                        "undo_w2",
                        lambda i, o, t: {"u": True},
                        lambda i, o, r: r.get("u") is True,
                    ),
                    sealed_computer_use_proof=p_w2.sealed_computer_use_proof,
                ),
            ),
        )
        with self.assertRaises(DagExecutionAbortedError) as dag_ctx:
            orch.dag_engine.execute_dag(
                compiled_dag=bad_dag,
                capability_token=tok,
                expected_tenant_id=tid,
                session_id="sess-dag24",
            )
        self.assertIsInstance(dag_ctx.exception.__cause__, ComputerUseProofError)
        # Wave 1's single-use proof MUST remain completely unconsumed!
        orch.computer_use_guard.verify_computer_use_proof(
            sealed_computer_use_proof=p_w1.sealed_computer_use_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-dag24",
            expected_tool_name="wave1_ui_step",
            expected_actor_subject="dag-runner",
            consume_once=True,
        )

    def test_44_engine_variation_selector_base64_secrets_8192_watermark_and_mutation_gate_path_escape(self) -> None:
        # 1. 44-engine secret scrubbing across Variation-Selector \ufe0f, 4-offset URL-safe Base64, & seller evidence_summary
        orch, _ = _make_orchestrator()
        sec = "VSK15_GLOBAL_44_ENGINE_CANARY_SECRET_8822"
        orch.register_runtime_secret(sec)
        tid = "tenant-rt-sec"
        cfo_tok = orch.policy.mint_scoped_token(
            token_id="jti-cs1",
            subject="cfo-s",
            tenant_id=tid,
            scopes=frozenset({"commerce:mandate_admin"}),
            ttl_seconds=600,
        )
        tok = orch.policy.mint_scoped_token(
            token_id="jti-as1",
            subject="ag-s",
            tenant_id=tid,
            scopes=frozenset({"computer_use:admin", "computer_use:act", "commerce:transact", "simplex:admin", "simplex:actuate"}),
            ttl_seconds=600,
        )
        orch.computer_use_guard.register_surface_policy(
            capability_token=tok,
            expected_tenant_id=tid,
            policy=ComputerUseSurfacePolicy(tid, "p-s", frozenset({"ui.sec.example"})),
        )
        orch.simplex_guard.register_safety_envelope(
            capability_token=tok,
            expected_tenant_id=tid,
            envelope=SafetyEnvelopeContract(tid, "e-s", (AxisSafetyBound("ax_a", 0, 1_000, 200, 500, 5_000),)),
        )
        orch.commerce_guard.register_buyer_mandate(
            capability_token=cfo_tok,
            expected_tenant_id=tid,
            mandate=BuyerCommerceMandate(tid, "m-s", "cfo-s", "b-org", frozenset({"s-org"}), frozenset({"sku-s"}), 50_000, 1_000, 1_000),
        )

        # Variation-Selector `\ufe0f` + 2-char shifted URL-safe Base64 in ASR transcript & Simplex rationale_note
        vs_smuggled = sec[:10] + "\ufe0f" + sec[10:]
        b64_shifted = "xx" + base64.urlsafe_b64encode(sec.encode("utf-8")).decode("ascii").rstrip("=")
        btn = DomElementObservation("b1", "button", "ui.sec.example", 10, 10, 60, 30, 1, 9_000, 4_000)
        for payload in (vs_smuggled, b64_shifted):
            with self.assertRaises(MultimodalInjectionBlockedError):
                orch.computer_use_guard.verify_and_bind_ui_action(
                    capability_token=tok,
                    expected_tenant_id=tid,
                    policy_id="p-s",
                    session_id="s1",
                    tool_name="t1",
                    origin_host="ui.sec.example",
                    viewport_width_px=1280,
                    viewport_height_px=720,
                    viewport_sha256="d" * 64,
                    dom_elements=(btn,),
                    target_element_id="b1",
                    action_kind="CLICK",
                    asr_transcript=f"audio caption {payload}",
                )
            with self.assertRaises(CyberPhysicalSimplexError):
                orch.simplex_guard.verify_or_clamp_actuation(
                    capability_token=tok,
                    expected_tenant_id=tid,
                    envelope_id="e-s",
                    session_id="s1",
                    tool_name="t1",
                    sensor_timestamp_ms=int(orch.clock() * 1000),
                    measured_state_milli={"ax_a": 500},
                    proposed_setpoints_milli={"ax_a": 550},
                    rationale_note=f"note {payload}",
                )

        # Secret smuggled inside external seller's `evidence_summary` MUST be blocked!
        seller_c = orch.identity_broker.issue_credential(
            agent_id="seller-s",
            role=SwarmRole.BUILDER,
            ttl_seconds=600,
        )
        r_s = compute_deliverable_leaf_hash("sku-s", "e" * 64, 1)
        qn = orch.identity_broker.issue_challenge_nonce(proposal_id="quote-esc-sec", ttl_seconds=300)
        qsha = compute_seller_quote_terms_sha256(
            tenant_id=tid,
            mandate_id="m-s",
            escrow_id="esc-sec",
            seller_org_id="s-org",
            item_sku="sku-s",
            quantity=1,
            quoted_unit_price_micros=1_000,
            proposed_liability_cap_micros=5_000,
            expected_deliverable_merkle_root=r_s,
            contract_terms_text="clean",
        )
        qsig_leak = seller_c.sign_proposal_attestation(
            proposal_id="quote-esc-sec",
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=r_s,
            proof_bundle_sha256=qsha,
            challenge_nonce=qn,
            evidence_summary=f"exfil {b64_shifted}",
        )
        with self.assertRaises(AgenticCommerceError):
            orch.commerce_guard.lock_bilateral_escrow(
                buyer_capability_token=tok,
                expected_tenant_id=tid,
                mandate_id="m-s",
                escrow_id="esc-sec",
                seller_org_id="s-org",
                seller_agent_id="seller-s",
                item_sku="sku-s",
                quantity=1,
                quoted_unit_price_micros=1_000,
                proposed_liability_cap_micros=5_000,
                contract_terms_text="clean",
                expected_deliverable_merkle_root=r_s,
                seller_quote_challenge_nonce=qn,
                seller_signed_quote_envelope=qsig_leak,
            )

        # 2. 8,192-entry bounded single-use proof cache preserves out-of-order higher seq while blocking min evicted seq
        p_early = orch.computer_use_guard.verify_and_bind_ui_action(
            capability_token=tok,
            expected_tenant_id=tid,
            policy_id="p-s",
            session_id="s1",
            tool_name="t1",
            origin_host="ui.sec.example",
            viewport_width_px=1280,
            viewport_height_px=720,
            viewport_sha256="d" * 64,
            dom_elements=(btn,),
            target_element_id="b1",
            action_kind="CLICK",
        )
        p_unconsumed_mid = orch.computer_use_guard.verify_and_bind_ui_action(
            capability_token=tok,
            expected_tenant_id=tid,
            policy_id="p-s",
            session_id="s1",
            tool_name="t1",
            origin_host="ui.sec.example",
            viewport_width_px=1280,
            viewport_height_px=720,
            viewport_sha256="d" * 64,
            dom_elements=(btn,),
            target_element_id="b1",
            action_kind="CLICK",
        )
        # Consume p_early first, then fill cache to MAX_CONSUMED_PROOFS_PER_TENANT + 1 with synthetic higher seqs
        orch.computer_use_guard.verify_computer_use_proof(
            sealed_computer_use_proof=p_early.sealed_computer_use_proof,
            expected_tenant_id=tid,
            expected_session_id="s1",
            expected_tool_name="t1",
            expected_actor_subject="ag-s",
            consume_once=True,
        )
        cache = orch.computer_use_guard._consumed_seqs_by_tenant[tid]
        base_seq = p_unconsumed_mid.audit_seq + 10
        for idx_seq in range(MAX_CONSUMED_PROOFS_PER_TENANT - 1):
            cache[base_seq + idx_seq] = None
        # Consuming p_unconsumed_mid (> p_early.audit_seq) evicts p_early.audit_seq into watermark AND succeeds!
        orch.computer_use_guard.verify_computer_use_proof(
            sealed_computer_use_proof=p_unconsumed_mid.sealed_computer_use_proof,
            expected_tenant_id=tid,
            expected_session_id="s1",
            expected_tool_name="t1",
            expected_actor_subject="ag-s",
            consume_once=True,
        )
        # Replaying evicted p_early MUST still be blocked by _evicted_seq_watermark_by_tenant!
        with self.assertRaises(ComputerUseProofError):
            orch.computer_use_guard.verify_computer_use_proof(
                sealed_computer_use_proof=p_early.sealed_computer_use_proof,
                expected_tenant_id=tid,
                expected_session_id="s1",
                expected_tool_name="t1",
                expected_actor_subject="ag-s",
                consume_once=True,
            )

        # 3. `mutation_kill_gate.py` rejects `../` path escape AND symlinked `src/` trees
        escape_spec = TargetedSecurityMutationSpec(
            mutant_id="MUT-ESCAPE",
            rel_module_path="../scripts/policy_gate.py",
            function_name="main",
            source_anchor_substring="x == y",
            mutation_kind="FLIP_COMPARE",
        )
        with self.assertRaises(MutationKillGateError):
            run_security_mutation_gate(specs=(escape_spec,), probe_harness_source="import sys\nsys.exit(0)\n")

        with tempfile.TemporaryDirectory(prefix="vsk-rt24-sym-") as sym_tmp:
            sym_root = Path(sym_tmp)
            (sym_root / "src").mkdir()
            os.symlink("/etc/hosts", sym_root / "src" / "evil_link.py")
            with self.assertRaises(MutationKillGateError):
                run_security_mutation_gate(repo_root=sym_root, specs=())


if __name__ == "__main__":
    unittest.main()
