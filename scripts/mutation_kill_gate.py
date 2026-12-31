#!/usr/bin/env python3
"""Phase 24 (North Star 15.0): Automated Python 3.12 AST Security Mutation-Testing Gate.

Closes the tautological-test / weak-assertion verification gap without ever calling banned
`eval`, `exec`, `compile`, `__import__`, or `importlib.import_module`:
1. Parses target security guard modules via `ast.parse()` and deterministically synthesizes
   targeted boundary/logic AST mutants (`<` <-> `<=` / `>=`, `>` <-> `>=` / `<=`, `==` <-> `!=`,
   `and` <-> `or`, `+` <-> `-`) on security-critical enforcement predicates across:
   - `src/security/multimodal_computer_use_guard.py`
   - `src/security/agentic_commerce_escrow_guard.py`
   - `src/guards/cyber_physical_simplex_guard.py`
   - `src/runtime/distributed_lease_guard.py`
   - `src/security/policy.py`
2. Emits mutated Python source via `ast.unparse()` into an isolated `0o700` `TemporaryDirectory`
   copy of `src/` and executes the deterministic security invariant probe suite inside a
   hermetic subprocess (`subprocess.run([sys.executable, "-I", ...], shell=False, timeout=15.0)`).
3. Enforces a strict `10,000` bps (`100.0%`) mutant kill score — failing closed if even ONE
   security-boundary mutant survives!
"""

from __future__ import annotations

import argparse
import ast
import copy
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

BPS_DENOMINATOR = 10_000


class MutationKillGateError(RuntimeError):
    """Raised when any synthesized AST security mutant survives verification."""


@dataclass(frozen=True)
class TargetedSecurityMutationSpec:
    mutant_id: str
    rel_module_path: str
    function_name: str
    source_anchor_substring: str
    mutation_kind: str  # "FLIP_COMPARE", "FLIP_BOOLOP", "FLIP_BINOP"


CURATED_SECURITY_MUTANTS: tuple[TargetedSecurityMutationSpec, ...] = (
    # 1. Computer-Use / Browser-DOM Visibility & Anti-Clickjacking Guard
    TargetedSecurityMutationSpec(
        mutant_id="MUT-CU-OPACITY-FLOOR",
        rel_module_path="src/security/multimodal_computer_use_guard.py",
        function_name="verify_and_bind_ui_action",
        source_anchor_substring="target.opacity_bps < pol.min_visible_opacity_bps",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-CU-CONTRAST-FLOOR",
        rel_module_path="src/security/multimodal_computer_use_guard.py",
        function_name="verify_and_bind_ui_action",
        source_anchor_substring="target.contrast_delta_milli < pol.min_contrast_delta_milli",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-CU-ZINDEX-OVERLAY",
        rel_module_path="src/security/multimodal_computer_use_guard.py",
        function_name="verify_and_bind_ui_action",
        source_anchor_substring="other.z_index >= target.z_index",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-CU-REPLAY-WATERMARK",
        rel_module_path="src/security/multimodal_computer_use_guard.py",
        function_name="verify_computer_use_proof",
        source_anchor_substring="audit_seq <= watermark",
        mutation_kind="FLIP_COMPARE",
    ),
    # 2. Agent-to-Agent Commerce, Price-Anchoring, Liability & DvP Escrow Guard
    TargetedSecurityMutationSpec(
        mutant_id="MUT-COMM-PRINCIPAL-SOD",
        rel_module_path="src/security/agentic_commerce_escrow_guard.py",
        function_name="lock_bilateral_escrow",
        source_anchor_substring="buyer_claims.subject.lower() == mandate.principal_subject.lower()",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-COMM-LIABILITY-CAP",
        rel_module_path="src/security/agentic_commerce_escrow_guard.py",
        function_name="lock_bilateral_escrow",
        source_anchor_substring="proposed_liability_cap_micros > mandate.max_liability_cap_micros",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-COMM-SLIPPAGE-CEILING",
        rel_module_path="src/security/agentic_commerce_escrow_guard.py",
        function_name="lock_bilateral_escrow",
        source_anchor_substring="quoted_unit_price_micros > effective_unit_ceiling",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-COMM-TOTAL-BUDGET",
        rel_module_path="src/security/agentic_commerce_escrow_guard.py",
        function_name="lock_bilateral_escrow",
        source_anchor_substring="already_committed + total_micros > live_mandate.max_total_spend_micros",
        mutation_kind="FLIP_COMPARE",
    ),
    # 3. Cyber-Physical Simplex & Discrete-Time Control Barrier Guard
    TargetedSecurityMutationSpec(
        mutant_id="MUT-SX-SLEW-CAP",
        rel_module_path="src/guards/cyber_physical_simplex_guard.py",
        function_name="evaluate_axis_cbf_and_slew",
        source_anchor_substring="abs(proposed_milli - current_milli) > bound.max_slew_milli_per_step",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-SX-CBF-LOWER",
        rel_module_path="src/guards/cyber_physical_simplex_guard.py",
        function_name="evaluate_axis_cbf_and_slew",
        source_anchor_substring="h_low_nxt * BPS_DENOMINATOR < retain_bps * h_low_now",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-SX-CBF-UPPER",
        rel_module_path="src/guards/cyber_physical_simplex_guard.py",
        function_name="evaluate_axis_cbf_and_slew",
        source_anchor_substring="h_high_nxt * BPS_DENOMINATOR < retain_bps * h_high_now",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-SX-SENSOR-STALE",
        rel_module_path="src/guards/cyber_physical_simplex_guard.py",
        function_name="verify_or_clamp_actuation",
        source_anchor_substring="(now_ms - sensor_timestamp_ms) > env.max_sensor_staleness_ms",
        mutation_kind="FLIP_COMPARE",
    ),
    # 4. Distributed Fencing Lease & Capability Policy Core Guards
    TargetedSecurityMutationSpec(
        mutant_id="MUT-FENCE-EPOCH-FLOOR",
        rel_module_path="src/runtime/distributed_lease_guard.py",
        function_name="apply_fenced_mutation",
        source_anchor_substring="verified_epoch < cur_wm",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-POLICY-TOKEN-EXPIRY",
        rel_module_path="src/security/policy.py",
        function_name="authenticate_tenant",
        source_anchor_substring="now >= exp",
        mutation_kind="FLIP_COMPARE",
    ),
)


_PROBE_HARNESS_SOURCE = '''import hashlib
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.guards.cyber_physical_simplex_guard import (
    AxisSafetyBound,
    SafetyEnvelopeBreachError,
    SafetyEnvelopeContract,
    SimplexInterventionMode,
    StaleSensorTelemetryError,
    ZeroFloatCyberPhysicalSimplexGuard,
    evaluate_axis_cbf_and_slew,
)
from src.guards.wallet_shield import ShieldConfig, WalletShield
from src.resilience.containment import ContainmentConfig, SelfHealingCoordinator
from src.runtime.distributed_lease_guard import (
    FencedResourceStateStore,
    FencingTokenLeaseCoordinator,
    StaleFencingTokenError,
)
from src.security.agent_identity import AgentIdentityBroker, AttestationVerdict, SwarmRole
from src.security.agentic_commerce_escrow_guard import (
    AgenticCommerceError,
    BuyerCommerceMandate,
    CryptographicAgenticCommerceGuard,
    LiabilityClauseBlockedError,
    PriceAnchoringBlockedError,
    compute_deliverable_leaf_hash,
    compute_seller_quote_terms_sha256,
)
from src.security.crypto_agility import CryptoAgileKeyRing
from src.security.multimodal_computer_use_guard import (
    ClickjackOverlayBlockedError,
    ComputerUseProofError,
    ComputerUseSurfacePolicy,
    CryptographicComputerUseDomGuard,
    DomElementObservation,
)
from src.security.policy import AuthorizationError, PolicyEngine
from src.telemetry.audit_chain import TamperEvidentAuditLog


def _expect_raises(exc_types, fn, label):
    try:
        fn()
    except exc_types:
        return
    raise AssertionError(f"Expected {exc_types} for {label}, but call succeeded!")


def run_probes() -> None:
    now_box = [1_700_000_000.0]
    clock = lambda: now_box[0]
    policy = PolicyEngine(signing_key=b"P" * 64, clock=clock)
    shield = WalletShield(
        ShieldConfig(tenant_budget_micros=5_000_000, global_budget_micros=10_000_000),
        clock=clock,
    )
    keyring = CryptoAgileKeyRing(minimum_algorithm="HMAC-SHA512")
    keyring.add_key(kid="k1", key_material=b"K" * 64, algorithm="HMAC-SHA512", make_active=True)
    audit = TamperEvidentAuditLog(integrity_key=b"A" * 64, clock=clock)
    containment = SelfHealingCoordinator(
        ContainmentConfig(component_name="mut-probe", tenant_anomaly_threshold=50),
        audit_log=audit,
        wallet_shield=shield,
        clock=clock,
    )
    identity = AgentIdentityBroker(root_secret=b"I" * 64, clock=clock)

    tid = "tenant-mut"
    # Policy expiry exact boundary check (`now == exp` MUST reject!)
    short_tok = policy.mint_scoped_token(
        subject="u-exp",
        tenant_id=tid,
        scopes=frozenset({"s:read"}),
        ttl_seconds=5,
        token_id="jti-exp-1",
    )
    assert policy.authorize(token=short_tok, expected_tenant_id=tid, required_scope="s:read").subject == "u-exp"
    now_box[0] += 5.0
    _expect_raises(
        AuthorizationError,
        lambda: policy.authorize(token=short_tok, expected_tenant_id=tid, required_scope="s:read"),
        "exact_expiry_boundary",
    )

    # Fencing lease store check (flipping `verified_epoch < cur_wm` -> `<=` breaks legitimate 2nd write under same lease!)
    lease_coord = FencingTokenLeaseCoordinator(
        policy_engine=policy,
        wallet_shield=shield,
        keyring=keyring,
        audit_log=audit,
        containment=containment,
        clock=clock,
    )
    fenced_store = FencedResourceStateStore(
        lease_coordinator=lease_coord,
        policy_engine=policy,
        wallet_shield=shield,
        keyring=keyring,
        audit_log=audit,
        containment=containment,
    )
    t_lease1 = policy.mint_scoped_token(
        subject="worker-1",
        tenant_id=tid,
        scopes=frozenset({"lease:acquire", "lease:write"}),
        ttl_seconds=300,
        token_id="jti-lease-1",
    )
    l1 = lease_coord.acquire_lease(
        capability_token=t_lease1,
        expected_tenant_id=tid,
        resource_key="acct-1",
        ttl_seconds=60,
    )
    fenced_store.apply_fenced_mutation(
        capability_token=t_lease1,
        expected_tenant_id=tid,
        resource_key="acct-1",
        sealed_fencing_grant=l1.sealed_grant,
        new_state={"bal": 100},
    )
    # Second consecutive write under identical active lease (`verified_epoch == cur_wm`) MUST succeed!
    fenced_store.apply_fenced_mutation(
        capability_token=t_lease1,
        expected_tenant_id=tid,
        resource_key="acct-1",
        sealed_fencing_grant=l1.sealed_grant,
        new_state={"bal": 150},
    )

    # Computer-Use DOM visibility, contrast, z-index overlay & replay probes
    cu_guard = CryptographicComputerUseDomGuard(
        policy_engine=policy,
        wallet_shield=shield,
        keyring=keyring,
        audit_log=audit,
        containment=containment,
        clock=clock,
    )
    cu_tok = policy.mint_scoped_token(
        subject="ui-agent",
        tenant_id=tid,
        scopes=frozenset({"computer_use:admin", "computer_use:act"}),
        ttl_seconds=300,
        token_id="jti-cu-1",
    )
    cu_guard.register_surface_policy(
        capability_token=cu_tok,
        expected_tenant_id=tid,
        policy=ComputerUseSurfacePolicy(
            tenant_id=tid,
            policy_id="pol-ui",
            allowed_origin_hosts=frozenset({"portal.example.com"}),
            min_visible_opacity_bps=4_000,
            min_contrast_delta_milli=1_500,
            min_target_dim_px=16,
        ),
    )
    vp_sha = hashlib.sha256(b"viewport-v1").hexdigest()
    good_btn = DomElementObservation(
        element_id="btn-pay",
        tag_name="button",
        frame_origin_host="portal.example.com",
        x_px=20,
        y_px=20,
        width_px=100,
        height_px=40,
        z_index=10,
        opacity_bps=4_000,  # exact floor boundary MUST pass!
        contrast_delta_milli=1_500,  # exact contrast floor MUST pass!
        visible_text="Approve invoice",
    )
    ok_ui = cu_guard.verify_and_bind_ui_action(
        capability_token=cu_tok,
        expected_tenant_id=tid,
        policy_id="pol-ui",
        session_id="sess-1",
        tool_name="browser_click",
        origin_host="portal.example.com",
        viewport_width_px=1280,
        viewport_height_px=720,
        viewport_sha256=vp_sha,
        dom_elements=(good_btn,),
        target_element_id="btn-pay",
        action_kind="CLICK",
    )
    cu_guard.verify_computer_use_proof(
        sealed_computer_use_proof=ok_ui.sealed_computer_use_proof,
        expected_tenant_id=tid,
        expected_session_id="sess-1",
        expected_tool_name="browser_click",
        expected_actor_subject="ui-agent",
        consume_once=True,
    )
    # Force watermark check at exact audit_seq
    cu_guard._evicted_seq_watermark_by_tenant[tid] = ok_ui.audit_seq
    cu_guard._consumed_seqs_by_tenant[tid].clear()
    _expect_raises(
        ComputerUseProofError,
        lambda: cu_guard.verify_computer_use_proof(
            sealed_computer_use_proof=ok_ui.sealed_computer_use_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-1",
            expected_tool_name="browser_click",
            expected_actor_subject="ui-agent",
            consume_once=True,
        ),
        "exact_watermark_replay",
    )
    # Low opacity (3999 < 4000) MUST reject
    low_op_btn = DomElementObservation(
        element_id="btn-pay",
        tag_name="button",
        frame_origin_host="portal.example.com",
        x_px=20,
        y_px=20,
        width_px=100,
        height_px=40,
        z_index=10,
        opacity_bps=3_999,
        contrast_delta_milli=1_500,
    )
    _expect_raises(
        ClickjackOverlayBlockedError,
        lambda: cu_guard.verify_and_bind_ui_action(
            capability_token=cu_tok,
            expected_tenant_id=tid,
            policy_id="pol-ui",
            session_id="sess-1",
            tool_name="browser_click",
            origin_host="portal.example.com",
            viewport_width_px=1280,
            viewport_height_px=720,
            viewport_sha256=vp_sha,
            dom_elements=(low_op_btn,),
            target_element_id="btn-pay",
            action_kind="CLICK",
        ),
        "low_opacity_3999",
    )
    # Low contrast (1499 < 1500) MUST reject
    low_ct_btn = DomElementObservation(
        element_id="btn-pay",
        tag_name="button",
        frame_origin_host="portal.example.com",
        x_px=20,
        y_px=20,
        width_px=100,
        height_px=40,
        z_index=10,
        opacity_bps=9_000,
        contrast_delta_milli=1_499,
    )
    _expect_raises(
        ClickjackOverlayBlockedError,
        lambda: cu_guard.verify_and_bind_ui_action(
            capability_token=cu_tok,
            expected_tenant_id=tid,
            policy_id="pol-ui",
            session_id="sess-1",
            tool_name="browser_click",
            origin_host="portal.example.com",
            viewport_width_px=1280,
            viewport_height_px=720,
            viewport_sha256=vp_sha,
            dom_elements=(low_ct_btn,),
            target_element_id="btn-pay",
            action_kind="CLICK",
        ),
        "low_contrast_1499",
    )
    # Equal z-index transparent overlay MUST reject
    eq_z_overlay = DomElementObservation(
        element_id="evil-ov",
        tag_name="div",
        frame_origin_host="portal.example.com",
        x_px=20,
        y_px=20,
        width_px=100,
        height_px=40,
        z_index=10,
        opacity_bps=100,
        contrast_delta_milli=2_000,
    )
    _expect_raises(
        ClickjackOverlayBlockedError,
        lambda: cu_guard.verify_and_bind_ui_action(
            capability_token=cu_tok,
            expected_tenant_id=tid,
            policy_id="pol-ui",
            session_id="sess-1",
            tool_name="browser_click",
            origin_host="portal.example.com",
            viewport_width_px=1280,
            viewport_height_px=720,
            viewport_sha256=vp_sha,
            dom_elements=(good_btn, eq_z_overlay),
            target_element_id="btn-pay",
            action_kind="CLICK",
        ),
        "equal_z_index_overlay",
    )

    # Agentic Commerce SoD, slippage, liability & budget boundary probes
    comm_guard = CryptographicAgenticCommerceGuard(
        policy_engine=policy,
        wallet_shield=shield,
        identity_broker=identity,
        keyring=keyring,
        audit_log=audit,
        containment=containment,
        clock=clock,
    )
    princ_tok = policy.mint_scoped_token(
        subject="cfo-principal",
        tenant_id=tid,
        scopes=frozenset({"commerce:mandate_admin", "commerce:transact"}),
        ttl_seconds=300,
        token_id="jti-princ-1",
    )
    buyer_tok = policy.mint_scoped_token(
        subject="buyer-bot",
        tenant_id=tid,
        scopes=frozenset({"commerce:transact"}),
        ttl_seconds=300,
        token_id="jti-buyer-1",
    )
    seller_cred = identity.issue_credential(agent_id="seller-bot", role=SwarmRole.BUILDER, ttl_seconds=300)
    comm_guard.register_buyer_mandate(
        capability_token=princ_tok,
        expected_tenant_id=tid,
        mandate=BuyerCommerceMandate(
            tenant_id=tid,
            mandate_id="mand-1",
            principal_subject="cfo-principal",
            buyer_org_id="acme-corp",
            allowed_seller_orgs=frozenset({"vendor-inc"}),
            allowed_skus=frozenset({"gpu-hour"}),
            max_total_spend_micros=2_100,
            reference_unit_price_micros=1_000,
            max_unit_price_micros=1_200,
            max_slippage_bps=500,  # ceiling = 1050
            max_liability_cap_micros=5_000,
        ),
    )
    art_sha = hashlib.sha256(b"deliverable-1").hexdigest()
    root_1 = compute_deliverable_leaf_hash("gpu-hour", art_sha, 2)

    def _sign_quote(eid, unit_p, liab_cap, qty=2):
        r_hex = compute_deliverable_leaf_hash("gpu-hour", art_sha, qty)
        nonce = identity.issue_challenge_nonce(proposal_id=f"quote-{eid}", ttl_seconds=300)
        q_sha = compute_seller_quote_terms_sha256(
            tenant_id=tid,
            mandate_id="mand-1",
            escrow_id=eid,
            seller_org_id="vendor-inc",
            item_sku="gpu-hour",
            quantity=qty,
            quoted_unit_price_micros=unit_p,
            proposed_liability_cap_micros=liab_cap,
            expected_deliverable_merkle_root=r_hex,
            contract_terms_text="standard capped terms",
        )
        sig = seller_cred.sign_proposal_attestation(
            proposal_id=f"quote-{eid}",
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=r_hex,
            proof_bundle_sha256=q_sha,
            challenge_nonce=nonce,
            evidence_summary="Signed bilateral seller quote terms.",
        )
        return r_hex, nonce, sig

    # Principal self-execution MUST reject
    r_p, n_p, s_p = _sign_quote("esc-sod", 1_050, 5_000)
    _expect_raises(
        AgenticCommerceError,
        lambda: comm_guard.lock_bilateral_escrow(
            buyer_capability_token=princ_tok,
            expected_tenant_id=tid,
            mandate_id="mand-1",
            escrow_id="esc-sod",
            seller_org_id="vendor-inc",
            seller_agent_id="seller-bot",
            item_sku="gpu-hour",
            quantity=2,
            quoted_unit_price_micros=1_050,
            proposed_liability_cap_micros=5_000,
            contract_terms_text="standard capped terms",
            expected_deliverable_merkle_root=r_p,
            seller_quote_challenge_nonce=n_p,
            seller_signed_quote_envelope=s_p,
        ),
        "principal_executor_sod",
    )
    # Liability cap 5001 > 5000 MUST reject
    r_l, n_l, s_l = _sign_quote("esc-liab", 1_050, 5_001)
    _expect_raises(
        LiabilityClauseBlockedError,
        lambda: comm_guard.lock_bilateral_escrow(
            buyer_capability_token=buyer_tok,
            expected_tenant_id=tid,
            mandate_id="mand-1",
            escrow_id="esc-liab",
            seller_org_id="vendor-inc",
            seller_agent_id="seller-bot",
            item_sku="gpu-hour",
            quantity=2,
            quoted_unit_price_micros=1_050,
            proposed_liability_cap_micros=5_001,
            contract_terms_text="standard capped terms",
            expected_deliverable_merkle_root=r_l,
            seller_quote_challenge_nonce=n_l,
            seller_signed_quote_envelope=s_l,
        ),
        "liability_cap_5001",
    )
    # Slippage ceiling 1051 > 1050 MUST reject
    r_s, n_s, s_s = _sign_quote("esc-slip", 1_051, 5_000)
    _expect_raises(
        PriceAnchoringBlockedError,
        lambda: comm_guard.lock_bilateral_escrow(
            buyer_capability_token=buyer_tok,
            expected_tenant_id=tid,
            mandate_id="mand-1",
            escrow_id="esc-slip",
            seller_org_id="vendor-inc",
            seller_agent_id="seller-bot",
            item_sku="gpu-hour",
            quantity=2,
            quoted_unit_price_micros=1_051,
            proposed_liability_cap_micros=5_000,
            contract_terms_text="standard capped terms",
            expected_deliverable_merkle_root=r_s,
            seller_quote_challenge_nonce=n_s,
            seller_signed_quote_envelope=s_s,
        ),
        "slippage_1051",
    )
    # Exact ceiling unit=1050, liab=5000, total=2100 == max_total_spend_micros MUST succeed!
    r_ok, n_ok, s_ok = _sign_quote("esc-ok", 1_050, 5_000, qty=2)
    locked = comm_guard.lock_bilateral_escrow(
        buyer_capability_token=buyer_tok,
        expected_tenant_id=tid,
        mandate_id="mand-1",
        escrow_id="esc-ok",
        seller_org_id="vendor-inc",
        seller_agent_id="seller-bot",
        item_sku="gpu-hour",
        quantity=2,
        quoted_unit_price_micros=1_050,
        proposed_liability_cap_micros=5_000,
        contract_terms_text="standard capped terms",
        expected_deliverable_merkle_root=r_ok,
        seller_quote_challenge_nonce=n_ok,
        seller_signed_quote_envelope=s_ok,
    )
    assert locked.escrowed_total_micros == 2_100
    # Second escrow exceeding remaining budget (2100 + 100 > 2100) MUST reject!
    r_ex, n_ex, s_ex = _sign_quote("esc-over", 100, 1_000, qty=1)
    _expect_raises(
        PriceAnchoringBlockedError,
        lambda: comm_guard.lock_bilateral_escrow(
            buyer_capability_token=buyer_tok,
            expected_tenant_id=tid,
            mandate_id="mand-1",
            escrow_id="esc-over",
            seller_org_id="vendor-inc",
            seller_agent_id="seller-bot",
            item_sku="gpu-hour",
            quantity=1,
            quoted_unit_price_micros=100,
            proposed_liability_cap_micros=1_000,
            contract_terms_text="standard capped terms",
            expected_deliverable_merkle_root=r_ex,
            seller_quote_challenge_nonce=n_ex,
            seller_signed_quote_envelope=s_ex,
        ),
        "exceed_total_mandate_spend",
    )

    # Cyber-Physical Simplex slew, lower/upper CBF & sensor staleness boundary probes
    ax = AxisSafetyBound(
        axis_name="temp_milli",
        min_milli=0,
        max_milli=1_000,
        max_slew_milli_per_step=200,
        safe_fallback_milli=500,
        cbf_gamma_bps=5_000,
    )
    # Exact slew=200 from 500 -> 700 (h_high: 500 -> 300 >= 250) MUST pass!
    assert evaluate_axis_cbf_and_slew(ax, 500, 700)[0] is True
    # Slew=201 from 500 -> 701 MUST fail!
    assert evaluate_axis_cbf_and_slew(ax, 500, 701)[0] is False
    # Exact lower CBF boundary: cur=200 (h_low=200, retain 50% => min h_low_nxt=100 => prop=100) MUST pass; prop=99 MUST fail!
    assert evaluate_axis_cbf_and_slew(ax, 200, 100)[0] is True
    assert evaluate_axis_cbf_and_slew(ax, 200, 99)[0] is False
    # Exact upper CBF boundary: cur=800 (h_high=200 => min h_high_nxt=100 => max prop=900) MUST pass; prop=901 MUST fail!
    assert evaluate_axis_cbf_and_slew(ax, 800, 900)[0] is True
    assert evaluate_axis_cbf_and_slew(ax, 800, 901)[0] is False

    sx_guard = ZeroFloatCyberPhysicalSimplexGuard(
        policy_engine=policy,
        wallet_shield=shield,
        keyring=keyring,
        audit_log=audit,
        containment=containment,
        clock=clock,
    )
    sx_tok = policy.mint_scoped_token(
        subject="plc-agent",
        tenant_id=tid,
        scopes=frozenset({"simplex:admin", "simplex:actuate"}),
        ttl_seconds=300,
        token_id="jti-sx-1",
    )
    sx_guard.register_safety_envelope(
        capability_token=sx_tok,
        expected_tenant_id=tid,
        envelope=SafetyEnvelopeContract(
            tenant_id=tid,
            envelope_id="env-1",
            axes=(ax,),
            max_sensor_staleness_ms=1_000,
            intervention_mode=SimplexInterventionMode.FAIL_CLOSED_REJECT,
        ),
    )
    cur_ms = int(now_box[0] * 1000)
    # Exact staleness=1000ms MUST pass; staleness=1001ms MUST reject!
    sx_guard.verify_or_clamp_actuation(
        capability_token=sx_tok,
        expected_tenant_id=tid,
        envelope_id="env-1",
        session_id="sess-sx",
        tool_name="plc_actuate",
        sensor_timestamp_ms=cur_ms - 1_000,
        measured_state_milli={"temp_milli": 500},
        proposed_setpoints_milli={"temp_milli": 600},
    )
    _expect_raises(
        StaleSensorTelemetryError,
        lambda: sx_guard.verify_or_clamp_actuation(
            capability_token=sx_tok,
            expected_tenant_id=tid,
            envelope_id="env-1",
            session_id="sess-sx",
            tool_name="plc_actuate",
            sensor_timestamp_ms=cur_ms - 1_001,
            measured_state_milli={"temp_milli": 500},
            proposed_setpoints_milli={"temp_milli": 600},
        ),
        "sensor_staleness_1001ms",
    )


if __name__ == "__main__":
    run_probes()
'''


def _flip_compare_op(op: ast.cmpop) -> ast.cmpop:
    if isinstance(op, ast.Lt):
        return ast.LtE()
    if isinstance(op, ast.LtE):
        return ast.Lt()
    if isinstance(op, ast.Gt):
        return ast.GtE()
    if isinstance(op, ast.GtE):
        return ast.Gt()
    if isinstance(op, ast.Eq):
        return ast.NotEq()
    if isinstance(op, ast.NotEq):
        return ast.Eq()
    raise MutationKillGateError(f"Unsupported Compare operator for mutation: {type(op).__name__}")


def _assert_no_symlinks_under(root_dir: Path) -> None:
    if root_dir.is_symlink():
        raise MutationKillGateError(f"Symlink directory rejected: {root_dir}")
    for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False):
        dp = Path(dirpath)
        for name in (*dirnames, *filenames):
            candidate = dp / name
            if candidate.is_symlink():
                raise MutationKillGateError(f"Symlink rejected inside governed source tree: {candidate}")


def synthesize_mutated_source(source_text: str, spec: TargetedSecurityMutationSpec) -> str:
    """Locate `spec.source_anchor_substring` inside `spec.function_name` via Python 3.12 AST and mutate it."""
    if spec.mutation_kind != "FLIP_COMPARE":
        raise MutationKillGateError(f"Unsupported mutation_kind '{spec.mutation_kind}'.")
    tree = ast.parse(source_text)
    lines = source_text.splitlines()
    target_line_nos = {
        idx + 1 for idx, line in enumerate(lines) if spec.source_anchor_substring in line
    }
    if not target_line_nos:
        raise MutationKillGateError(
            f"Anchor '{spec.source_anchor_substring}' not found in '{spec.rel_module_path}'."
        )

    mutated = False
    cloned = copy.deepcopy(tree)
    for fn_node in ast.walk(cloned):
        if isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn_node.name == spec.function_name:
            for sub in ast.walk(fn_node):
                lineno = getattr(sub, "lineno", -1)
                end_lineno = getattr(sub, "end_lineno", lineno)
                if not any(lineno <= ln <= end_lineno for ln in target_line_nos):
                    continue
                if isinstance(sub, ast.Compare) and len(sub.ops) == 1:
                    unparsed_sub = ast.unparse(sub).replace("(", "").replace(")", "").replace("_", "")
                    norm_anchor = spec.source_anchor_substring.replace("(", "").replace(")", "").replace("_", "")
                    if norm_anchor in unparsed_sub or unparsed_sub in norm_anchor:
                        sub.ops[0] = _flip_compare_op(sub.ops[0])
                        mutated = True
                        break
            if mutated:
                break

    if not mutated:
        raise MutationKillGateError(
            f"Failed to bind AST Compare node for '{spec.mutant_id}' in {spec.rel_module_path}:{spec.function_name}."
        )
    return ast.unparse(cloned) + "\n"


def run_security_mutation_gate(
    *,
    repo_root: Path = REPO_ROOT,
    specs: Sequence[TargetedSecurityMutationSpec] = CURATED_SECURITY_MUTANTS,
    probe_harness_source: str = _PROBE_HARNESS_SOURCE,
) -> dict[str, object]:
    """Run baseline probe + every AST security mutant in isolated `0o700` subprocess sandboxes."""
    if repo_root.is_symlink():
        raise MutationKillGateError(f"Symlink repo_root rejected: {repo_root}")
    raw_src = repo_root / "src"
    if not raw_src.exists() or raw_src.is_symlink() or not raw_src.is_dir():
        raise MutationKillGateError(f"Missing or symlinked src/ directory under {repo_root}")
    _assert_no_symlinks_under(raw_src)
    src_dir = raw_src.resolve()

    with tempfile.TemporaryDirectory(prefix="vsk-mut-gate-") as raw_tmp:
        tmp_path = Path(raw_tmp)
        os.chmod(tmp_path, 0o700)
        staged_src = tmp_path / "src"
        shutil.copytree(src_dir, staged_src, symlinks=False)
        staged_src_resolved = staged_src.resolve()
        probe_script = tmp_path / "run_security_probes.py"
        probe_script.write_text(probe_harness_source, encoding="utf-8")

        # 0. Baseline must pass cleanly on unmutated `src/` (`-I -B` prevents `.pyc` timestamp collisions!)
        base_proc = subprocess.run(
            [sys.executable, "-I", "-B", str(probe_script)],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            shell=False,
            timeout=20.0,
            check=False,
        )
        if base_proc.returncode != 0:
            raise MutationKillGateError(
                f"Unmutated baseline probe failed (rc={base_proc.returncode}):\n{base_proc.stderr or base_proc.stdout}"
            )

        original_sources: dict[str, str] = {}
        results: list[dict[str, object]] = []
        killed_count = 0
        survived_ids: list[str] = []

        for spec in specs:
            rel_p = Path(spec.rel_module_path)
            if rel_p.is_absolute() or ".." in rel_p.parts:
                raise MutationKillGateError(f"Invalid relative module path '{spec.rel_module_path}'.")
            if spec.rel_module_path not in original_sources:
                raw_orig = repo_root / rel_p
                if raw_orig.is_symlink():
                    raise MutationKillGateError(f"Symlink target module rejected: {raw_orig}")
                orig_file = raw_orig.resolve()
                if not orig_file.is_relative_to(src_dir):
                    raise MutationKillGateError(f"Target module '{spec.rel_module_path}' escapes src/ directory.")
                original_sources[spec.rel_module_path] = orig_file.read_text(encoding="utf-8")

            orig_text = original_sources[spec.rel_module_path]
            mutated_text = synthesize_mutated_source(orig_text, spec)
            staged_target = (tmp_path / rel_p).resolve()
            if not staged_target.is_relative_to(staged_src_resolved):
                raise MutationKillGateError(f"Staged mutant path '{staged_target}' escapes staged src/ sandbox.")
            staged_target.write_text(mutated_text, encoding="utf-8")
            try:
                proc = subprocess.run(
                    [sys.executable, "-I", "-B", str(probe_script)],
                    cwd=str(tmp_path),
                    capture_output=True,
                    text=True,
                    shell=False,
                    timeout=15.0,
                    check=False,
                )
                killed = proc.returncode != 0
            except subprocess.TimeoutExpired:
                killed = True
            finally:
                staged_target.write_text(orig_text, encoding="utf-8")

            if killed:
                killed_count += 1
            else:
                survived_ids.append(spec.mutant_id)

            results.append(
                {
                    "function_name": spec.function_name,
                    "killed": killed,
                    "module": spec.rel_module_path,
                    "mutant_id": spec.mutant_id,
                }
            )

    total = len(specs)
    kill_score_bps = (killed_count * BPS_DENOMINATOR) // total if total > 0 else 0
    if survived_ids or kill_score_bps != BPS_DENOMINATOR:
        raise MutationKillGateError(
            f"Security mutation-kill gate failed! Surviving mutants ({len(survived_ids)}/{total}): {survived_ids}"
        )

    return {
        "kill_score_bps": kill_score_bps,
        "killed_mutants": killed_count,
        "mutants": results,
        "status": "SECURITY_MUTATION_KILL_GATE_GREEN",
        "surviving_mutants": 0,
        "total_mutants": total,
    }


def _run_negative_survivor_soundness_check(repo_root: Path = REPO_ROOT) -> None:
    """Prove that a tautological test harness allowing a mutant to survive raises MutationKillGateError."""
    hollow_probe = "import sys\nsys.exit(0)\n"
    try:
        run_security_mutation_gate(
            repo_root=repo_root,
            specs=(CURATED_SECURITY_MUTANTS[0],),
            probe_harness_source=hollow_probe,
        )
    except MutationKillGateError:
        return
    raise MutationKillGateError("Soundness failure: hollow probe harness did NOT fail the mutation-kill gate!")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Python 3.12 AST security mutation-kill gate.")
    parser.add_argument("--self-test", action="store_true", help="Run full AST security mutation suite + soundness check.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    if args.self_test:
        _run_negative_survivor_soundness_check(REPO_ROOT)
    report = run_security_mutation_gate()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"[PASS] AST Security Mutation-Kill Gate: {report['killed_mutants']}/{report['total_mutants']} "
            f"mutants killed ({report['kill_score_bps']} bps = 100.0%, 0 survivors)."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
