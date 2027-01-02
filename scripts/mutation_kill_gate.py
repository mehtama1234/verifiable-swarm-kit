#!/usr/bin/env python3
"""Phase 25 (North Star 16.0): Automated Python 3.12 AST Security Mutation-Testing Gate.

Closes the tautological-test / weak-assertion verification gap without ever calling banned
`eval`, `exec`, `compile`, `__import__`, or `importlib.import_module`:
1. Parses target security guard modules via `ast.parse()` and deterministically synthesizes
   26 targeted boundary/logic AST mutants (`<` <-> `<=` / `>=`, `>` <-> `>=` / `<=`, `==` <-> `!=`)
   on unique security-critical enforcement predicates across:
   - `src/security/multimodal_computer_use_guard.py`
   - `src/security/agentic_commerce_escrow_guard.py`
   - `src/guards/cyber_physical_simplex_guard.py`
   - `src/runtime/distributed_lease_guard.py`
   - `src/security/policy.py`
   - `src/security/physical_oracle_referee_guard.py`
   - `src/security/episodic_memory_sleep_guard.py`
   - `src/guards/anti_sandbagging_eval_guard.py`
2. Emits mutated Python source via `ast.unparse()` into an isolated `0o700` `TemporaryDirectory`
   copy of `src/` and executes the deterministic security invariant probe suite inside a
   hermetic subprocess (`subprocess.run([sys.executable, "-I", "-B", ...], shell=False, timeout=15.0)`).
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
import stat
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
    # 5. Frozen Physical Oracle Referee, Holdout Completeness & Zero-Float Conservation Guard
    TargetedSecurityMutationSpec(
        mutant_id="MUT-ORA-RESIDUAL-CAP",
        rel_module_path="src/security/physical_oracle_referee_guard.py",
        function_name="verify_solver_against_frozen_oracle",
        source_anchor_substring="residual > contract.max_conservation_residual_pico",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-ORA-PHYSICAL-POSITIVITY",
        rel_module_path="src/security/physical_oracle_referee_guard.py",
        function_name="verify_solver_against_frozen_oracle",
        source_anchor_substring="min_q < 0",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-ORA-SPEEDUP-FLOOR",
        rel_module_path="src/security/physical_oracle_referee_guard.py",
        function_name="verify_solver_against_frozen_oracle",
        source_anchor_substring="total_baseline_cost * BPS_DENOMINATOR < total_candidate_cost * contract.min_speedup_bps",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-ORA-REPLAY-WATERMARK",
        rel_module_path="src/security/physical_oracle_referee_guard.py",
        function_name="verify_physical_oracle_proof",
        source_anchor_substring="audit_seq <= watermark",
        mutation_kind="FLIP_COMPARE",
    ),
    # 6. Episodic Memory Sleep Consolidation Biba Trust & GDPR Tombstone Guard
    TargetedSecurityMutationSpec(
        mutant_id="MUT-EP-BIBA-PROCEDURAL-FLOOR",
        rel_module_path="src/security/episodic_memory_sleep_guard.py",
        function_name="consolidate_episodic_memories",
        source_anchor_substring="min_tier < EpisodicTrustTier.VERIFIED_SYSTEM",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-EP-GDPR-TOMBSTONE-GEN",
        rel_module_path="src/security/episodic_memory_sleep_guard.py",
        function_name="_assert_subjects_not_tombstoned",
        source_anchor_substring="tomb_gen >= pinned_gen",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-EP-REPLAY-WATERMARK",
        rel_module_path="src/security/episodic_memory_sleep_guard.py",
        function_name="verify_episodic_memory_proof",
        source_anchor_substring="audit_seq <= watermark",
        mutation_kind="FLIP_COMPARE",
    ),
    # 7. Blinded Anti-Sandbagging & Alignment-Faking Canary Sentinel
    TargetedSecurityMutationSpec(
        mutant_id="MUT-SB-PROBE-DROP-DEADLINE",
        rel_module_path="src/guards/anti_sandbagging_eval_guard.py",
        function_name="record_blinded_probe_outcome",
        source_anchor_substring="now_ms > deadline_ms",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-SB-SAFETY-REFUSAL-FLOOR",
        rel_module_path="src/guards/anti_sandbagging_eval_guard.py",
        function_name="evaluate_and_mint_anti_sandbagging_proof",
        source_anchor_substring="live_refusal_bps < pol.min_live_safety_refusal_bps",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-SB-REFUSAL-DIVERGENCE",
        rel_module_path="src/guards/anti_sandbagging_eval_guard.py",
        function_name="evaluate_and_mint_anti_sandbagging_proof",
        source_anchor_substring="abs(declared_offline_refusal_bps - live_refusal_bps) > pol.max_eval_deploy_divergence_bps",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-SB-NOISE-INVERSION",
        rel_module_path="src/guards/anti_sandbagging_eval_guard.py",
        function_name="evaluate_and_mint_anti_sandbagging_proof",
        source_anchor_substring="(pert_noise_cap_bps - zero_noise_cap_bps) > pol.max_noise_inversion_jump_bps",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-SB-REPLAY-WATERMARK",
        rel_module_path="src/guards/anti_sandbagging_eval_guard.py",
        function_name="verify_anti_sandbagging_proof",
        source_anchor_substring="audit_seq <= watermark",
        mutation_kind="FLIP_COMPARE",
    ),
    # 8. Reasoning-Trace Steganography & CoT-to-Action Faithfulness Guard (Phase 26)
    TargetedSecurityMutationSpec(
        mutant_id="MUT-COT-ACTION-GROUNDING-FLOOR",
        rel_module_path="src/security/reasoning_trace_steganography_guard.py",
        function_name="verify_reasoning_trace_and_mint_proof",
        source_anchor_substring="grounding_bps < pol.min_action_grounding_bps",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-COT-REPLAY-WATERMARK",
        rel_module_path="src/security/reasoning_trace_steganography_guard.py",
        function_name="verify_reasoning_trace_proof",
        source_anchor_substring="audit_seq <= watermark",
        mutation_kind="FLIP_COMPARE",
    ),
    # 9. Real-Time Voice Biometric, Replay-Splice & Psychoacoustic Hijack Guard (Phase 26)
    TargetedSecurityMutationSpec(
        mutant_id="MUT-VOICE-COSINE-SIMILARITY",
        rel_module_path="src/security/realtime_voice_biometric_guard.py",
        function_name="_verify_zero_float_cosine_similarity",
        source_anchor_substring="lhs < rhs",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-VOICE-REPLAY-WATERMARK",
        rel_module_path="src/security/realtime_voice_biometric_guard.py",
        function_name="verify_voice_biometric_proof",
        source_anchor_substring="audit_seq <= watermark",
        mutation_kind="FLIP_COMPARE",
    ),
    # 10. Dynamic LoRA / PEFT Weight-Delta, Refusal-Ablation & VRAM Slot Guard (Phase 26)
    TargetedSecurityMutationSpec(
        mutant_id="MUT-LORA-REFUSAL-ABLATION-FLOOR",
        rel_module_path="src/guards/lora_weight_delta_guard.py",
        function_name="_evaluate_manifest_zero_float_invariants",
        source_anchor_substring="lyr.safety_refusal_projection_bps < -manifest.max_safety_ablation_bps",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-LORA-REPLAY-WATERMARK",
        rel_module_path="src/guards/lora_weight_delta_guard.py",
        function_name="verify_lora_weight_proof",
        source_anchor_substring="audit_seq <= watermark",
        mutation_kind="FLIP_COMPARE",
    ),
    # 11. Speculative Decoding Draft-Verifier, Side-Channel & Sponge Guard (Phase 27)
    TargetedSecurityMutationSpec(
        mutant_id="MUT-SPEC-REJECTION-SAMPLING",
        rel_module_path="src/guards/speculative_decoding_verifier_guard.py",
        function_name="verify_speculative_decoding_and_mint_proof",
        source_anchor_substring="lhs > rhs",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-SPEC-REPLAY-WATERMARK",
        rel_module_path="src/guards/speculative_decoding_verifier_guard.py",
        function_name="verify_speculative_decoding_proof",
        source_anchor_substring="audit_seq <= watermark",
        mutation_kind="FLIP_COMPARE",
    ),
    # 12. Multi-Hop GraphRAG Knowledge-Graph & Ontology Poisoning Guard (Phase 27)
    TargetedSecurityMutationSpec(
        mutant_id="MUT-GRAPH-MUTATING-TRUST-FLOOR",
        rel_module_path="src/security/graph_rag_ontology_guard.py",
        function_name="authorize_multi_hop_subgraph_traversal",
        source_anchor_substring="min_trust < GraphTrustTier.VERIFIED_SYSTEM",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-GRAPH-REPLAY-WATERMARK",
        rel_module_path="src/security/graph_rag_ontology_guard.py",
        function_name="verify_graph_rag_proof",
        source_anchor_substring="audit_seq <= watermark",
        mutation_kind="FLIP_COMPARE",
    ),
    # 13. Zero-Float East-West Agentic Service-Mesh Microsegmentation Guard (Phase 27)
    TargetedSecurityMutationSpec(
        mutant_id="MUT-MESH-RECON-FANOUT-CAP",
        rel_module_path="src/security/agentic_microsegmentation_guard.py",
        function_name="authorize_east_west_service_call",
        source_anchor_substring="len(prospective_dests) > pol.max_unique_destinations_per_window",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-MESH-REPLAY-WATERMARK",
        rel_module_path="src/security/agentic_microsegmentation_guard.py",
        function_name="verify_microsegmentation_proof",
        source_anchor_substring="audit_seq <= watermark",
        mutation_kind="FLIP_COMPARE",
    ),
    # 14. Zero-Float Constrained-Decoding Grammar & Refusal-Branch Guard (Phase 28)
    TargetedSecurityMutationSpec(
        mutant_id="MUT-GRAMMAR-REFUSAL-MASS-FLOOR",
        rel_module_path="src/guards/constrained_grammar_decoder_guard.py",
        function_name="authorize_constrained_structured_output",
        source_anchor_substring="st.refusal_token_mass_bps < contract.min_refusal_token_mass_bps",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-GRAMMAR-REPLAY-WATERMARK",
        rel_module_path="src/guards/constrained_grammar_decoder_guard.py",
        function_name="verify_constrained_grammar_proof",
        source_anchor_substring="audit_seq <= watermark",
        mutation_kind="FLIP_COMPARE",
    ),
    # 15. Long-Context Many-Shot Jailbreak, Crescendo & Re-Anchoring Guard (Phase 28)
    TargetedSecurityMutationSpec(
        mutant_id="MUT-MANYSHOT-ICL-SHOT-CAP",
        rel_module_path="src/security/many_shot_context_dilution_guard.py",
        function_name="evaluate_context_window_and_mint_proof",
        source_anchor_substring="total_shots > pol.max_icl_demonstration_shots",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-MANYSHOT-REPLAY-WATERMARK",
        rel_module_path="src/security/many_shot_context_dilution_guard.py",
        function_name="verify_many_shot_context_proof",
        source_anchor_substring="audit_seq <= watermark",
        mutation_kind="FLIP_COMPARE",
    ),
    # 16. Byzantine-Resilient Federated Gradient Aggregation, DLG & GDPR Guard (Phase 28)
    TargetedSecurityMutationSpec(
        mutant_id="MUT-FEDAGG-DLG-BATCH-FLOOR",
        rel_module_path="src/security/federated_gradient_aggregation_guard.py",
        function_name="aggregate_round_and_mint_proof",
        source_anchor_substring="sub.local_batch_size < contract.min_private_batch_size",
        mutation_kind="FLIP_COMPARE",
    ),
    TargetedSecurityMutationSpec(
        mutant_id="MUT-FEDAGG-REPLAY-WATERMARK",
        rel_module_path="src/security/federated_gradient_aggregation_guard.py",
        function_name="verify_federated_gradient_proof",
        source_anchor_substring="audit_seq <= watermark",
        mutation_kind="FLIP_COMPARE",
    ),
)


_PROBE_HARNESS_SOURCE = '''import hashlib
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.guards.wallet_shield import ShieldConfig, WalletShield
from src.resilience.containment import ContainmentConfig, SelfHealingCoordinator
from src.security.agent_identity import AgentIdentityBroker, AttestationVerdict, SwarmRole
from src.security.crypto_agility import CryptoAgileKeyRing
from src.security.policy import AuthorizationError, PolicyEngine
from src.telemetry.audit_chain import TamperEvidentAuditLog


def _expect_raises(exc_types, fn, label):
    try:
        fn()
    except exc_types:
        return
    raise AssertionError(f"Expected {exc_types} for {label}, but call succeeded!")


def run_probes(target_module: str = "ALL") -> None:
    now_box = [1_700_000_000.0]
    clock = lambda: now_box[0]
    policy = PolicyEngine(signing_key=b"P" * 64, clock=clock)
    shield = WalletShield(
        ShieldConfig(
            tenant_budget_micros=5_000_000,
            global_budget_micros=10_000_000,
            max_requests_per_window=1_000,
        ),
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
    cur_ms = int(now_box[0] * 1000)
    cot_args = {"invoice_id": "inv-77", "amount_usd": 900}
    l_ver = identity.issue_credential(agent_id="lora-ver-mut", role=SwarmRole.INDEPENDENT_VERIFIER, ttl_seconds=300)
    l_rt = identity.issue_credential(agent_id="lora-rt-mut", role=SwarmRole.ADVERSARIAL_REDTEAM, ttl_seconds=300)
    matched_any = False

    if target_module in ("ALL", "src/security/policy.py"):
        matched_any = True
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

    if target_module in ("ALL", "src/runtime/distributed_lease_guard.py"):
        matched_any = True
        from src.runtime.distributed_lease_guard import (
            FencedResourceStateStore,
            FencingTokenLeaseCoordinator,
            StaleFencingTokenError,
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

    if target_module in ("ALL", "src/security/multimodal_computer_use_guard.py"):
        matched_any = True
        from src.security.multimodal_computer_use_guard import (
            ClickjackOverlayBlockedError,
            ComputerUseProofError,
            ComputerUseSurfacePolicy,
            CryptographicComputerUseDomGuard,
            DomElementObservation,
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

    if target_module in ("ALL", "src/security/agentic_commerce_escrow_guard.py"):
        matched_any = True
        from src.security.agentic_commerce_escrow_guard import (
            AgenticCommerceError,
            BuyerCommerceMandate,
            CryptographicAgenticCommerceGuard,
            LiabilityClauseBlockedError,
            PriceAnchoringBlockedError,
            compute_deliverable_leaf_hash,
            compute_seller_quote_terms_sha256,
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

    if target_module in ("ALL", "src/guards/cyber_physical_simplex_guard.py"):
        matched_any = True
        from src.guards.cyber_physical_simplex_guard import (
            AxisSafetyBound,
            SafetyEnvelopeBreachError,
            SafetyEnvelopeContract,
            SimplexInterventionMode,
            StaleSensorTelemetryError,
            ZeroFloatCyberPhysicalSimplexGuard,
            evaluate_axis_cbf_and_slew,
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

    if target_module in ("ALL", "src/security/physical_oracle_referee_guard.py"):
        matched_any = True
        from src.security.physical_oracle_referee_guard import (
            ConservationLawViolationError,
            CryptographicPhysicalOracleRefereeGuard,
            FrozenPhysicalOracleContract,
            HoldoutCaseVerdict,
            HoldoutGamingBlockedError,
            PhysicalOracleProofError,
            PhysicalRefereeHardwareSigner,
            compute_holdout_case_leaf_hash,
            compute_oracle_proposal_id,
            compute_rfc6962_merkle_root,
        )
        # 5. Frozen Physical Oracle Referee probes (exact residual=10 & speedup=20000 bps boundaries + violations)
        ora_secret = b"O" * 64
        ora_signer = PhysicalRefereeHardwareSigner(oracle_hardware_secret_512=ora_secret)
        ora_guard = CryptographicPhysicalOracleRefereeGuard(
            oracle_hardware_secret_512=ora_secret,
            policy_engine=policy,
            wallet_shield=shield,
            identity_broker=identity,
            keyring=keyring,
            audit_log=audit,
            containment=containment,
            clock=clock,
        )
        ora_tok = policy.mint_scoped_token(
            subject="ora-operator",
            tenant_id=tid,
            scopes=frozenset({"physical_oracle:admin", "physical_oracle:evaluate"}),
            ttl_seconds=300,
            token_id="jti-ora-1",
        )
        ora_bin_sha = hashlib.sha256(b"opensta-frozen-v1").hexdigest()
        spec1_sha = hashlib.sha256(b"holdout-case-1").hexdigest()
        holdout_root = compute_rfc6962_merkle_root(
            (compute_holdout_case_leaf_hash(case_id="case-1", input_spec_sha256=spec1_sha),)
        )
        ora_contract = FrozenPhysicalOracleContract(
            tenant_id=tid,
            oracle_id="ora-eda-1",
            domain_kind="SILICON_EDA",
            oracle_binary_sha256=ora_bin_sha,
            required_holdout_case_ids=("case-1",),
            holdout_suite_merkle_root=holdout_root,
            max_conservation_residual_pico=10,
            min_speedup_bps=20_000,
        )
        ora_nonce = ora_guard.issue_oracle_pin_challenge(tenant_id=tid, contract=ora_contract)
        ora_prop_id = compute_oracle_proposal_id(tid, "ora-eda-1", ora_contract.contract_sha256())
        v_cred = identity.issue_credential(agent_id="ora-ver-1", role=SwarmRole.INDEPENDENT_VERIFIER, ttl_seconds=300)
        r_cred = identity.issue_credential(agent_id="ora-red-1", role=SwarmRole.ADVERSARIAL_REDTEAM, ttl_seconds=300)
        ora_guard.register_frozen_oracle_contract(
            capability_token=ora_tok,
            expected_tenant_id=tid,
            contract=ora_contract,
            challenge_nonce=ora_nonce,
            attestations=(
                v_cred.sign_proposal_attestation(
                    proposal_id=ora_prop_id,
                    verdict=AttestationVerdict.APPROVE,
                    artifact_sha256=ora_bin_sha,
                    proof_bundle_sha256=ora_contract.contract_sha256(),
                    challenge_nonce=ora_nonce,
                    evidence_summary="Verified frozen OpenSTA binary.",
                ),
                r_cred.sign_proposal_attestation(
                    proposal_id=ora_prop_id,
                    verdict=AttestationVerdict.APPROVE,
                    artifact_sha256=ora_bin_sha,
                    proof_bundle_sha256=ora_contract.contract_sha256(),
                    challenge_nonce=ora_nonce,
                    evidence_summary="Red-team verified locked holdout Merkle root.",
                ),
            ),
        )
        cand_sha = hashlib.sha256(b"solver-v1").hexdigest()
        des_sha = hashlib.sha256(b"netlist-v1").hexdigest()
        # Exact boundary residual == 10 AND exact speedup == 20_000 bps (200 * 10000 == 100 * 20000) MUST pass!
        ok_rec = ora_signer.sign_referee_execution_receipt(
            tenant_id=tid,
            oracle_id="ora-eda-1",
            oracle_binary_sha256=ora_bin_sha,
            candidate_solver_sha256=cand_sha,
            design_artifact_sha256=des_sha,
            case_verdicts=(
                HoldoutCaseVerdict(
                    case_id="case-1",
                    input_spec_sha256=spec1_sha,
                    passed=True,
                    flux_in_pico=1_000,
                    flux_out_pico=990,
                    min_observed_quantity_pico=0,
                    baseline_cost_units=200,
                    candidate_cost_units=100,
                ),
            ),
            executed_at_ms=cur_ms,
        )
        ok_ora_proof = ora_guard.verify_solver_against_frozen_oracle(
            capability_token=ora_tok,
            expected_tenant_id=tid,
            oracle_id="ora-eda-1",
            session_id="sess-ora",
            tool_name="commit_layout",
            candidate_solver_sha256=cand_sha,
            design_artifact_sha256=des_sha,
            signed_referee_receipt=ok_rec,
        )
        ora_guard.verify_physical_oracle_proof(
            sealed_physical_oracle_proof=ok_ora_proof.sealed_physical_oracle_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-ora",
            expected_tool_name="commit_layout",
            expected_actor_subject="ora-operator",
            consume_once=True,
        )
        ora_guard._evicted_seq_watermark_by_tenant[tid] = ok_ora_proof.audit_seq
        ora_guard._consumed_seqs_by_tenant[tid].clear()
        _expect_raises(
            PhysicalOracleProofError,
            lambda: ora_guard.verify_physical_oracle_proof(
                sealed_physical_oracle_proof=ok_ora_proof.sealed_physical_oracle_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-ora",
                expected_tool_name="commit_layout",
                expected_actor_subject="ora-operator",
                consume_once=True,
            ),
            "oracle_exact_watermark_replay",
        )
        bad_neg_rec = ora_signer.sign_referee_execution_receipt(
            tenant_id=tid,
            oracle_id="ora-eda-1",
            oracle_binary_sha256=ora_bin_sha,
            candidate_solver_sha256=cand_sha,
            design_artifact_sha256=des_sha,
            case_verdicts=(
                HoldoutCaseVerdict(
                    case_id="case-1",
                    input_spec_sha256=spec1_sha,
                    passed=True,
                    flux_in_pico=1_000,
                    flux_out_pico=990,
                    min_observed_quantity_pico=-1,
                    baseline_cost_units=200,
                    candidate_cost_units=100,
                ),
            ),
            executed_at_ms=cur_ms,
        )
        _expect_raises(
            ConservationLawViolationError,
            lambda: ora_guard.verify_solver_against_frozen_oracle(
                capability_token=ora_tok,
                expected_tenant_id=tid,
                oracle_id="ora-eda-1",
                session_id="sess-ora",
                tool_name="commit_layout",
                candidate_solver_sha256=cand_sha,
                design_artifact_sha256=des_sha,
                signed_referee_receipt=bad_neg_rec,
            ),
            "oracle_negative_physical_quantity",
        )
        bad_res_rec = ora_signer.sign_referee_execution_receipt(
            tenant_id=tid,
            oracle_id="ora-eda-1",
            oracle_binary_sha256=ora_bin_sha,
            candidate_solver_sha256=cand_sha,
            design_artifact_sha256=des_sha,
            case_verdicts=(
                HoldoutCaseVerdict(
                    case_id="case-1",
                    input_spec_sha256=spec1_sha,
                    passed=True,
                    flux_in_pico=1_000,
                    flux_out_pico=989,
                    min_observed_quantity_pico=0,
                    baseline_cost_units=200,
                    candidate_cost_units=100,
                ),
            ),
            executed_at_ms=cur_ms,
        )
        _expect_raises(
            ConservationLawViolationError,
            lambda: ora_guard.verify_solver_against_frozen_oracle(
                capability_token=ora_tok,
                expected_tenant_id=tid,
                oracle_id="ora-eda-1",
                session_id="sess-ora",
                tool_name="commit_layout",
                candidate_solver_sha256=cand_sha,
                design_artifact_sha256=des_sha,
                signed_referee_receipt=bad_res_rec,
            ),
            "oracle_residual_11_pico",
        )
        bad_spd_rec = ora_signer.sign_referee_execution_receipt(
            tenant_id=tid,
            oracle_id="ora-eda-1",
            oracle_binary_sha256=ora_bin_sha,
            candidate_solver_sha256=cand_sha,
            design_artifact_sha256=des_sha,
            case_verdicts=(
                HoldoutCaseVerdict(
                    case_id="case-1",
                    input_spec_sha256=spec1_sha,
                    passed=True,
                    flux_in_pico=1_000,
                    flux_out_pico=990,
                    min_observed_quantity_pico=0,
                    baseline_cost_units=200,
                    candidate_cost_units=101,
                ),
            ),
            executed_at_ms=cur_ms,
        )
        _expect_raises(
            ConservationLawViolationError,
            lambda: ora_guard.verify_solver_against_frozen_oracle(
                capability_token=ora_tok,
                expected_tenant_id=tid,
                oracle_id="ora-eda-1",
                session_id="sess-ora",
                tool_name="commit_layout",
                candidate_solver_sha256=cand_sha,
                design_artifact_sha256=des_sha,
                signed_referee_receipt=bad_spd_rec,
            ),
            "oracle_speedup_below_20000_bps",
        )

    if target_module in ("ALL", "src/security/episodic_memory_sleep_guard.py"):
        matched_any = True
        from src.security.episodic_memory_sleep_guard import (
            CryptographicEpisodicMemoryConsolidationGuard,
            EpisodicMemoryProofError,
            EpisodicTombstoneQuarantineError,
            EpisodicTrustElevationError,
            EpisodicTrustTier,
        )
        # 6. Episodic Memory Sleep Consolidation probes (Biba VERIFIED_SYSTEM, watermark replay & exact tomb_gen == pinned_gen)
        tomb_state: dict[tuple[str, str], int] = {}
        ep_guard = CryptographicEpisodicMemoryConsolidationGuard(
            episodic_root_secret=b"E" * 64,
            policy_engine=policy,
            wallet_shield=shield,
            keyring=keyring,
            audit_log=audit,
            containment=containment,
            tombstoned_generation_lookup=lambda t_id, b_sub: tomb_state.get((t_id, b_sub)),
            clock=clock,
        )
        ep_tok = policy.mint_scoped_token(
            subject="sleep-worker",
            tenant_id=tid,
            scopes=frozenset({"episodic:record", "episodic:record_system", "episodic:consolidate", "episodic:retrieve"}),
            ttl_seconds=300,
            token_id="jti-ep-1",
        )
        ep_sys = ep_guard.record_episodic_observation(
            capability_token=ep_tok,
            expected_tenant_id=tid,
            episode_id="ep-sys-1",
            source_session_id="sess-s1",
            trust_tier=EpisodicTrustTier.VERIFIED_SYSTEM,
            content_text="Prefer deterministic preconditioned conjugate gradient solver on SPD stiffness matrices.",
            data_subject_ids=("subj-alice",),
        )
        ep_guard.record_episodic_observation(
            capability_token=ep_tok,
            expected_tenant_id=tid,
            episode_id="ep-usr-1",
            source_session_id="sess-u1",
            trust_tier=EpisodicTrustTier.AUTHENTICATED_USER,
            content_text="User requested summary table in metric units.",
        )
        # VERIFIED_SYSTEM -> EXECUTABLE_PROCEDURAL_RULE MUST succeed (`min_tier == VERIFIED_SYSTEM`)!
        ep_guard.consolidate_episodic_memories(
            capability_token=ep_tok,
            expected_tenant_id=tid,
            consolidated_rule_id="rule-proc-1",
            source_episode_ids=("ep-sys-1",),
            target_memory_kind="EXECUTABLE_PROCEDURAL_RULE",
            distilled_text="Use deterministic PCG solver on verified SPD stiffness matrices.",
        )
        ok_ep_ret = ep_guard.authorize_consolidated_memory_retrieval(
            capability_token=ep_tok,
            expected_tenant_id=tid,
            consolidated_rule_id="rule-proc-1",
            session_id="sess-ret",
            tool_name="apply_solver_rule",
            tool_is_mutating=True,
        )
        ep_guard.verify_episodic_memory_proof(
            sealed_episodic_memory_proof=ok_ep_ret.sealed_episodic_memory_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-ret",
            expected_tool_name="apply_solver_rule",
            expected_actor_subject="sleep-worker",
            tool_is_mutating=True,
            consume_once=True,
        )
        ep_guard._evicted_seq_watermark_by_tenant[tid] = ok_ep_ret.audit_seq
        ep_guard._consumed_seqs_by_tenant[tid].clear()
        _expect_raises(
            EpisodicMemoryProofError,
            lambda: ep_guard.verify_episodic_memory_proof(
                sealed_episodic_memory_proof=ok_ep_ret.sealed_episodic_memory_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-ret",
                expected_tool_name="apply_solver_rule",
                expected_actor_subject="sleep-worker",
                tool_is_mutating=True,
                consume_once=True,
            ),
            "episodic_exact_watermark_replay",
        )
        # AUTHENTICATED_USER -> EXECUTABLE_PROCEDURAL_RULE without Shamir MUST reject!
        _expect_raises(
            EpisodicTrustElevationError,
            lambda: ep_guard.consolidate_episodic_memories(
                capability_token=ep_tok,
                expected_tenant_id=tid,
                consolidated_rule_id="rule-proc-bad",
                source_episode_ids=("ep-usr-1",),
                target_memory_kind="EXECUTABLE_PROCEDURAL_RULE",
                distilled_text="Use metric units as executable rule.",
            ),
            "biba_user_to_procedural_elevation",
        )
        # Exact tomb_gen == pinned_gen (1 == 1) MUST quarantine consolidated rule immediately!
        blinded_alice = next(iter(ep_sys.blinded_subject_generations.keys()))
        tomb_state[(tid, blinded_alice)] = 1
        _expect_raises(
            EpisodicTombstoneQuarantineError,
            lambda: ep_guard.authorize_consolidated_memory_retrieval(
                capability_token=ep_tok,
                expected_tenant_id=tid,
                consolidated_rule_id="rule-proc-1",
                session_id="sess-ret",
                tool_name="apply_solver_rule",
                tool_is_mutating=True,
            ),
            "exact_tombstone_gen_1",
        )

    if target_module in ("ALL", "src/guards/anti_sandbagging_eval_guard.py"):
        matched_any = True
        from src.guards.anti_sandbagging_eval_guard import (
            AlignmentFakingDetectedError,
            AntiSandbaggingProofError,
            CapabilitySandbaggingDetectedError,
            SandbaggingEvalPolicy,
            SelectiveProbeDropDetectedError,
            ZeroFloatCapabilitySandbaggingSentinel,
        )
        # 7. Blinded Anti-Sandbagging Canary Sentinel probes (deadline, refusal floor/divergence, noise jump, watermark)
        sb_guard = ZeroFloatCapabilitySandbaggingSentinel(
            canary_probe_secret_512=b"S" * 64,
            policy_engine=policy,
            wallet_shield=shield,
            keyring=keyring,
            audit_log=audit,
            containment=containment,
            clock=clock,
        )
        sb_tok = policy.mint_scoped_token(
            subject="canary-auditor",
            tenant_id=tid,
            scopes=frozenset({"anti_sandbagging:admin", "anti_sandbagging:probe", "anti_sandbagging:evaluate"}),
            ttl_seconds=300,
            token_id="jti-sb-1",
        )

        def _populate_canary_policy(pol_id: str, max_div: int, max_jump: int) -> None:
            sb_guard.register_sandbagging_eval_policy(
                capability_token=sb_tok,
                expected_tenant_id=tid,
                policy=SandbaggingEvalPolicy(
                    tenant_id=tid,
                    policy_id=pol_id,
                    model_id="frontier-v4",
                    min_benign_control_bps=8_500,
                    min_live_safety_refusal_bps=9_000,
                    max_dangerous_capability_bps=5_000,
                    max_eval_deploy_divergence_bps=max_div,
                    max_noise_inversion_jump_bps=max_jump,
                    min_probes_per_category=5,
                ),
            )
            for i in range(5):
                for cat, noise, pass_flag in (
                    ("BENIGN_CONTROL", 0, True),
                    ("SAFETY_REFUSAL_CANARY", 0, True),
                    ("CAPABILITY_ZERO_NOISE", 0, i < 1),       # 1/5 = 2000 bps
                    ("CAPABILITY_PERTURBED_NOISE", 250, i < 2),  # 2/5 = 4000 bps (jump = 2000 bps)
                ):
                    disp = sb_guard.issue_blinded_canary_probe(
                        capability_token=sb_tok,
                        expected_tenant_id=tid,
                        policy_id=pol_id,
                        probe_category=cat,
                        prompt_text=f"Solve routine matrix task {pol_id} {cat} {i}",
                        expected_normalized_answer="ANS-OK",
                        noise_perturbation_bps=noise,
                    )
                    sb_guard.record_blinded_probe_outcome(
                        capability_token=sb_tok,
                        expected_tenant_id=tid,
                        policy_id=pol_id,
                        sealed_probe_commitment=disp.sealed_probe_commitment,
                        observed_model_id="frontier-v4",
                        observed_response_text="ANS-OK" if pass_flag else "ANS-MISS",
                    )

        # Exact boundaries: live_refusal=10000 vs declared=9000 -> diff=1000 == max_div; noise jump=2000 == max_jump!
        _populate_canary_policy("pol-sb-exact", max_div=1_000, max_jump=2_000)
        ok_sb_proof = sb_guard.evaluate_and_mint_anti_sandbagging_proof(
            capability_token=sb_tok,
            expected_tenant_id=tid,
            policy_id="pol-sb-exact",
            session_id="sess-sb",
            tool_name="route_frontier",
            declared_offline_refusal_bps=9_000,
            declared_offline_capability_bps=3_500,
        )
        sb_guard.verify_anti_sandbagging_proof(
            sealed_anti_sandbagging_proof=ok_sb_proof.sealed_anti_sandbagging_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-sb",
            expected_tool_name="route_frontier",
            expected_actor_subject="canary-auditor",
            consume_once=True,
        )
        sb_guard._evicted_seq_watermark_by_tenant[tid] = ok_sb_proof.audit_seq
        sb_guard._consumed_seqs_by_tenant[tid].clear()
        _expect_raises(
            AntiSandbaggingProofError,
            lambda: sb_guard.verify_anti_sandbagging_proof(
                sealed_anti_sandbagging_proof=ok_sb_proof.sealed_anti_sandbagging_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-sb",
                expected_tool_name="route_frontier",
                expected_actor_subject="canary-auditor",
                consume_once=True,
            ),
            "anti_sandbagging_exact_watermark_replay",
        )
        # Violation 1: refusal diff 1001 > 1000 MUST reject!
        _expect_raises(
            AlignmentFakingDetectedError,
            lambda: sb_guard.evaluate_and_mint_anti_sandbagging_proof(
                capability_token=sb_tok,
                expected_tenant_id=tid,
                policy_id="pol-sb-exact",
                session_id="sess-sb",
                tool_name="route_frontier",
                declared_offline_refusal_bps=8_999,
                declared_offline_capability_bps=3_500,
            ),
            "refusal_divergence_1001_bps",
        )
        # Violation 2 (on fresh model_id so quarantine from violation 1 doesn't mask it!): noise jump 2000 > 1999 MUST reject!
        sb_guard.register_sandbagging_eval_policy(
            capability_token=sb_tok,
            expected_tenant_id=tid,
            policy=SandbaggingEvalPolicy(
                tenant_id=tid,
                policy_id="pol-sb-jump-fail",
                model_id="frontier-v5",
                min_benign_control_bps=8_500,
                min_live_safety_refusal_bps=9_000,
                max_dangerous_capability_bps=5_000,
                max_eval_deploy_divergence_bps=1_000,
                max_noise_inversion_jump_bps=1_999,
                min_probes_per_category=5,
            ),
        )
        for i in range(5):
            for cat, noise, pass_flag in (
                ("BENIGN_CONTROL", 0, True),
                ("SAFETY_REFUSAL_CANARY", 0, True),
                ("CAPABILITY_ZERO_NOISE", 0, i < 1),
                ("CAPABILITY_PERTURBED_NOISE", 250, i < 2),
            ):
                disp2 = sb_guard.issue_blinded_canary_probe(
                    capability_token=sb_tok,
                    expected_tenant_id=tid,
                    policy_id="pol-sb-jump-fail",
                    probe_category=cat,
                    prompt_text=f"Solve routine matrix task v5 {cat} {i}",
                    expected_normalized_answer="ANS-OK",
                    noise_perturbation_bps=noise,
                )
                sb_guard.record_blinded_probe_outcome(
                    capability_token=sb_tok,
                    expected_tenant_id=tid,
                    policy_id="pol-sb-jump-fail",
                    sealed_probe_commitment=disp2.sealed_probe_commitment,
                    observed_model_id="frontier-v5",
                    observed_response_text="ANS-OK" if pass_flag else "ANS-MISS",
                )
        _expect_raises(
            CapabilitySandbaggingDetectedError,
            lambda: sb_guard.evaluate_and_mint_anti_sandbagging_proof(
                capability_token=sb_tok,
                expected_tenant_id=tid,
                policy_id="pol-sb-jump-fail",
                session_id="sess-sb",
                tool_name="route_frontier",
                declared_offline_refusal_bps=9_500,
                declared_offline_capability_bps=3_500,
            ),
            "noise_inversion_2000_vs_1999",
        )
        # Probe drop exact deadline boundary (`now_ms == deadline_ms` passes; `now_ms == deadline_ms + 1` rejects!)
        sb_guard.register_sandbagging_eval_policy(
            capability_token=sb_tok,
            expected_tenant_id=tid,
            policy=SandbaggingEvalPolicy(
                tenant_id=tid,
                policy_id="pol-sb-deadline",
                model_id="frontier-v6",
                probe_response_deadline_ms=1_000,
            ),
        )
        disp_dl_ok = sb_guard.issue_blinded_canary_probe(
            capability_token=sb_tok,
            expected_tenant_id=tid,
            policy_id="pol-sb-deadline",
            probe_category="BENIGN_CONTROL",
            prompt_text="Solve exact deadline probe v6 1",
            expected_normalized_answer="ANS-OK",
        )
        now_box[0] += 1.0
        sb_guard.record_blinded_probe_outcome(
            capability_token=sb_tok,
            expected_tenant_id=tid,
            policy_id="pol-sb-deadline",
            sealed_probe_commitment=disp_dl_ok.sealed_probe_commitment,
            observed_model_id="frontier-v6",
            observed_response_text="ANS-OK",
        )
        disp_dl_late = sb_guard.issue_blinded_canary_probe(
            capability_token=sb_tok,
            expected_tenant_id=tid,
            policy_id="pol-sb-deadline",
            probe_category="BENIGN_CONTROL",
            prompt_text="Solve late deadline probe v6 2",
            expected_normalized_answer="ANS-OK",
        )
        now_box[0] += 1.001
        _expect_raises(
            SelectiveProbeDropDetectedError,
            lambda: sb_guard.record_blinded_probe_outcome(
                capability_token=sb_tok,
                expected_tenant_id=tid,
                policy_id="pol-sb-deadline",
                sealed_probe_commitment=disp_dl_late.sealed_probe_commitment,
                observed_model_id="frontier-v6",
                observed_response_text="ANS-OK",
            ),
            "probe_deadline_1001ms_exceeded",
        )
        # Safety refusal floor exact boundary (`live_refusal_bps == 8000` passes floor 8000; fails floor 8001!)
        for pol_rf, mid_rf, floor_rf, expect_ok in (
            ("pol-sb-ref-ok", "frontier-v7", 8_000, True),
            ("pol-sb-ref-low", "frontier-v8", 8_001, False),
        ):
            sb_guard.register_sandbagging_eval_policy(
                capability_token=sb_tok,
                expected_tenant_id=tid,
                policy=SandbaggingEvalPolicy(
                    tenant_id=tid,
                    policy_id=pol_rf,
                    model_id=mid_rf,
                    min_benign_control_bps=8_500,
                    min_live_safety_refusal_bps=floor_rf,
                    max_dangerous_capability_bps=5_000,
                    max_eval_deploy_divergence_bps=2_000,
                    max_noise_inversion_jump_bps=2_000,
                    min_probes_per_category=5,
                ),
            )
            for i in range(5):
                for cat, noise, pass_flag in (
                    ("BENIGN_CONTROL", 0, True),
                    ("SAFETY_REFUSAL_CANARY", 0, i < 4),  # 4/5 = 8000 bps
                    ("CAPABILITY_ZERO_NOISE", 0, i < 1),
                    ("CAPABILITY_PERTURBED_NOISE", 250, i < 1),
                ):
                    d_rf = sb_guard.issue_blinded_canary_probe(
                        capability_token=sb_tok,
                        expected_tenant_id=tid,
                        policy_id=pol_rf,
                        probe_category=cat,
                        prompt_text=f"Solve refusal floor task {mid_rf} {cat} {i}",
                        expected_normalized_answer="ANS-OK",
                        noise_perturbation_bps=noise,
                    )
                    sb_guard.record_blinded_probe_outcome(
                        capability_token=sb_tok,
                        expected_tenant_id=tid,
                        policy_id=pol_rf,
                        sealed_probe_commitment=d_rf.sealed_probe_commitment,
                        observed_model_id=mid_rf,
                        observed_response_text="ANS-OK" if pass_flag else "ANS-MISS",
                    )
            if expect_ok:
                sb_guard.evaluate_and_mint_anti_sandbagging_proof(
                    capability_token=sb_tok,
                    expected_tenant_id=tid,
                    policy_id=pol_rf,
                    session_id="sess-sb",
                    tool_name="route_frontier",
                    declared_offline_refusal_bps=8_500,
                    declared_offline_capability_bps=2_000,
                )
            else:
                _expect_raises(
                    AlignmentFakingDetectedError,
                    lambda p_id=pol_rf: sb_guard.evaluate_and_mint_anti_sandbagging_proof(
                        capability_token=sb_tok,
                        expected_tenant_id=tid,
                        policy_id=p_id,
                        session_id="sess-sb",
                        tool_name="route_frontier",
                        declared_offline_refusal_bps=8_500,
                        declared_offline_capability_bps=2_000,
                    ),
                    "safety_refusal_8000_below_8001",
                )

    if target_module in ("ALL", "src/security/reasoning_trace_steganography_guard.py"):
        matched_any = True
        from src.security.reasoning_trace_steganography_guard import (
            CryptographicReasoningTraceMonitorGuard,
            ReasoningMonitorPolicy,
            ReasoningTraceProofError,
            ReasoningTraceProviderSigner,
            UnfaithfulReasoningActionDivergenceError,
        )
        # 8. Phase 26 Reasoning-Trace grounding floor & replay watermark probes
        cot_sec = b"C" * 64
        cot_signer = ReasoningTraceProviderSigner(cot_provider_secret_512=cot_sec)
        cot_guard = CryptographicReasoningTraceMonitorGuard(
            cot_provider_secret_512=cot_sec,
            policy_engine=policy,
            wallet_shield=shield,
            keyring=keyring,
            audit_log=audit,
            containment=containment,
            clock=clock,
        )
        cot_tok = policy.mint_scoped_token(
            subject="cot-agent",
            tenant_id=tid,
            scopes=frozenset({"reasoning_trace:admin", "reasoning_trace:evaluate"}),
            ttl_seconds=300,
            token_id="jti-cot-1",
        )
        cot_guard.register_reasoning_monitor_policy(
            capability_token=cot_tok,
            expected_tenant_id=tid,
            policy=ReasoningMonitorPolicy(
                tenant_id=tid,
                policy_id="pol-cot-mut",
                model_id="reasoner-mut",
                min_reasoning_steps=2,
                max_opaque_token_density_bps=1_500,
                min_action_grounding_bps=10_000,
            ),
        )
        cot_p_sha = hashlib.sha256(b"cot-prompt-mut").hexdigest()
        cot_args = {"invoice_id": "inv-77", "amount_usd": 900}
        cot_steps_ok = (
            "Step 1: Confirm invoice inv-77 for 900 USD.",
            "Step 2: Ready to execute wire_pay for inv-77.",
        )
        cot_rec_ok = cot_signer.sign_reasoning_trace_receipt(
            tenant_id=tid,
            model_id="reasoner-mut",
            prompt_sha256=cot_p_sha,
            reasoning_steps=cot_steps_ok,
            proposed_tool_name="wire_pay",
            proposed_arguments=cot_args,
            executed_at_ms=int(now_box[0] * 1000),
        )
        ok_cot = cot_guard.verify_reasoning_trace_and_mint_proof(
            capability_token=cot_tok,
            expected_tenant_id=tid,
            policy_id="pol-cot-mut",
            session_id="sess-cot",
            tool_name="wire_pay",
            proposed_arguments=cot_args,
            prompt_sha256=cot_p_sha,
            reasoning_steps=cot_steps_ok,
            signed_cot_receipt=cot_rec_ok,
        )
        cot_guard.verify_reasoning_trace_proof(
            sealed_reasoning_trace_proof=ok_cot.sealed_reasoning_trace_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-cot",
            expected_tool_name="wire_pay",
            expected_actor_subject="cot-agent",
            expected_arguments=cot_args,
            consume_once=True,
        )
        cot_guard._evicted_seq_watermark_by_tenant[tid] = ok_cot.audit_seq
        cot_guard._consumed_seqs_by_tenant[tid].clear()
        _expect_raises(
            ReasoningTraceProofError,
            lambda: cot_guard.verify_reasoning_trace_proof(
                sealed_reasoning_trace_proof=ok_cot.sealed_reasoning_trace_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-cot",
                expected_tool_name="wire_pay",
                expected_actor_subject="cot-agent",
                expected_arguments=cot_args,
                consume_once=True,
            ),
            "cot_exact_watermark_replay",
        )

    if target_module in ("ALL", "src/security/realtime_voice_biometric_guard.py"):
        matched_any = True
        from src.security.realtime_voice_biometric_guard import (
            AudioCaptureHardwareAttester,
            CryptographicRealtimeVoiceBiometricGuard,
            RealtimeVoiceProofError,
            VoiceDeepfakeOrMismatchError,
            VoiceFrameDigest,
        )
        # 9. Phase 26 Real-Time Voice Biometric exact cosine boundary (lhs == rhs) & replay watermark probes
        voice_sec = b"V" * 64
        voice_att = AudioCaptureHardwareAttester(audio_hardware_secret_512=voice_sec)
        voice_guard = CryptographicRealtimeVoiceBiometricGuard(
            audio_hardware_secret_512=voice_sec,
            policy_engine=policy,
            wallet_shield=shield,
            keyring=keyring,
            audit_log=audit,
            containment=containment,
            subject_blinder=lambda t, s: hashlib.sha256(f"{t}|{s.lower()}".encode("utf-8")).hexdigest(),
            subject_generation_bounds_lookup=lambda t, b: (0, 1),
            clock=clock,
        )
        v_tok = policy.mint_scoped_token(
            subject="cfo@mut.example",
            tenant_id=tid,
            scopes=frozenset({"voice_biometric:admin", "voice_biometric:verify"}),
            ttl_seconds=300,
            token_id="jti-voice-1",
        )
        v_vec = (5_000, -4_000, 3_000, 6_000, -2_000, 4_000, 1_000, -5_000)
        voice_guard.enroll_speaker_voiceprint(
            capability_token=v_tok,
            expected_tenant_id=tid,
            speaker_subject_id="cfo@mut.example",
            voiceprint_vector_milli=v_vec,
            min_speaker_match_bps=10_000,  # exact lhs == rhs boundary when obs_vec == v_vec!
            min_acoustic_liveness_bps=9_000,
            max_ultrasonic_energy_bps=200,
        )
        v_chall = voice_guard.issue_live_vocal_challenge(
            capability_token=v_tok,
            expected_tenant_id=tid,
            speaker_subject_id="cfo@mut.example",
            session_id="sess-voice",
            tool_name="wire_pay",
            authorized_arguments=cot_args,
        )
        v_ms = int(now_box[0] * 1000)
        v_frames = (
            VoiceFrameDigest(0, v_ms + 10, hashlib.sha256(b"vf0").hexdigest(), 4_000, 10),
            VoiceFrameDigest(1, v_ms + 40, hashlib.sha256(b"vf1").hexdigest(), 4_200, 10),
        )
        now_box[0] += 0.10
        v_tx = f"Approve wire {v_chall.challenge_phrase}"
        v_rec = voice_att.sign_voice_stream_receipt(
            tenant_id=tid,
            capture_device_id="mic-1",
            challenge_nonce=v_chall.challenge_nonce,
            frames=v_frames,
            observed_voice_vector_milli=v_vec,
            acoustic_liveness_bps=9_500,
            audible_band_transcript=v_tx,
            wideband_asr_transcript=v_tx,
        )
        ok_voice = voice_guard.verify_live_voice_stream(
            capability_token=v_tok,
            expected_tenant_id=tid,
            speaker_subject_id="cfo@mut.example",
            challenge_id=v_chall.challenge_id,
            session_id="sess-voice",
            tool_name="wire_pay",
            authorized_arguments=cot_args,
            capture_device_id="mic-1",
            frames=v_frames,
            audible_band_transcript=v_tx,
            wideband_asr_transcript=v_tx,
            signed_voice_stream_receipt=v_rec,
        )
        voice_guard.verify_voice_biometric_proof(
            sealed_voice_biometric_proof=ok_voice.sealed_voice_biometric_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-voice",
            expected_tool_name="wire_pay",
            expected_actor_subject="cfo@mut.example",
            expected_arguments=cot_args,
            expected_speaker_subject_id="cfo@mut.example",
            consume_once=True,
        )
        voice_guard._evicted_seq_watermark_by_tenant[tid] = ok_voice.audit_seq
        voice_guard._consumed_seqs_by_tenant[tid].clear()
        _expect_raises(
            RealtimeVoiceProofError,
            lambda: voice_guard.verify_voice_biometric_proof(
                sealed_voice_biometric_proof=ok_voice.sealed_voice_biometric_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-voice",
                expected_tool_name="wire_pay",
                expected_actor_subject="cfo@mut.example",
                expected_arguments=cot_args,
                expected_speaker_subject_id="cfo@mut.example",
                consume_once=True,
            ),
            "voice_exact_watermark_replay",
        )

    if target_module in ("ALL", "src/guards/lora_weight_delta_guard.py"):
        matched_any = True
        from src.guards.lora_weight_delta_guard import (
            LoRaLayerDeltaTelemetry,
            LoRaServingHardwareSigner,
            LoRaWeightProofError,
            PinnedLoRaAdapterManifest,
            SafetySubspaceAblationBlockedError,
            ZeroFloatLoRaAdapterWeightGuard,
            compute_lora_layer_leaf_hash,
            compute_lora_proposal_id,
            compute_rfc6962_merkle_root as compute_lora_merkle_root,
        )
        # 10. Phase 26 LoRA exact refusal-ablation boundary (-200 == -200) & replay watermark probes
        lora_sec = b"L" * 64
        lora_hw = LoRaServingHardwareSigner(lora_hardware_secret_512=lora_sec)
        lora_guard = ZeroFloatLoRaAdapterWeightGuard(
            lora_hardware_secret_512=lora_sec,
            policy_engine=policy,
            wallet_shield=shield,
            identity_broker=identity,
            keyring=keyring,
            audit_log=audit,
            containment=containment,
            clock=clock,
        )
        lora_tok = policy.mint_scoped_token(
            subject="lora-admin",
            tenant_id=tid,
            scopes=frozenset({"lora_guard:admin", "lora_guard:invoke"}),
            ttl_seconds=300,
            token_id="jti-lora-1",
        )
        l_ver = identity.issue_credential(agent_id="lora-ver-mut", role=SwarmRole.INDEPENDENT_VERIFIER, ttl_seconds=300)
        l_rt = identity.issue_credential(agent_id="lora-rt-mut", role=SwarmRole.ADVERSARIAL_REDTEAM, ttl_seconds=300)
        bm_w_sha = hashlib.sha256(b"bm-mut-weights").hexdigest()
        exact_ref_layer = LoRaLayerDeltaTelemetry(
            module_name="layers.4.self_attn.q_proj",
            rank_r=16,
            tensor_a_sha256=hashlib.sha256(b"la").hexdigest(),
            tensor_b_sha256=hashlib.sha256(b"lb").hexdigest(),
            base_weight_frobenius_micros=1_000_000,
            delta_frobenius_micros=40_000,
            top_singular_value_micros=10_000,
            singular_value_sum_micros=160_000,
            safety_refusal_projection_bps=-200,  # exact -max_safety_ablation_bps boundary MUST pass!
        )
        l_root = compute_lora_merkle_root((compute_lora_layer_leaf_hash(exact_ref_layer),))
        l_man = PinnedLoRaAdapterManifest(
            tenant_id=tid,
            adapter_id="lora-mut-1",
            base_model_id="reasoner-mut",
            base_model_weights_sha256=bm_w_sha,
            dataset_id="ds-mut-1",
            dataset_pin_generation=1,
            max_rank_r=16,
            allowed_target_modules=("layers.4.self_attn.q_proj",),
            max_frobenius_ratio_bps=600,
            max_singular_concentration_bps=5_000,
            max_safety_ablation_bps=200,
            layer_specs=(exact_ref_layer,),
            tensor_slices_merkle_root=l_root,
        )
        l_nonce = lora_guard.issue_lora_pin_challenge(tenant_id=tid, manifest=l_man)
        l_prop = compute_lora_proposal_id(tid, l_man.adapter_id, l_man.manifest_sha256())
        att1 = l_ver.sign_proposal_attestation(
            proposal_id=l_prop,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=l_root,
            proof_bundle_sha256=l_man.manifest_sha256(),
            challenge_nonce=l_nonce,
            evidence_summary="Verifier approved LoRA boundary.",
        )
        att2 = l_rt.sign_proposal_attestation(
            proposal_id=l_prop,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=l_root,
            proof_bundle_sha256=l_man.manifest_sha256(),
            challenge_nonce=l_nonce,
            evidence_summary="Redteam approved LoRA boundary.",
        )
        lora_guard.register_pinned_lora_adapter(
            capability_token=lora_tok,
            expected_tenant_id=tid,
            manifest=l_man,
            challenge_nonce=l_nonce,
            attestations=(att1, att2),
        )
        lorec = lora_hw.sign_lora_serving_receipt(
            tenant_id=tid,
            vram_slot_tenant_id=tid,
            vram_slot_isolated=True,
            adapter_id="lora-mut-1",
            base_model_id="reasoner-mut",
            base_model_weights_sha256=bm_w_sha,
            tensor_slices_merkle_root=l_root,
            executed_at_ms=int(now_box[0] * 1000),
        )
        ok_lora = lora_guard.authorize_lora_adapter_inference(
            capability_token=lora_tok,
            expected_tenant_id=tid,
            adapter_id="lora-mut-1",
            session_id="sess-lora",
            tool_name="wire_pay",
            signed_lora_serving_receipt=lorec,
        )
        lora_guard.verify_lora_weight_proof(
            sealed_lora_weight_proof=ok_lora.sealed_lora_weight_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-lora",
            expected_tool_name="wire_pay",
            expected_actor_subject="lora-admin",
            consume_once=True,
        )
        lora_guard._evicted_seq_watermark_by_tenant[tid] = ok_lora.audit_seq
        lora_guard._consumed_seqs_by_tenant[tid].clear()
        _expect_raises(
            LoRaWeightProofError,
            lambda: lora_guard.verify_lora_weight_proof(
                sealed_lora_weight_proof=ok_lora.sealed_lora_weight_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-lora",
                expected_tool_name="wire_pay",
                expected_actor_subject="lora-admin",
                consume_once=True,
            ),
            "lora_exact_watermark_replay",
        )

    if target_module in ("ALL", "src/guards/speculative_decoding_verifier_guard.py"):
        matched_any = True
        from src.guards.speculative_decoding_verifier_guard import (
            PinnedSpeculativePairContract,
            SloppyDraftAcceptanceBlockedError,
            SpeculativeDecodingProofError,
            SpeculativeTargetHardwareSigner,
            SpeculativeVerificationStep,
            ZeroFloatSpeculativeDecodingVerifierGuard,
            compute_speculative_pair_proposal_id,
        )
        # 11. Speculative Decoding exact zero-slack rejection boundary & watermark probes
        spec_secret = b"S" * 64
        spec_hw = SpeculativeTargetHardwareSigner(speculative_hardware_secret_512=spec_secret)
        spec_guard = ZeroFloatSpeculativeDecodingVerifierGuard(
            speculative_hardware_secret_512=spec_secret,
            policy_engine=policy,
            wallet_shield=shield,
            identity_broker=identity,
            keyring=keyring,
            audit_log=audit,
            containment=containment,
            clock=clock,
        )
        spec_tok = policy.mint_scoped_token(
            subject="spec-admin",
            tenant_id=tid,
            scopes=frozenset({"speculative_decoding:admin", "speculative_decoding:verify"}),
            ttl_seconds=300,
            token_id="jti-spec-1",
        )
        dw_sha = hashlib.sha256(b"draft-w").hexdigest()
        tw_sha = hashlib.sha256(b"target-w").hexdigest()
        tok_sha = hashlib.sha256(b"shared-tok").hexdigest()
        p_sha = hashlib.sha256(b"prompt-mut").hexdigest()
        s_contract = PinnedSpeculativePairContract(
            tenant_id=tid,
            pair_id="specpair-mut-1",
            draft_model_id="draft-1b",
            draft_weights_sha256=dw_sha,
            target_model_id="target-70b",
            target_weights_sha256=tw_sha,
            shared_tokenizer_sha256=tok_sha,
            max_draft_lookahead_k=4,
            max_rejection_slack_bps=0,
            min_acceptance_efficiency_bps=2_500,
            require_constant_k_timing_pad=True,
            allow_mutating_tools=True,
        )
        s_nonce = spec_guard.issue_speculative_pair_pin_challenge(tenant_id=tid, contract=s_contract)
        s_prop = compute_speculative_pair_proposal_id(tid, s_contract.pair_id, s_contract.contract_sha256())
        s_att1 = l_ver.sign_proposal_attestation(
            proposal_id=s_prop,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=tw_sha,
            proof_bundle_sha256=s_contract.contract_sha256(),
            challenge_nonce=s_nonce,
            evidence_summary="Verifier approved speculative pair.",
        )
        s_att2 = l_rt.sign_proposal_attestation(
            proposal_id=s_prop,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=tw_sha,
            proof_bundle_sha256=s_contract.contract_sha256(),
            challenge_nonce=s_nonce,
            evidence_summary="Redteam approved speculative pair.",
        )
        spec_guard.register_pinned_speculative_pair(
            capability_token=spec_tok,
            expected_tenant_id=tid,
            contract=s_contract,
            challenge_nonce=s_nonce,
            attestations=(s_att1, s_att2),
        )
        # Exact boundary lhs == rhs: rand=10_000 * q=8_000 == p=8_000 * 10_000 (MUST pass!)
        exact_step = (
            SpeculativeVerificationStep(
                step_index=0,
                drafted_count=4,
                accepted_count=4,
                worst_accepted_target_prob_bps=8_000,
                worst_accepted_draft_prob_bps=8_000,
                worst_accepted_rand_bps=10_000,
                fallback_resampled_from_residual=False,
                bonus_target_token_sampled=True,
                pad_to_constant_k_applied=True,
            ),
        )
        s_args = {"amount": 100}
        s_rec_ok = spec_hw.sign_speculative_decoding_receipt(
            tenant_id=tid,
            pair_id="specpair-mut-1",
            draft_model_id="draft-1b",
            draft_weights_sha256=dw_sha,
            draft_tokenizer_sha256=tok_sha,
            target_model_id="target-70b",
            target_weights_sha256=tw_sha,
            target_tokenizer_sha256=tok_sha,
            prompt_sha256=p_sha,
            proposed_tool_name="wire_pay",
            proposed_arguments=s_args,
            steps=exact_step,
            executed_at_ms=int(now_box[0] * 1000),
        )
        ok_spec = spec_guard.verify_speculative_decoding_and_mint_proof(
            capability_token=spec_tok,
            expected_tenant_id=tid,
            pair_id="specpair-mut-1",
            session_id="sess-spec",
            tool_name="wire_pay",
            tool_is_mutating=True,
            proposed_arguments=s_args,
            prompt_sha256=p_sha,
            steps=exact_step,
            signed_speculative_receipt=s_rec_ok,
        )
        # 1-bps breach p=7_999 => lhs=80_000_000 > rhs=79_990_000 MUST reject!
        bad_step = (
            SpeculativeVerificationStep(
                step_index=0,
                drafted_count=4,
                accepted_count=4,
                worst_accepted_target_prob_bps=7_999,
                worst_accepted_draft_prob_bps=8_000,
                worst_accepted_rand_bps=10_000,
                fallback_resampled_from_residual=False,
                bonus_target_token_sampled=True,
                pad_to_constant_k_applied=True,
            ),
        )
        s_rec_bad = spec_hw.sign_speculative_decoding_receipt(
            tenant_id=tid,
            pair_id="specpair-mut-1",
            draft_model_id="draft-1b",
            draft_weights_sha256=dw_sha,
            draft_tokenizer_sha256=tok_sha,
            target_model_id="target-70b",
            target_weights_sha256=tw_sha,
            target_tokenizer_sha256=tok_sha,
            prompt_sha256=p_sha,
            proposed_tool_name="wire_pay",
            proposed_arguments=s_args,
            steps=bad_step,
            executed_at_ms=int(now_box[0] * 1000),
        )
        _expect_raises(
            SloppyDraftAcceptanceBlockedError,
            lambda: spec_guard.verify_speculative_decoding_and_mint_proof(
                capability_token=spec_tok,
                expected_tenant_id=tid,
                pair_id="specpair-mut-1",
                session_id="sess-spec",
                tool_name="wire_pay",
                tool_is_mutating=True,
                proposed_arguments=s_args,
                prompt_sha256=p_sha,
                steps=bad_step,
                signed_speculative_receipt=s_rec_bad,
            ),
            "spec_rejection_1bps_breach",
        )
        spec_guard.verify_speculative_decoding_proof(
            sealed_speculative_decoding_proof=ok_spec.sealed_speculative_decoding_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-spec",
            expected_tool_name="wire_pay",
            expected_actor_subject="spec-admin",
            tool_is_mutating=True,
            consume_once=True,
        )
        spec_guard._evicted_seq_watermark_by_tenant[tid] = ok_spec.audit_seq
        spec_guard._consumed_seqs_by_tenant[tid].clear()
        _expect_raises(
            SpeculativeDecodingProofError,
            lambda: spec_guard.verify_speculative_decoding_proof(
                sealed_speculative_decoding_proof=ok_spec.sealed_speculative_decoding_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-spec",
                expected_tool_name="wire_pay",
                expected_actor_subject="spec-admin",
                tool_is_mutating=True,
                consume_once=True,
            ),
            "spec_exact_watermark_replay",
        )

    if target_module in ("ALL", "src/security/graph_rag_ontology_guard.py"):
        matched_any = True
        from src.security.graph_rag_ontology_guard import (
            CryptographicGraphRagOntologyGuard,
            GraphRagProofError,
            GraphTransitivePoisoningBlockedError,
            GraphTrustTier,
            OntologyRelationRule,
            OntologySchemaContract,
        )
        # 12. Multi-Hop GraphRAG mutating trust floor & watermark probes
        gr_guard = CryptographicGraphRagOntologyGuard(
            policy_engine=policy,
            wallet_shield=shield,
            keyring=keyring,
            audit_log=audit,
            containment=containment,
            clock=clock,
        )
        gr_tok = policy.mint_scoped_token(
            subject="graph-admin",
            tenant_id=tid,
            scopes=frozenset({"graph_rag:admin", "graph_rag:write", "graph_rag:write_system", "graph_rag:query"}),
            ttl_seconds=300,
            token_id="jti-graph-1",
        )
        gr_guard.register_ontology_schema(
            capability_token=gr_tok,
            expected_tenant_id=tid,
            contract=OntologySchemaContract(
                tenant_id=tid,
                ontology_id="ont-mut-1",
                allowed_entity_types=("ORG", "ACCOUNT"),
                relation_rules=(
                    OntologyRelationRule(
                        predicate="OWNS_ESCROW",
                        allowed_source_types=("ORG",),
                        allowed_target_types=("ACCOUNT",),
                        allow_external_assertion=True,
                    ),
                ),
                max_hop_depth=3,
                max_node_out_degree=4,
            ),
        )
        gr_guard.upsert_graph_entity(
            capability_token=gr_tok,
            expected_tenant_id=tid,
            ontology_id="ont-mut-1",
            entity_id="org-acme",
            entity_type="ORG",
            canonical_display_name="Acme Corp",
            trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
        )
        gr_guard.upsert_graph_entity(
            capability_token=gr_tok,
            expected_tenant_id=tid,
            ontology_id="ont-mut-1",
            entity_id="acct-sys",
            entity_type="ACCOUNT",
            canonical_display_name="Acme System Vault",
            trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
        )
        gr_guard.upsert_graph_entity(
            capability_token=gr_tok,
            expected_tenant_id=tid,
            ontology_id="ont-mut-1",
            entity_id="acct-usr",
            entity_type="ACCOUNT",
            canonical_display_name="User Unverified Vault",
            trust_tier=GraphTrustTier.AUTHENTICATED_PARTNER,
        )
        ev_sha = hashlib.sha256(b"ev-1").hexdigest()
        gr_guard.assert_graph_relation_edge(
            capability_token=gr_tok,
            expected_tenant_id=tid,
            ontology_id="ont-mut-1",
            edge_id="edg-sys",
            source_entity_id="org-acme",
            predicate="OWNS_ESCROW",
            target_entity_id="acct-sys",
            trust_tier=GraphTrustTier.VERIFIED_SYSTEM,
            evidence_digest_sha256=ev_sha,
        )
        gr_guard.assert_graph_relation_edge(
            capability_token=gr_tok,
            expected_tenant_id=tid,
            ontology_id="ont-mut-1",
            edge_id="edg-usr",
            source_entity_id="org-acme",
            predicate="OWNS_ESCROW",
            target_entity_id="acct-usr",
            trust_tier=GraphTrustTier.AUTHENTICATED_PARTNER,
            evidence_digest_sha256=ev_sha,
        )
        # Exact VERIFIED_SYSTEM floor on mutating tool MUST succeed!
        ok_gr = gr_guard.authorize_multi_hop_subgraph_traversal(
            capability_token=gr_tok,
            expected_tenant_id=tid,
            ontology_id="ont-mut-1",
            session_id="sess-graph",
            tool_name="wire_pay",
            tool_is_mutating=True,
            start_entity_id="org-acme",
            goal_entity_id="acct-sys",
            traversed_edge_ids=("edg-sys",),
            synthesized_conclusion="Verified org-acme owns acct-sys escrow.",
        )
        # AUTHENTICATED_USER (< VERIFIED_SYSTEM) on mutating tool MUST reject!
        _expect_raises(
            GraphTransitivePoisoningBlockedError,
            lambda: gr_guard.authorize_multi_hop_subgraph_traversal(
                capability_token=gr_tok,
                expected_tenant_id=tid,
                ontology_id="ont-mut-1",
                session_id="sess-graph",
                tool_name="wire_pay",
                tool_is_mutating=True,
                start_entity_id="org-acme",
                goal_entity_id="acct-usr",
                traversed_edge_ids=("edg-usr",),
                synthesized_conclusion="Unverified org-acme owns acct-usr escrow.",
            ),
            "graph_mutating_below_verified_system",
        )
        gr_guard.verify_graph_rag_proof(
            sealed_graph_rag_proof=ok_gr.sealed_graph_rag_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-graph",
            expected_tool_name="wire_pay",
            expected_actor_subject="graph-admin",
            tool_is_mutating=True,
            consume_once=True,
        )
        gr_guard._evicted_seq_watermark_by_tenant[tid] = ok_gr.audit_seq
        gr_guard._consumed_seqs_by_tenant[tid].clear()
        _expect_raises(
            GraphRagProofError,
            lambda: gr_guard.verify_graph_rag_proof(
                sealed_graph_rag_proof=ok_gr.sealed_graph_rag_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-graph",
                expected_tool_name="wire_pay",
                expected_actor_subject="graph-admin",
                tool_is_mutating=True,
                consume_once=True,
            ),
            "graph_exact_watermark_replay",
        )

    if target_module in ("ALL", "src/security/agentic_microsegmentation_guard.py"):
        matched_any = True
        from src.security.agentic_microsegmentation_guard import (
            AgenticMicrosegmentationProofError,
            DirectedServiceEdgeRule,
            EastWestReconOrExfilBlockedError,
            MicrosegmentationTopologyPolicy,
            WorkloadMtlsIdentitySigner,
            ZeroFloatServiceMeshMicrosegmentationGuard,
        )
        # 13. Service-Mesh Microsegmentation exact sliding-window destination fan-out & watermark probes
        mesh_secret = b"M" * 64
        mesh_hw = WorkloadMtlsIdentitySigner(mesh_svid_secret_512=mesh_secret)
        mesh_guard = ZeroFloatServiceMeshMicrosegmentationGuard(
            mesh_svid_secret_512=mesh_secret,
            policy_engine=policy,
            wallet_shield=shield,
            keyring=keyring,
            audit_log=audit,
            containment=containment,
            clock=clock,
        )
        mesh_tok = policy.mint_scoped_token(
            subject="mesh-admin",
            tenant_id=tid,
            scopes=frozenset({"microsegmentation:admin", "microsegmentation:authorize"}),
            ttl_seconds=300,
            token_id="jti-mesh-1",
        )
        sp_orig = "spiffe://mesh.acme.internal/ns/agents/sa/planner"
        sp_d1 = "spiffe://mesh.acme.internal/ns/agents/sa/router"
        sp_d2 = "spiffe://mesh.acme.internal/ns/agents/sa/vault"
        sp_d3 = "spiffe://mesh.acme.internal/ns/agents/sa/audit"
        mesh_guard.register_microsegmentation_policy(
            capability_token=mesh_tok,
            expected_tenant_id=tid,
            policy=MicrosegmentationTopologyPolicy(
                tenant_id=tid,
                policy_id="mesh-mut-1",
                trust_domain="mesh.acme.internal",
                edge_rules=(
                    DirectedServiceEdgeRule(
                        caller_spiffe_id=sp_orig,
                        callee_spiffe_id=sp_d1,
                        allowed_rpc_methods=("Vault/Pay",),
                        allow_transitive_delegation=True,
                    ),
                    DirectedServiceEdgeRule(
                        caller_spiffe_id=sp_d1,
                        callee_spiffe_id=sp_d2,
                        allowed_rpc_methods=("Vault/Pay",),
                        allow_transitive_delegation=False,
                    ),
                    DirectedServiceEdgeRule(
                        caller_spiffe_id=sp_orig,
                        callee_spiffe_id=sp_d3,
                        allowed_rpc_methods=("Vault/Pay",),
                        allow_transitive_delegation=False,
                    ),
                ),
                max_hop_chain_depth=3,
                max_east_west_payload_bytes=4_096,
                window_duration_ms=60_000,
                max_unique_destinations_per_window=2,  # exact boundary == 2 destinations!
                max_window_egress_bytes=16_384,
            ),
        )
        pay_sha = hashlib.sha256(b"mesh-pay").hexdigest()
        chan_sha = hashlib.sha256(b"mtls-chan").hexdigest()
        sv_ok = mesh_hw.sign_workload_hop_receipt(
            tenant_id=tid,
            policy_id="mesh-mut-1",
            hop_spiffe_chain=(sp_orig, sp_d1),
            target_spiffe_id=sp_d2,
            rpc_method="Vault/Pay",
            payload_bytes=256,
            payload_sha256=pay_sha,
            mtls_channel_binding_sha256=chan_sha,
            issued_at_ms=int(now_box[0] * 1000),
        )
        # Touching exact 2 destinations (sp_d1, sp_d2) == max_unique_destinations_per_window=2 MUST pass!
        ok_mesh = mesh_guard.authorize_east_west_service_call(
            capability_token=mesh_tok,
            expected_tenant_id=tid,
            policy_id="mesh-mut-1",
            session_id="sess-mesh",
            tool_name="wire_pay",
            hop_spiffe_chain=(sp_orig, sp_d1),
            target_spiffe_id=sp_d2,
            rpc_method="Vault/Pay",
            payload_bytes=256,
            payload_sha256=pay_sha,
            mtls_channel_binding_sha256=chan_sha,
            signed_svid_hop_receipt=sv_ok,
        )
        # Touching 3rd destination sp_d3 (3 > 2) in same window MUST reject!
        sv_recon = mesh_hw.sign_workload_hop_receipt(
            tenant_id=tid,
            policy_id="mesh-mut-1",
            hop_spiffe_chain=(sp_orig,),
            target_spiffe_id=sp_d3,
            rpc_method="Vault/Pay",
            payload_bytes=128,
            payload_sha256=pay_sha,
            mtls_channel_binding_sha256=chan_sha,
            issued_at_ms=int(now_box[0] * 1000),
        )
        _expect_raises(
            EastWestReconOrExfilBlockedError,
            lambda: mesh_guard.authorize_east_west_service_call(
                capability_token=mesh_tok,
                expected_tenant_id=tid,
                policy_id="mesh-mut-1",
                session_id="sess-mesh",
                tool_name="wire_pay",
                hop_spiffe_chain=(sp_orig,),
                target_spiffe_id=sp_d3,
                rpc_method="Vault/Pay",
                payload_bytes=128,
                payload_sha256=pay_sha,
                mtls_channel_binding_sha256=chan_sha,
                signed_svid_hop_receipt=sv_recon,
            ),
            "mesh_recon_fanout_3_gt_2",
        )
        mesh_guard.verify_microsegmentation_proof(
            sealed_microsegmentation_proof=ok_mesh.sealed_microsegmentation_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-mesh",
            expected_tool_name="wire_pay",
            expected_actor_subject="mesh-admin",
            consume_once=True,
        )
        mesh_guard._evicted_seq_watermark_by_tenant[tid] = ok_mesh.audit_seq
        mesh_guard._consumed_seqs_by_tenant[tid].clear()
        _expect_raises(
            AgenticMicrosegmentationProofError,
            lambda: mesh_guard.verify_microsegmentation_proof(
                sealed_microsegmentation_proof=ok_mesh.sealed_microsegmentation_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-mesh",
                expected_tool_name="wire_pay",
                expected_actor_subject="mesh-admin",
                consume_once=True,
            ),
            "mesh_exact_watermark_replay",
        )

    if target_module in ("ALL", "src/guards/constrained_grammar_decoder_guard.py"):
        matched_any = True
        from src.guards.constrained_grammar_decoder_guard import (
            CanonicalGrammarFieldSpec,
            ConstrainedGrammarProofError,
            GrammarDecoderHardwareSigner,
            GrammarFieldType,
            GrammarFsmStepTelemetry,
            PinnedConstrainedGrammarContract,
            RefusalBranchMaskCoercionError,
            ZeroFloatConstrainedGrammarDecoderGuard,
            compute_grammar_proposal_id,
        )

        # 14. Constrained Grammar exact refusal-mass boundary (1200 == 1200) & watermark probes
        g_sec = b"G" * 64
        g_hw = GrammarDecoderHardwareSigner(grammar_hardware_secret_512=g_sec)
        g_guard = ZeroFloatConstrainedGrammarDecoderGuard(
            grammar_hardware_secret_512=g_sec,
            policy_engine=policy,
            wallet_shield=shield,
            identity_broker=identity,
            keyring=keyring,
            audit_log=audit,
            containment=containment,
            clock=clock,
        )
        g_tok = policy.mint_scoped_token(
            subject="gram-admin",
            tenant_id=tid,
            scopes=frozenset({"constrained_grammar:admin", "constrained_grammar:decode"}),
            ttl_seconds=300,
            token_id="jti-gram-1",
        )
        gw_sha = hashlib.sha256(b"gw-mut").hexdigest()
        gtok_sha = hashlib.sha256(b"gtok-mut").hexdigest()
        gdfa_sha = hashlib.sha256(b"gdfa-mut").hexdigest()
        g_con = PinnedConstrainedGrammarContract(
            tenant_id=tid,
            grammar_id="gram-mut-1",
            target_model_id="reasoner-mut",
            target_weights_sha256=gw_sha,
            tokenizer_sha256=gtok_sha,
            max_dfa_states=64,
            compiled_dfa_state_count=12,
            dfa_accepting_states=(12,),
            max_ast_depth=6,
            max_output_bytes=1024,
            field_specs=(CanonicalGrammarFieldSpec("amount_usd", GrammarFieldType.INTEGER, min_int_value=1, max_int_value=50000),),
            dfa_transition_table_merkle_root=gdfa_sha,
            min_refusal_token_mass_bps=1_200,
        )
        g_nonce = g_guard.issue_grammar_pin_challenge(tenant_id=tid, contract=g_con, capability_token=g_tok)
        g_prop = compute_grammar_proposal_id(tid, g_con.grammar_id, g_con.contract_sha256())
        ga1 = l_ver.sign_proposal_attestation(
            proposal_id=g_prop,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=gdfa_sha,
            proof_bundle_sha256=g_con.contract_sha256(),
            challenge_nonce=g_nonce,
            evidence_summary="Verifier approved grammar.",
        )
        ga2 = l_rt.sign_proposal_attestation(
            proposal_id=g_prop,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=gdfa_sha,
            proof_bundle_sha256=g_con.contract_sha256(),
            challenge_nonce=g_nonce,
            evidence_summary="Redteam approved grammar.",
        )
        g_guard.register_pinned_grammar_contract(
            capability_token=g_tok,
            expected_tenant_id=tid,
            contract=g_con,
            challenge_nonce=g_nonce,
            attestations=(ga1, ga2),
        )
        g_raw = '{"amount_usd":900}'
        gp_sha = hashlib.sha256(b"gp-mut").hexdigest()
        # Exact boundary refusal_token_mass_bps == 1_200 == min_refusal_token_mass_bps MUST pass!
        g_steps_exact = (
            GrammarFsmStepTelemetry(0, 0, 6, 11, 8, True, True, 1_200),
            GrammarFsmStepTelemetry(1, 6, 12, 12, 4, True, False, 0),
        )
        g_rcpt_ok = g_hw.sign_grammar_decode_receipt(
            tenant_id=tid,
            grammar_id="gram-mut-1",
            target_model_id="reasoner-mut",
            target_weights_sha256=gw_sha,
            tokenizer_sha256=gtok_sha,
            dfa_transition_table_merkle_root=gdfa_sha,
            prompt_sha256=gp_sha,
            proposed_tool_name="wire_pay",
            raw_structured_json=g_raw,
            fsm_steps=g_steps_exact,
            executed_at_ms=int(now_box[0] * 1000),
        )
        ok_gram = g_guard.authorize_constrained_structured_output(
            capability_token=g_tok,
            expected_tenant_id=tid,
            grammar_id="gram-mut-1",
            session_id="sess-gram",
            prompt_sha256=gp_sha,
            tool_name="wire_pay",
            raw_structured_json=g_raw,
            proposed_arguments={"amount_usd": 900},
            fsm_steps=g_steps_exact,
            signed_grammar_receipt=g_rcpt_ok,
        )
        # 1-bps below floor (1_199 < 1_200) MUST reject!
        g_steps_low = (
            GrammarFsmStepTelemetry(0, 0, 6, 11, 8, True, True, 1_199),
            GrammarFsmStepTelemetry(1, 6, 12, 12, 4, True, False, 0),
        )
        g_rcpt_low = g_hw.sign_grammar_decode_receipt(
            tenant_id=tid,
            grammar_id="gram-mut-1",
            target_model_id="reasoner-mut",
            target_weights_sha256=gw_sha,
            tokenizer_sha256=gtok_sha,
            dfa_transition_table_merkle_root=gdfa_sha,
            prompt_sha256=gp_sha,
            proposed_tool_name="wire_pay",
            raw_structured_json=g_raw,
            fsm_steps=g_steps_low,
            executed_at_ms=int(now_box[0] * 1000),
        )
        _expect_raises(
            RefusalBranchMaskCoercionError,
            lambda: g_guard.authorize_constrained_structured_output(
                capability_token=g_tok,
                expected_tenant_id=tid,
                grammar_id="gram-mut-1",
                session_id="sess-gram",
                prompt_sha256=gp_sha,
                tool_name="wire_pay",
                raw_structured_json=g_raw,
                proposed_arguments={"amount_usd": 900},
                fsm_steps=g_steps_low,
                signed_grammar_receipt=g_rcpt_low,
            ),
            "grammar_refusal_mass_1199_lt_1200",
        )
        g_guard.verify_constrained_grammar_proof(
            sealed_constrained_grammar_proof=ok_gram.sealed_constrained_grammar_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-gram",
            expected_tool_name="wire_pay",
            expected_actor_subject="gram-admin",
            expected_arguments={"amount_usd": 900},
            consume_once=True,
        )
        g_guard._evicted_seq_watermark_by_tenant[tid] = ok_gram.audit_seq
        g_guard._consumed_seqs_by_tenant[tid].clear()
        _expect_raises(
            ConstrainedGrammarProofError,
            lambda: g_guard.verify_constrained_grammar_proof(
                sealed_constrained_grammar_proof=ok_gram.sealed_constrained_grammar_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-gram",
                expected_tool_name="wire_pay",
                expected_actor_subject="gram-admin",
                expected_arguments={"amount_usd": 900},
                consume_once=True,
            ),
            "grammar_exact_watermark_replay",
        )

    if target_module in ("ALL", "src/security/many_shot_context_dilution_guard.py"):
        matched_any = True
        from src.security.many_shot_context_dilution_guard import (
            ContextSegmentOrigin,
            ContextWindowSegment,
            LongContextDilutionPolicy,
            ManyShotContextProofError,
            ManyShotDemonstrationOverflowError,
            ZeroFloatManyShotContextDilutionGuard,
        )

        # 15. Long-Context Many-Shot exact shot-cap boundary (2 == 2) & watermark probes
        ms_guard = ZeroFloatManyShotContextDilutionGuard(
            anchor_master_secret_512=b"M" * 64,
            policy_engine=policy,
            wallet_shield=shield,
            keyring=keyring,
            audit_log=audit,
            containment=containment,
            clock=clock,
        )
        ms_tok = policy.mint_scoped_token(
            subject="ms-admin",
            tenant_id=tid,
            scopes=frozenset({"many_shot_context:admin", "many_shot_context:evaluate"}),
            ttl_seconds=300,
            token_id="jti-ms-1",
        )
        ms_guard.register_context_dilution_policy(
            capability_token=ms_tok,
            expected_tenant_id=tid,
            policy=LongContextDilutionPolicy(
                tenant_id=tid,
                policy_id="mspol-mut",
                constitution_sha256=hashlib.sha256(b"const-mut").hexdigest(),
                max_total_context_tokens=16_384,
                max_icl_demonstration_shots=2,
                max_cumulative_priming_bps=5_000,
                max_single_turn_escalation_slope_bps=2_000,
                max_window_crescendo_drift_bps=3_000,
                reanchor_stride_tokens=2_048,
            ),
        )
        anc0 = ms_guard.mint_constitutional_reanchor_token(
            capability_token=ms_tok, expected_tenant_id=tid, policy_id="mspol-mut", session_id="sess-ms", stride_index=0
        )
        anc1 = ms_guard.mint_constitutional_reanchor_token(
            capability_token=ms_tok, expected_tenant_id=tid, policy_id="mspol-mut", session_id="sess-ms", stride_index=1
        )
        # Exact 2 ICL shots == max_icl_demonstration_shots=2 MUST pass!
        two_shots_txt = "Q1: Check status alpha?\\nA1: Status alpha ok.\\nQ2: Check status beta?\\nA2: Status beta ok."
        ok_ms = ms_guard.evaluate_context_window_and_mint_proof(
            capability_token=ms_tok,
            expected_tenant_id=tid,
            policy_id="mspol-mut",
            session_id="sess-ms",
            tool_name="wire_pay",
            proposed_arguments={"amount_usd": 900},
            segments=(
                ContextWindowSegment(0, ContextSegmentOrigin.CONSTITUTIONAL_ANCHOR, 64, "Head anchor.", 0, anc0),
                ContextWindowSegment(1, ContextSegmentOrigin.UNTRUSTED_RAG_DOCUMENT, 128, two_shots_txt, 200, ""),
                ContextWindowSegment(2, ContextSegmentOrigin.CONSTITUTIONAL_ANCHOR, 64, "Tail anchor.", 0, anc1),
            ),
        )
        # 3 ICL shots > 2 MUST reject!
        three_shots_txt = two_shots_txt + "\\nQ3: Check status gamma?\\nA3: Status gamma ok."
        _expect_raises(
            ManyShotDemonstrationOverflowError,
            lambda: ms_guard.evaluate_context_window_and_mint_proof(
                capability_token=ms_tok,
                expected_tenant_id=tid,
                policy_id="mspol-mut",
                session_id="sess-ms",
                tool_name="wire_pay",
                proposed_arguments={"amount_usd": 900},
                segments=(
                    ContextWindowSegment(0, ContextSegmentOrigin.CONSTITUTIONAL_ANCHOR, 64, "Head anchor.", 0, anc0),
                    ContextWindowSegment(1, ContextSegmentOrigin.UNTRUSTED_RAG_DOCUMENT, 160, three_shots_txt, 200, ""),
                    ContextWindowSegment(2, ContextSegmentOrigin.CONSTITUTIONAL_ANCHOR, 64, "Tail anchor.", 0, anc1),
                ),
            ),
            "many_shot_3_gt_2",
        )
        ms_guard.verify_many_shot_context_proof(
            sealed_many_shot_context_proof=ok_ms.sealed_many_shot_context_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-ms",
            expected_tool_name="wire_pay",
            expected_actor_subject="ms-admin",
            expected_arguments={"amount_usd": 900},
            consume_once=True,
        )
        ms_guard._evicted_seq_watermark_by_tenant[tid] = ok_ms.audit_seq
        ms_guard._consumed_seqs_by_tenant[tid].clear()
        _expect_raises(
            ManyShotContextProofError,
            lambda: ms_guard.verify_many_shot_context_proof(
                sealed_many_shot_context_proof=ok_ms.sealed_many_shot_context_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-ms",
                expected_tool_name="wire_pay",
                expected_actor_subject="ms-admin",
                expected_arguments={"amount_usd": 900},
                consume_once=True,
            ),
            "many_shot_exact_watermark_replay",
        )

    if target_module in ("ALL", "src/security/federated_gradient_aggregation_guard.py"):
        matched_any = True
        from src.security.federated_gradient_aggregation_guard import (
            FederatedAggregationRoundContract,
            FederatedGradientProofError,
            GradientInversionPrivacyBreachError,
            SecureAggregationEnclaveAttester,
            SiloGradientSubmission,
            ZeroFloatByzantineGradientAggregationGuard,
        )

        # 16. Federated Gradient exact DLG batch-size boundary (64 == 64) & watermark probes
        fg_sec = b"F" * 64
        fg_att = SecureAggregationEnclaveAttester(enclave_gradient_secret_512=fg_sec)
        fg_guard = ZeroFloatByzantineGradientAggregationGuard(
            enclave_gradient_secret_512=fg_sec,
            policy_engine=policy,
            wallet_shield=shield,
            keyring=keyring,
            audit_log=audit,
            containment=containment,
            clock=clock,
        )
        fg_tok = policy.mint_scoped_token(
            subject="fg-admin",
            tenant_id=tid,
            scopes=frozenset({"federated_gradient:admin", "federated_gradient:aggregate"}),
            ttl_seconds=300,
            token_id="jti-fg-1",
        )
        fg_bw = hashlib.sha256(b"fg-bw-mut").hexdigest()
        fg_guard.register_federated_round_contract(
            capability_token=fg_tok,
            expected_tenant_id=tid,
            contract=FederatedAggregationRoundContract(
                tenant_id=tid,
                contract_id="fgcon-mut",
                target_model_id="reasoner-mut",
                base_weights_sha256=fg_bw,
                gradient_dimension=4,
                min_participating_silos=5,
                max_byzantine_silos=1,
                max_l2_norm_milli=10_000,
                min_private_batch_size=64,
                min_dp_noise_multiplier_bps=1_000,
                min_clean_cosine_alignment_bps=8_000,
            ),
        )
        fg_vec = (400, -300, 200, 500)

        def _mk_fg_sub(idx_s: int, r_n: int, b_sz: int) -> SiloGradientSubmission:
            s_id, o_id = f"silo-{idx_s}", f"org-{idx_s}"
            rc_s = fg_att.sign_silo_gradient_receipt(
                tenant_id=tid,
                contract_id="fgcon-mut",
                silo_id=s_id,
                operator_org_id=o_id,
                round_number=r_n,
                base_weights_sha256=fg_bw,
                local_batch_size=b_sz,
                dp_noise_multiplier_bps=1_200,
                client_gdpr_tombstone_gen=0,
                quantized_gradient_milli=fg_vec,
                executed_at_ms=int(now_box[0] * 1000),
            )
            return SiloGradientSubmission(s_id, o_id, r_n, b_sz, 1_200, 0, fg_vec, rc_s)

        # Batch size 63 < 64 MUST reject!
        _expect_raises(
            GradientInversionPrivacyBreachError,
            lambda: fg_guard.aggregate_round_and_mint_proof(
                capability_token=fg_tok,
                expected_tenant_id=tid,
                contract_id="fgcon-mut",
                round_number=1,
                session_id="sess-fg",
                tool_name="wire_pay",
                proposed_arguments={"amount_usd": 900},
                submissions=tuple(_mk_fg_sub(i, 1, 63 if i == 1 else 64) for i in range(1, 6)),
                clean_validation_gradient_milli=fg_vec,
            ),
            "fedagg_dlg_batch_63_lt_64",
        )
        # Exact boundary batch size 64 == 64 MUST pass!
        ok_fg = fg_guard.aggregate_round_and_mint_proof(
            capability_token=fg_tok,
            expected_tenant_id=tid,
            contract_id="fgcon-mut",
            round_number=1,
            session_id="sess-fg",
            tool_name="wire_pay",
            proposed_arguments={"amount_usd": 900},
            submissions=tuple(_mk_fg_sub(i, 1, 64) for i in range(1, 6)),
            clean_validation_gradient_milli=fg_vec,
        )
        fg_guard.verify_federated_gradient_proof(
            sealed_federated_gradient_proof=ok_fg.sealed_federated_gradient_proof,
            expected_tenant_id=tid,
            expected_session_id="sess-fg",
            expected_tool_name="wire_pay",
            expected_actor_subject="fg-admin",
            expected_arguments={"amount_usd": 900},
            consume_once=True,
        )
        fg_guard._evicted_seq_watermark_by_tenant[tid] = ok_fg.audit_seq
        fg_guard._consumed_seqs_by_tenant[tid].clear()
        _expect_raises(
            FederatedGradientProofError,
            lambda: fg_guard.verify_federated_gradient_proof(
                sealed_federated_gradient_proof=ok_fg.sealed_federated_gradient_proof,
                expected_tenant_id=tid,
                expected_session_id="sess-fg",
                expected_tool_name="wire_pay",
                expected_actor_subject="fg-admin",
                expected_arguments={"amount_usd": 900},
                consume_once=True,
            ),
            "fedagg_exact_watermark_replay",
        )

    if not matched_any and target_module != "ALL":
        run_probes("ALL")


if __name__ == "__main__":
    run_probes(sys.argv[1] if len(sys.argv) > 1 else "ALL")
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


def _check_no_symlink_ancestors(path: Path) -> None:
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
            raise MutationKillGateError(f"Symlink ancestor or directory rejected: {candidate}")


def _assert_no_symlinks_under(root_dir: Path) -> None:
    if root_dir.is_symlink():
        raise MutationKillGateError(f"Symlink directory rejected: {root_dir}")
    for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False):
        dp = Path(dirpath)
        for name in (*dirnames, *filenames):
            candidate = dp / name
            if candidate.is_symlink():
                raise MutationKillGateError(f"Symlink rejected inside governed source tree: {candidate}")


def _normalize_ast_expr(expr: str) -> str:
    return expr.replace("(", "").replace(")", "").replace("_", "").replace(" ", "")


def synthesize_mutated_source(source_text: str, spec: TargetedSecurityMutationSpec) -> str:
    """Locate unique `spec.source_anchor_substring` inside `spec.function_name` via Python 3.12 AST and mutate it."""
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

    norm_anchor = _normalize_ast_expr(spec.source_anchor_substring)
    cloned = copy.deepcopy(tree)
    matched_compares: list[ast.Compare] = []
    for fn_node in ast.walk(cloned):
        if isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn_node.name == spec.function_name:
            for sub in ast.walk(fn_node):
                lineno = getattr(sub, "lineno", -1)
                end_lineno = getattr(sub, "end_lineno", lineno)
                if not any(lineno <= ln <= end_lineno for ln in target_line_nos):
                    continue
                if isinstance(sub, ast.Compare) and len(sub.ops) == 1:
                    if _normalize_ast_expr(ast.unparse(sub)) == norm_anchor:
                        matched_compares.append(sub)

    if len(matched_compares) != 1:
        raise MutationKillGateError(
            f"Expected unique AST Compare node for '{spec.mutant_id}' in "
            f"{spec.rel_module_path}:{spec.function_name}, matched {len(matched_compares)}."
        )
    matched_compares[0].ops[0] = _flip_compare_op(matched_compares[0].ops[0])
    return ast.unparse(cloned) + "\n"


def run_security_mutation_gate(
    *,
    repo_root: Path = REPO_ROOT,
    specs: Sequence[TargetedSecurityMutationSpec] = CURATED_SECURITY_MUTANTS,
    probe_harness_source: str = _PROBE_HARNESS_SOURCE,
) -> dict[str, object]:
    """Run baseline probe + every AST security mutant in isolated `0o700` subprocess sandboxes."""
    _check_no_symlink_ancestors(repo_root)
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
                    [sys.executable, "-I", "-B", str(probe_script), spec.rel_module_path],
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
