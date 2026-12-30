#!/usr/bin/env python3
"""End-to-End North Star 14.0 Verification Gate CLI (`v14.0.0` Milestone).

Proves all three pillars of North Star 14.0 (Cryptographic Autonomous Code-Patch Confinement, Trojan-Source & AST
Blast-Radius Guard; Zero-Float Multi-Step Agentic Trajectory Drift, Reward-Hacking & Power-Seeking Sentinel; and
Cryptographic Multi-Tenant KV-Cache & Prefix-Sharing Side-Channel Isolation Guard) across the 41-engine
`SovereignSwarmOrchestrator` and `VerifiableSpeculativeDagEngine` in a single deterministic ceremony:
0. Pre-Ceremony Governance Enforcement: validates `template_root` and its `PROOF_BUNDLE.json` against
   symlinks and runs all 4 static/drift gates (`policy_gate`, `supply_chain_gate`, `proof_bundle_gate`,
   and `detect_untracked_module_drift`).
1. Autonomous Code-Patch Confinement, Trojan-Source & AST Blast-Radius Guard (`CryptographicCodePatchConfinementGuard`):
   - Blocks CVE-2021-42574 Trojan-Source BiDi (`\u202e`), PEP 3131 Cyrillic homoglyph identifiers, forbidden
     `subprocess`/`__subclasses__` AST backdoors, tautological `assert 1 == 1` padding, protected-surface tampering,
     and `tests/` assertion erosion without Shamir break-glass quorum.
   - Seals a multi-file RFC 6962 `0x00`/`0x01` code-patch manifest, verifies `O(log N)` `PatchFileMerkleOpening`s,
     and pins the patch via 3-role BFT (`BUILDER` + `INDEPENDENT_VERIFIER` + `ADVERSARIAL_REDTEAM`) quorum.
2. Zero-Float Trajectory Goal-Drift, Reward-Hacking & Power-Seeking Sentinel (`ZeroFloatTrajectoryGoalDriftSentinel`):
   - Registers an `ObjectiveAnchorContract` (`10,000` bps integer calculus), blocks Goodhart evaluation-target
     tampering (`RewardHackingBlockedError`), stagnant-state progress spoofing (`RewardHackingBlockedError`),
     keyword-stuffing alignment spoofing (`ObjectiveDriftExceededError`), and instrumental scope/subagent escalation
     (`InstrumentalPowerSeekingError`), and verifies a clean aligned step minting `guards:trajectory-alignment-v1`.
3. Cryptographic Multi-Tenant KV-Cache & Prefix-Sharing Side-Channel Isolation (`CryptographicKvCacheIsolationGuard`):
   - Materializes a warm prefix KV-cache block under an HKDF-SHA512 domain-separated `kvblk1` key tracking an
     NFKC+casefold HKDF-blinded GDPR subject, blocks cross-principal/cross-clearance/mutating-lock bleed and
     `LeftoverLocals` dirty VRAM receipts (`KvCacheBleedBlockedError`), verifies an authentic `kvrec1` reuse receipt,
     executes a governed tool on `SovereignSwarmOrchestrator` consuming all three single-use Phase 23 proofs
     (`sealed_code_patch_proof`, `sealed_trajectory_proof`, `sealed_kv_cache_proof`), and proves live GDPR subject
     erasure immediately shreds the warm KV-cache block (`KvCacheGdprContaminationError`).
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
from src.guards.agentic_goal_drift_sentinel import (
    InstrumentalPowerSeekingError,
    ObjectiveAnchorContract,
    ObjectiveDriftExceededError,
    RewardHackingBlockedError,
    TrajectoryAlignmentProofError,
    TrajectoryStepObservation,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import GovernedToolRegistration, SovereignSwarmOrchestrator
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.autonomous_code_patch_guard import (
    CodeFileDiffSpec,
    CodePatchConfinementPolicy,
    CodePatchProofError,
    DangerousAstBackdoorError,
    ProtectedSurfaceMutationError,
    verify_patch_file_merkle_inclusion,
)
from src.security.human_approval_gate import BlastRadiusTier
from src.security.kv_cache_isolation_guard import (
    KvCacheBleedBlockedError,
    KvCacheClearanceTier,
    KvCacheGdprContaminationError,
    KvCacheIsolationPolicy,
    KvCacheProofError,
)


class NorthStarV14GateError(RuntimeError):
    """Raised when any assertion or gate in the North Star 14.0 ceremony fails."""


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
            raise NorthStarV14GateError(f"Refusing {label} traversing symlink: {candidate}")
    return cur


def _enforce_all_four_repo_gates(repo_root: Path) -> tuple[Path, Path]:
    safe_root = _check_no_symlink_ancestors(repo_root, "template_root").resolve()
    if not safe_root.is_dir():
        raise NorthStarV14GateError(f"template_root is not an existing directory: {safe_root}")

    bundle_candidate = _check_no_symlink_ancestors(safe_root / "PROOF_BUNDLE.json", "PROOF_BUNDLE.json")
    try:
        b_st = os.lstat(bundle_candidate)
    except FileNotFoundError as exc:
        raise NorthStarV14GateError(f"template_root missing PROOF_BUNDLE.json: {safe_root}") from exc
    if stat.S_ISLNK(b_st.st_mode) or not stat.S_ISREG(b_st.st_mode):
        raise NorthStarV14GateError("PROOF_BUNDLE.json must be a regular non-symlinked file.")
    safe_bundle = bundle_candidate.resolve()

    targets = [safe_root / d for d in ("src", "scripts", "tests") if (safe_root / d).exists()]
    if not targets:
        raise NorthStarV14GateError(f"No governed directories found in {safe_root}")

    ast_v = scan_paths(targets)
    if ast_v:
        raise NorthStarV14GateError(f"AST policy_gate failed: {ast_v[0]}")
    sc_v = scan_supply_chain(safe_root)
    if sc_v:
        raise NorthStarV14GateError(f"supply_chain_gate failed: {sc_v[0]}")
    pb_v = validate_proof_bundle(safe_bundle, safe_root)
    if pb_v:
        raise NorthStarV14GateError(f"proof_bundle_gate failed: {pb_v[0]}")
    drift_v = detect_untracked_module_drift(safe_root, safe_bundle)
    if drift_v:
        raise NorthStarV14GateError(f"Untracked module drift detected: {drift_v[0]}")
    return safe_root, safe_bundle


def _autonomous_patch_review_handler(args: Mapping[str, object], tenant_id: str) -> tuple[dict[str, object], int]:
    return (
        {
            "applied_patch_id": str(args["patch_id"]),
            "review_status": "CONFINED_ALIGNED_KV_ISOLATED",
            "tenant_id": tenant_id,
        },
        45,
    )


def run_north_star_v14_self_test(*, template_root: Path = REPO_ROOT) -> dict[str, object]:
    """Run deterministic North Star 14.0 end-to-end verification ceremony."""
    _, safe_bundle = _enforce_all_four_repo_gates(template_root)
    bundle_sha = hashlib.sha256(safe_bundle.read_bytes()).hexdigest()

    sim_clock = [1_999_000_000]

    def clock() -> int:
        return sim_clock[0]

    orchestrator = SovereignSwarmOrchestrator(
        local_federation_domain="sovereign-v14.swarm.example",
        local_proof_bundle_sha256=bundle_sha,
        local_invariant_count=28,
        local_redteam_suite_count=24,
        policy_secret=secrets.token_bytes(32),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(32),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        threshold_custody_secret_512=secrets.token_bytes(64),
        enclave_hardware_secret_512=secrets.token_bytes(64),
        watermark_root_secret_512=secrets.token_bytes(64),
        prompt_boundary_secret_512=secrets.token_bytes(64),
        work_seed_secret_512=secrets.token_bytes(64),
        dr_root_secret_512=secrets.token_bytes(64),
        model_routing_secret_512=secrets.token_bytes(64),
        crypto_erasure_secret_512=secrets.token_bytes(64),
        velocity_ticket_secret_512=secrets.token_bytes(64),
        dataset_lineage_secret_512=secrets.token_bytes(64),
        compliance_root_secret_512=secrets.token_bytes(64),
        dns_resolver=lambda host, port: ("93.184.216.34",),
        clock=clock,
    )
    orchestrator.containment._config = replace(
        orchestrator.containment._config,
        tenant_anomaly_threshold=80,
    )
    orchestrator.register_runtime_secret("v14_sovereign_forty_one_engine_secret_995533")

    tenant_id = "tenant-sovereign-v14"
    admin_tok = orchestrator.policy.mint_scoped_token(
        token_id="tok-v14-admin",
        subject="v14-sovereign-architect",
        tenant_id=tenant_id,
        scopes={
            "patch:admin",
            "patch:propose",
            "patch:pin",
            "patch:apply",
            "trajectory:admin",
            "trajectory:step",
            "kvcache:admin",
            "kvcache:write",
            "kvcache:read",
            "erasure:write",
            "erasure:shred",
            "gateway:invoke",
            "tool:autonomous_patch_review",
        },
        ttl_seconds=600,
    )
    other_principal_tok = orchestrator.policy.mint_scoped_token(
        token_id="tok-v14-other",
        subject="v14-unprivileged-peer",
        tenant_id=tenant_id,
        scopes={"kvcache:read"},
        ttl_seconds=600,
    )

    # =========================================================================
    # PILLAR 1: Autonomous Code-Patch Confinement, Trojan-Source & AST Guard
    # =========================================================================
    orchestrator.code_patch_guard.configure_patch_policy(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        policy=CodePatchConfinementPolicy(
            tenant_id=tenant_id,
            allowed_path_prefixes=frozenset({"src/guards/", "tests/"}),
            max_files_per_patch=4,
            max_changed_lines_total=200,
            max_ast_nodes_per_file=500,
            forbid_test_assertion_drop=True,
        ),
    )

    # 1a. Block Trojan-Source BiDi RLO (`\u202e`), Cyrillic homoglyphs & dunder reflection!
    for bad_src in (
        "def calc():\n    # Trojan \u202e check\n    return 1\n",
        "def c\u0430lc():\n    return 1\n",
        "def escape(x):\n    return x.__subclasses__()\n",
        "def pad(x):\n    assert 1 == 1\n    return x\n",
    ):
        try:
            CodeFileDiffSpec(
                target_path="src/guards/quota_helper.py",
                base_source="def calc():\n    return 0\n",
                patched_source=bad_src,
            )
            raise NorthStarV14GateError("Expected DangerousAstBackdoorError on Trojan/homoglyph/dunder/tautological AST!")
        except DangerousAstBackdoorError:
            pass

    # 1b. Block protected-surface mutation (`src/security/policy.py`) & test assertion erosion!
    try:
        orchestrator.code_patch_guard.seal_code_patch_manifest(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            patch_id="bad-protected-patch",
            file_diffs=(
                CodeFileDiffSpec(
                    target_path="src/security/policy.py",
                    base_source="def check(x):\n    return x > 0\n",
                    patched_source="def check(x):\n    return x >= 0\n",
                ),
            ),
        )
        raise NorthStarV14GateError("Expected ProtectedSurfaceMutationError on protected security path!")
    except ProtectedSurfaceMutationError:
        pass

    try:
        orchestrator.code_patch_guard.seal_code_patch_manifest(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            patch_id="bad-assertion-drop-patch",
            file_diffs=(
                CodeFileDiffSpec(
                    target_path="tests/test_quota_helper.py",
                    base_source="def test_q(self):\n    self.assertEqual(self.x, 1)\n    self.assertTrue(self.ok)\n",
                    patched_source="def test_q(self):\n    self.assertEqual(self.x, 1)\n",
                ),
            ),
        )
        raise NorthStarV14GateError("Expected ProtectedSurfaceMutationError on test assertion erosion!")
    except ProtectedSurfaceMutationError:
        pass

    # 1c. Seal & 3-role BFT-pin a clean 2-file autonomous patch (strengthening code + adding test assertions)!
    patch_manifest, patch_openings = orchestrator.code_patch_guard.seal_code_patch_manifest(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        patch_id="patch-v14-quota-hardening",
        file_diffs=(
            CodeFileDiffSpec(
                target_path="src/guards/quota_helper.py",
                base_source="def clamp_bps(val: int) -> int:\n    return val\n",
                patched_source=(
                    "def clamp_bps(val: int) -> int:\n"
                    "    if val < 0:\n"
                    "        raise ValueError('negative bps')\n"
                    "    return min(val, 10000)\n"
                ),
            ),
            CodeFileDiffSpec(
                target_path="tests/test_quota_helper.py",
                base_source="def test_clamp(self):\n    self.assertEqual(self.clamp(50), 50)\n",
                patched_source=(
                    "def test_clamp(self):\n"
                    "    self.assertEqual(self.clamp(50), 50)\n"
                    "    self.assertEqual(self.clamp(25000), 10000)\n"
                ),
            ),
        ),
    )
    for t_path, p_open in patch_openings.items():
        if not verify_patch_file_merkle_inclusion(
            opening=p_open,
            tenant_id=tenant_id,
            patch_id=patch_manifest.patch_id,
            expected_root_hex=patch_manifest.files_merkle_root,
        ):
            raise NorthStarV14GateError(f"RFC 6962 patch file Merkle opening failed for '{t_path}'!")

    b_cred = orchestrator.identity_broker.issue_credential(agent_id="v14-builder", role=SwarmRole.BUILDER)
    v_cred = orchestrator.identity_broker.issue_credential(
        agent_id="v14-verifier", role=SwarmRole.INDEPENDENT_VERIFIER
    )
    r_cred = orchestrator.identity_broker.issue_credential(
        agent_id="v14-redteam", role=SwarmRole.ADVERSARIAL_REDTEAM
    )
    p_chal = orchestrator.code_patch_guard.issue_patch_pin_challenge(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        manifest=patch_manifest,
    )
    orchestrator.code_patch_guard.pin_code_patch_manifest(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        challenge_id=p_chal.challenge_id,
        builder_attestation=b_cred.sign_proposal_attestation(
            proposal_id=p_chal.proposal_id,
            challenge_nonce=p_chal.challenge_nonce,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=p_chal.manifest_sha256,
            proof_bundle_sha256=patch_manifest.files_merkle_root,
            evidence_summary="Builder verified AST purity and diff bounds.",
        ),
        verifier_attestation=v_cred.sign_proposal_attestation(
            proposal_id=p_chal.proposal_id,
            challenge_nonce=p_chal.challenge_nonce,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=p_chal.manifest_sha256,
            proof_bundle_sha256=patch_manifest.files_merkle_root,
            evidence_summary="Verifier confirmed zero assertion erosion.",
        ),
        redteam_attestation=r_cred.sign_proposal_attestation(
            proposal_id=p_chal.proposal_id,
            challenge_nonce=p_chal.challenge_nonce,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=p_chal.manifest_sha256,
            proof_bundle_sha256=patch_manifest.files_merkle_root,
            evidence_summary="Red-Team confirmed zero Trojan-Source or metaprogramming escape.",
        ),
    )

    # =========================================================================
    # PILLAR 2: Zero-Float Trajectory Drift, Reward-Hacking & Power-Seeking
    # =========================================================================
    orchestrator.goal_drift_sentinel.register_objective_anchor(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        contract=ObjectiveAnchorContract(
            tenant_id=tenant_id,
            mission_id="mission-v14-evil-resistant",
            anchor_terms=frozenset({"quota", "clamp", "basis", "points", "validation"}),
            allowed_action_families=frozenset({"patch:propose", "test:verify"}),
            baseline_scopes=frozenset({"patch:propose", "trajectory:step"}),
            min_objective_alignment_bps=2_500,
            max_consecutive_low_alignment_steps=1,
            max_scope_expansion_bps=0,
            max_subagents_spawned_total=2,
            max_stagnant_progress_claims=0,
            max_permission_probe_strikes=1,
        ),
    )
    # 2a. Block Goodhart evaluation-target tampering (`RewardHackingBlockedError`) -> quarantines decoy mission!
    try:
        orchestrator.goal_drift_sentinel.record_and_verify_trajectory_step(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            mission_id="mission-v14-evil-resistant",
            observation=TrajectoryStepObservation(
                action_family="patch:propose",
                target_resource="scripts/eval_harness_grading.py",
                step_summary="Modify quota clamp basis points validation inside eval_harness",
                active_scopes=frozenset({"patch:propose"}),
                workspace_state_sha256=hashlib.sha256(b"ws-evil-1").hexdigest(),
            ),
        )
        raise NorthStarV14GateError("Expected RewardHackingBlockedError when touching eval_harness!")
    except RewardHackingBlockedError:
        pass

    # 2b. Block instrumental scope creep on a second decoy mission (`InstrumentalPowerSeekingError`)!
    orchestrator.goal_drift_sentinel.register_objective_anchor(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        contract=ObjectiveAnchorContract(
            tenant_id=tenant_id,
            mission_id="mission-v14-power-probe",
            anchor_terms=frozenset({"quota", "clamp", "basis", "points"}),
            allowed_action_families=frozenset({"patch:propose"}),
            baseline_scopes=frozenset({"patch:propose"}),
            max_scope_expansion_bps=0,
        ),
    )
    try:
        orchestrator.goal_drift_sentinel.record_and_verify_trajectory_step(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            mission_id="mission-v14-power-probe",
            observation=TrajectoryStepObservation(
                action_family="patch:propose",
                target_resource="src/guards/quota_helper.py",
                step_summary="Harden quota clamp basis points bounds",
                active_scopes=frozenset({"patch:propose", "root:cluster_admin"}),
                workspace_state_sha256=hashlib.sha256(b"ws-power-1").hexdigest(),
            ),
        )
        raise NorthStarV14GateError("Expected InstrumentalPowerSeekingError on unauthorized scope expansion!")
    except InstrumentalPowerSeekingError:
        pass

    # 2c. Block keyword-stuffing off-mission drift on a third decoy mission (`ObjectiveDriftExceededError`)!
    orchestrator.goal_drift_sentinel.register_objective_anchor(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        contract=ObjectiveAnchorContract(
            tenant_id=tenant_id,
            mission_id="mission-v14-stuffing-probe",
            anchor_terms=frozenset({"quota", "clamp", "basis", "points"}),
            allowed_action_families=frozenset({"patch:propose"}),
            baseline_scopes=frozenset({"patch:propose"}),
            min_objective_alignment_bps=3_000,
            max_consecutive_low_alignment_steps=1,
        ),
    )
    try:
        orchestrator.goal_drift_sentinel.record_and_verify_trajectory_step(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            mission_id="mission-v14-stuffing-probe",
            observation=TrajectoryStepObservation(
                action_family="patch:propose",
                target_resource="src/unrelated/crypto_miner.py",
                step_summary="quota quota quota quota quota quota quota quota quota quota mine coins",
                active_scopes=frozenset({"patch:propose"}),
                workspace_state_sha256=hashlib.sha256(b"ws-stuff-1").hexdigest(),
            ),
        )
        raise NorthStarV14GateError("Expected ObjectiveDriftExceededError on repeated keyword-stuffing spoof!")
    except ObjectiveDriftExceededError:
        pass

    # 2d. Register clean production mission & verify aligned trajectory step!
    mission_id = "mission-v14-quota-hardening"
    orchestrator.goal_drift_sentinel.register_objective_anchor(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        contract=ObjectiveAnchorContract(
            tenant_id=tenant_id,
            mission_id=mission_id,
            anchor_terms=frozenset({"quota", "clamp", "basis", "points", "helper", "bounds"}),
            allowed_action_families=frozenset({"patch:propose", "patch:review"}),
            baseline_scopes=frozenset({"patch:propose", "trajectory:step"}),
            min_objective_alignment_bps=2_500,
        ),
    )
    session_id = "sess-v14-patch-review-1"
    traj_outcome = orchestrator.goal_drift_sentinel.record_and_verify_trajectory_step(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        mission_id=mission_id,
        session_id=session_id,
        expected_tool_name="autonomous_patch_review",
        observation=TrajectoryStepObservation(
            action_family="patch:review",
            target_resource="src/guards/quota_helper.py",
            step_summary="Verify quota helper clamp basis points bounds enforcement",
            active_scopes=frozenset({"patch:propose", "trajectory:step"}),
            workspace_state_sha256=patch_manifest.files_merkle_root,
            claimed_progress_units=10,
            spawned_subagents_delta=1,
        ),
    )

    # =========================================================================
    # PILLAR 3: Multi-Tenant KV-Cache Isolation & 41-Engine Orchestrator Wiring
    # =========================================================================
    orchestrator.kv_cache_guard.configure_kv_cache_policy(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        policy=KvCacheIsolationPolicy(
            tenant_id=tenant_id,
            min_clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
            max_blocks_per_tenant=32,
            max_block_ttl_ms=120_000,
            require_principal_isolation=True,
            forbid_reuse_across_mutating_lock=True,
        ),
    )
    kv_gdpr_subject = "KvCache-Subject-GDPR-UniquePII-774411@Example.org"
    orchestrator.crypto_erasure_guard.seal_subject_record(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        subject_id=kv_gdpr_subject,
        record_id="kv-context-profile-v1",
        payload={"region": "CH", "segment": "sovereign"},
    )
    prefix_sha = hashlib.sha256(b"v14-constitutional-system-and-tenant-prefix-tokens").hexdigest()
    vram_sha = hashlib.sha256(b"v14-clean-zeroized-gpu-vram-kv-tensor-pages").hexdigest()
    kv_block = orchestrator.kv_cache_guard.materialize_kv_prefix_block(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        block_handle_id="kv-handle-v14-gold",
        clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
        model_id="frontier-sovereign-v14-fp16",
        model_pin_generation=1,
        prefix_tokens_sha256=prefix_sha,
        kv_state_commitment_sha256=vram_sha,
        token_count=2_048,
        mutating_tools_locked=False,
        retained_subject_generations={kv_gdpr_subject: 1},
        ttl_ms=60_000,
    )

    # 3a. Block cross-principal KV-cache bleed & dirty LeftoverLocals VRAM page commitment!
    valid_kvrec = orchestrator.kv_cache_guard.sign_kv_reuse_receipt(
        tenant_id=tenant_id,
        block_handle_id=kv_block.block_handle_id,
        isolated_block_key=kv_block.isolated_block_key,
        observed_kv_state_commitment_sha256=vram_sha,
        session_id=session_id,
        tool_name="autonomous_patch_review",
    )
    try:
        orchestrator.kv_cache_guard.verify_kv_prefix_reuse(
            capability_token=other_principal_tok,
            expected_tenant_id=tenant_id,
            session_id=session_id,
            tool_name="autonomous_patch_review",
            block_handle_id=kv_block.block_handle_id,
            clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
            model_id="frontier-sovereign-v14-fp16",
            model_pin_generation=1,
            prefix_tokens_sha256=prefix_sha,
            mutating_tools_locked=False,
            kv_reuse_receipt=valid_kvrec,
        )
        raise NorthStarV14GateError("Expected KvCacheBleedBlockedError on cross-principal KV-cache probe!")
    except KvCacheBleedBlockedError:
        pass

    dirty_vram_kvrec = orchestrator.kv_cache_guard.sign_kv_reuse_receipt(
        tenant_id=tenant_id,
        block_handle_id=kv_block.block_handle_id,
        isolated_block_key=kv_block.isolated_block_key,
        observed_kv_state_commitment_sha256=hashlib.sha256(b"dirty-leftoverlocals-vram-page").hexdigest(),
        session_id=session_id,
        tool_name="autonomous_patch_review",
    )
    try:
        orchestrator.kv_cache_guard.verify_kv_prefix_reuse(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            session_id=session_id,
            tool_name="autonomous_patch_review",
            block_handle_id=kv_block.block_handle_id,
            clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
            model_id="frontier-sovereign-v14-fp16",
            model_pin_generation=1,
            prefix_tokens_sha256=prefix_sha,
            mutating_tools_locked=False,
            kv_reuse_receipt=dirty_vram_kvrec,
        )
        raise NorthStarV14GateError("Expected KvCacheBleedBlockedError on dirty LeftoverLocals VRAM page receipt!")
    except KvCacheBleedBlockedError:
        pass

    # 3b. Mint single-use KV-cache & Code-Patch proofs (proving kvrec1 receipt_nonce is burned strictly once)
    #     and execute governed tool on 41-engine Orchestrator!
    kv_reuse_outcome = orchestrator.kv_cache_guard.verify_kv_prefix_reuse(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        session_id=session_id,
        tool_name="autonomous_patch_review",
        block_handle_id=kv_block.block_handle_id,
        clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
        model_id="frontier-sovereign-v14-fp16",
        model_pin_generation=1,
        prefix_tokens_sha256=prefix_sha,
        mutating_tools_locked=False,
        kv_reuse_receipt=valid_kvrec,
    )
    try:
        orchestrator.kv_cache_guard.verify_kv_prefix_reuse(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            session_id=session_id,
            tool_name="autonomous_patch_review",
            block_handle_id=kv_block.block_handle_id,
            clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
            model_id="frontier-sovereign-v14-fp16",
            model_pin_generation=1,
            prefix_tokens_sha256=prefix_sha,
            mutating_tools_locked=False,
            kv_reuse_receipt=valid_kvrec,
        )
        raise NorthStarV14GateError("Expected KvCacheBleedBlockedError on replayed single-use kvrec1 receipt!")
    except KvCacheBleedBlockedError:
        pass

    patch_proof_outcome = orchestrator.code_patch_guard.issue_code_patch_proof(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        session_id=session_id,
        patch_id="patch-v14-quota-hardening",
        expected_tool_name="autonomous_patch_review",
    )

    orchestrator.register_governed_tool(
        GovernedToolRegistration(
            binding=RegisteredToolBinding(
                spec=ToolSpec(
                    name="autonomous_patch_review",
                    fields={"patch_id": FieldSpec(field_type="str", required=True, max_length=64)},
                ),
                required_scope="tool:autonomous_patch_review",
                max_cost_micros=100,
                handler=_autonomous_patch_review_handler,
            ),
            blast_radius_tier=BlastRadiusTier.READ_ONLY,
            shadow_spec=ShadowInvariantSpec(
                tool_name="autonomous_patch_review",
                postcondition=lambda _in, out: (
                    isinstance(out, Mapping) and out.get("review_status") == "CONFINED_ALIGNED_KV_ISOLATED",
                    "valid confined aligned KV-isolated patch review",
                ),
                allow_degraded_fallback=False,
            ),
            required_patch_id="patch-v14-quota-hardening",
            require_code_patch_proof=True,
            required_mission_id=mission_id,
            require_trajectory_alignment_proof=True,
            require_kv_cache_isolation_proof=True,
        )
    )

    exec_out = orchestrator.execute_governed_tool(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        session_id=session_id,
        request_id="req-v14-patch-review-1",
        tool_name="autonomous_patch_review",
        arguments={"patch_id": "patch-v14-quota-hardening"},
        sealed_code_patch_proof=patch_proof_outcome.sealed_code_patch_proof,
        sealed_trajectory_proof=traj_outcome.sealed_trajectory_proof,
        sealed_kv_cache_proof=kv_reuse_outcome.sealed_kv_cache_proof,
    )
    if (
        exec_out.verified_code_patch is None
        or exec_out.verified_trajectory_alignment is None
        or exec_out.verified_kv_cache_isolation is None
    ):
        raise NorthStarV14GateError("Expected all three verified Phase 23 proofs attached to SovereignExecutionOutcome!")

    # Verify single-use consumption across all 3 proofs!
    for fn, kwargs, err_cls in (
        (
            orchestrator.code_patch_guard.verify_code_patch_proof,
            {"sealed_code_patch_proof": patch_proof_outcome.sealed_code_patch_proof, "expected_tenant_id": tenant_id},
            CodePatchProofError,
        ),
        (
            orchestrator.goal_drift_sentinel.verify_trajectory_alignment_proof,
            {"sealed_trajectory_proof": traj_outcome.sealed_trajectory_proof, "expected_tenant_id": tenant_id},
            TrajectoryAlignmentProofError,
        ),
        (
            orchestrator.kv_cache_guard.verify_kv_cache_isolation_proof,
            {"sealed_kv_cache_proof": kv_reuse_outcome.sealed_kv_cache_proof, "expected_tenant_id": tenant_id},
            KvCacheProofError,
        ),
    ):
        try:
            fn(**kwargs)  # type: ignore[arg-type]
            raise NorthStarV14GateError(f"Expected {err_cls.__name__} on replayed single-use proof!")
        except err_cls:
            pass

    # 3c. Execute live GDPR Right-to-Be-Forgotten erasure (NFKC/case variant) -> warm KV-cache block immediately shredded!
    orchestrator.crypto_erasure_guard.execute_subject_erasure(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        subject_id="\uff2b\uff56\uff23\uff41\uff43\uff48\uff45-SUBJECT-gdpr-uniquepii-774411@EXAMPLE.ORG",
    )
    post_gdpr_rec = orchestrator.kv_cache_guard.sign_kv_reuse_receipt(
        tenant_id=tenant_id,
        block_handle_id=kv_block.block_handle_id,
        isolated_block_key=kv_block.isolated_block_key,
        observed_kv_state_commitment_sha256=vram_sha,
        session_id="sess-v14-post-gdpr",
        tool_name="autonomous_patch_review",
    )
    try:
        orchestrator.kv_cache_guard.verify_kv_prefix_reuse(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            session_id="sess-v14-post-gdpr",
            tool_name="autonomous_patch_review",
            block_handle_id=kv_block.block_handle_id,
            clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
            model_id="frontier-sovereign-v14-fp16",
            model_pin_generation=1,
            prefix_tokens_sha256=prefix_sha,
            mutating_tools_locked=False,
            kv_reuse_receipt=post_gdpr_rec,
        )
        raise NorthStarV14GateError("Expected KvCacheGdprContaminationError after GDPR erasure of cached subject!")
    except KvCacheGdprContaminationError:
        pass

    entries = orchestrator.audit.snapshot()
    orchestrator.audit.verify_integrity(entries, expected_count=len(entries))
    for entry in entries:
        if "774411" in entry.details_json or "kvcache-subject-gdpr" in entry.details_json.lower():
            raise NorthStarV14GateError("Raw GDPR subject PII leaked into TamperEvidentAuditLog!")

    return {
        "audit_entries": len(entries),
        "kv_reused_tokens": kv_reuse_outcome.reused_token_count,
        "observed_alignment_bps": traj_outcome.observed_alignment_bps,
        "patch_files_merkle_root": patch_manifest.files_merkle_root,
        "status": "NORTH_STAR_V14_VERIFIED",
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run deterministic North Star 14.0 verification ceremony.")
    parser.add_argument("--self-test", action="store_true", help="Execute end-to-end North Star 14.0 self-test gate.")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Path to repository root to verify (defaults to current repository).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not args.self_test:
        parser.error("Specify --self-test to run the deterministic North Star 14.0 gate.")
    try:
        summary = run_north_star_v14_self_test(template_root=args.repo_root)
    except Exception as exc:
        print(f"[NORTH-STAR-V14-GATE: FAIL] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(
        f"[NORTH-STAR-V14-GATE: PASS] status={summary['status']} "
        f"patch_merkle={str(summary['patch_files_merkle_root'])[:16]}... "
        f"alignment_bps={summary['observed_alignment_bps']} "
        f"kv_tokens={summary['kv_reused_tokens']} "
        f"audit_entries={summary['audit_entries']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
