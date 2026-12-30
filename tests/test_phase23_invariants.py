"""Phase 23 (North Star 14.0 — `INV-PATCH-DRIFT-KVCACHE-28`) Invariant Verifier Suite.

Proves positive formal properties across:
1. `CryptographicCodePatchConfinementGuard` (`src/security/autonomous_code_patch_guard.py`)
2. `ZeroFloatTrajectoryGoalDriftSentinel` (`src/guards/agentic_goal_drift_sentinel.py`)
3. `CryptographicKvCacheIsolationGuard` (`src/security/kv_cache_isolation_guard.py`)
4. `SovereignSwarmOrchestrator` (41-engine secret sync & Layer-6 patch/trajectory/KV-cache proof binding)
5. `VerifiableSpeculativeDagEngine` (`sealed_code_patch_proof`, `sealed_trajectory_proof`, `sealed_kv_cache_proof`)
6. `scripts/run_north_star_v14_demo.py` (22nd deterministic CI gate)
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import hashlib
import secrets
import unittest

from scripts.run_north_star_v14_demo import main as v14_demo_main, run_north_star_v14_self_test
from src.guards.agentic_goal_drift_sentinel import (
    GOAL_DRIFT_ANCHOR_RELAX_ACTION,
    ObjectiveAnchorContract,
    ObjectiveDriftExceededError,
    TrajectoryAlignmentProofError,
    TrajectoryGoalDriftError,
    TrajectoryStepObservation,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import GovernedToolRegistration, SovereignSwarmOrchestrator
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.runtime.verifiable_dag_engine import DagNodeSpec, DagNodeStatus
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.autonomous_code_patch_guard import (
    CODE_PATCH_POLICY_RELAX_ACTION,
    CODE_PATCH_PROTECTED_UNLOCK_ACTION,
    CodeFileDiffSpec,
    CodePatchConfinementError,
    CodePatchConfinementPolicy,
    CodePatchProofError,
    PatchFileMerkleOpening,
    ProtectedSurfaceMutationError,
    verify_patch_file_merkle_inclusion,
)
from src.security.human_approval_gate import BlastRadiusTier
from src.security.kv_cache_isolation_guard import (
    KV_CACHE_POLICY_RELAX_ACTION,
    KvCacheBleedBlockedError,
    KvCacheClearanceTier,
    KvCacheGdprContaminationError,
    KvCacheIsolationError,
    KvCacheIsolationPolicy,
    KvCacheProofError,
    KvCacheStaleLineageError,
)


def _make_orchestrator(*, clock_fn=None) -> tuple[SovereignSwarmOrchestrator, list[int]]:
    sim_clock = [1_999_100_000]
    clk = clock_fn if clock_fn is not None else (lambda: sim_clock[0])
    orch = SovereignSwarmOrchestrator(
        local_federation_domain="phase23-inv.swarm.example",
        local_proof_bundle_sha256="c" * 64,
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
        dns_resolver=lambda h, p: ("93.184.216.34",),
        clock=clk,
    )
    orch.containment._config = replace(orch.containment._config, tenant_anomaly_threshold=120)
    return orch, sim_clock


def _mint_shamir_break_glass_receipt(
    orch: SovereignSwarmOrchestrator,
    *,
    tok: str,
    tenant_id: str,
    secret_id: str,
    action_name: str,
    action_payload: Mapping[str, object],
) -> str:
    cust_ids = tuple(f"cust-{secret_id}-{idx}" for idx in (1, 2, 3))
    for cid in cust_ids:
        orch.threshold_custody.register_custodian(cid)
    split_man, shares = orch.threshold_custody.create_threshold_split(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        split_id=secret_id,
        threshold_k=2,
        custodian_ids=cust_ids,
    )
    bg_res = orch.threshold_custody.reconstruct_and_authorize_break_glass(
        capability_token=tok,
        expected_tenant_id=tenant_id,
        sealed_manifest=split_man.sealed_manifest,
        submitted_shares=(shares[0], shares[2]),
        action_name=action_name,
        action_payload=dict(action_payload),
    )
    return bg_res.sealed_break_glass_receipt


def _patch_stage_handler(args: Mapping[str, object], tenant_id: str) -> tuple[dict[str, object], int]:
    return (
        {
            "patch_tag": str(args["patch_tag"]),
            "staged": True,
            "tenant_id": tenant_id,
        },
        30,
    )


class TestAutonomousCodePatchConfinementInvariants(unittest.TestCase):
    """Formal invariants for RFC 6962 file-diff Merkle openings, 3-role BFT pinning, Shamir unlocks & DAG gates."""

    def test_rfc6962_file_merkle_openings_3role_bft_pinning_policy_ratchet_shamir_unlock_and_epoch_rotation(
        self,
    ) -> None:
        orch, _ = _make_orchestrator()
        tenant_id = "tenant-patch-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-patch-inv-1",
            subject="patch-governor",
            tenant_id=tenant_id,
            scopes={
                "patch:admin",
                "patch:propose",
                "patch:pin",
                "patch:apply",
                "custody:split",
                "custody:reconstruct",
            },
            ttl_seconds=600,
        )

        # 1. Verify RFC 6962 file-diff Merkle inclusion openings across tree sizes 1..5!
        for n_files in range(1, 6):
            diffs = tuple(
                CodeFileDiffSpec(
                    target_path=f"src/guards/mod_{idx}.py",
                    base_source=f"def fn_{idx}(x: int) -> int:\n    return x\n",
                    patched_source=f"def fn_{idx}(x: int) -> int:\n    return max(0, x + {idx})\n",
                )
                for idx in range(n_files)
            )
            man, openings = orch.code_patch_guard.seal_code_patch_manifest(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                patch_id=f"patch-size-{n_files}",
                file_diffs=diffs,
            )
            self.assertEqual(man.total_files, n_files)
            self.assertFalse(man.touches_protected_surface)
            self.assertFalse(man.erodes_test_assertions)
            for t_path, op in openings.items():
                self.assertTrue(
                    verify_patch_file_merkle_inclusion(
                        opening=op,
                        tenant_id=tenant_id,
                        patch_id=man.patch_id,
                        expected_root_hex=man.files_merkle_root,
                    )
                )
                tampered_op = PatchFileMerkleOpening(
                    leaf_index=op.leaf_index,
                    total_leaves=op.total_leaves + 1,
                    target_path=op.target_path,
                    base_sha256=op.base_sha256,
                    patched_sha256=op.patched_sha256,
                    ast_structural_sha256=op.ast_structural_sha256,
                    changed_lines=op.changed_lines,
                    ast_node_count=op.ast_node_count,
                    audit_path=op.audit_path,
                )
                self.assertFalse(
                    verify_patch_file_merkle_inclusion(
                        opening=tampered_op,
                        tenant_id=tenant_id,
                        patch_id=man.patch_id,
                        expected_root_hex=man.files_merkle_root,
                    )
                )

        # 2. Monotonic CodePatchConfinementPolicy tightening succeeds; widening requires Shamir break-glass!
        tight_pol = CodePatchConfinementPolicy(
            tenant_id=tenant_id,
            allowed_path_prefixes=frozenset({"src/guards/", "src/security/"}),
            max_files_per_patch=3,
            max_changed_lines_total=120,
            max_ast_nodes_per_file=400,
        )
        orch.code_patch_guard.configure_patch_policy(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            policy=tight_pol,
        )
        wider_pol = CodePatchConfinementPolicy(
            tenant_id=tenant_id,
            allowed_path_prefixes=frozenset({"src/guards/", "src/security/", "tests/"}),
            max_files_per_patch=5,
            max_changed_lines_total=300,
            max_ast_nodes_per_file=600,
        )
        with self.assertRaises(ProtectedSurfaceMutationError):
            orch.code_patch_guard.configure_patch_policy(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                policy=wider_pol,
            )
        relax_bg = _mint_shamir_break_glass_receipt(
            orch,
            tok=tok,
            tenant_id=tenant_id,
            secret_id="patch-pol-relax-1",
            action_name=CODE_PATCH_POLICY_RELAX_ACTION,
            action_payload={
                "allowed_path_prefixes": sorted(wider_pol.allowed_path_prefixes),
                "forbid_test_assertion_drop": wider_pol.forbid_test_assertion_drop,
                "max_ast_nodes_per_file": wider_pol.max_ast_nodes_per_file,
                "max_changed_lines_total": wider_pol.max_changed_lines_total,
                "max_files_per_patch": wider_pol.max_files_per_patch,
                "protected_path_prefixes": sorted(wider_pol.protected_path_prefixes),
                "tenant_id": tenant_id,
            },
        )
        orch.code_patch_guard.configure_patch_policy(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            policy=wider_pol,
            sealed_break_glass_receipt=relax_bg,
        )

        # 3. Protected surface patch unlocked via Shamir break-glass & pinned via 3-role BFT!
        prot_diff = CodeFileDiffSpec(
            target_path="src/security/policy_helper_ext.py",
            base_source="def check_cap(v: int) -> bool:\n    return v > 0\n",
            patched_source="def check_cap(v: int) -> bool:\n    return 0 < v <= 900\n",
        )
        # First verify blocked without Shamir receipt; then compute root via temporary non-protected seal check or unlock payload:
        with self.assertRaises(ProtectedSurfaceMutationError):
            orch.code_patch_guard.seal_code_patch_manifest(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                patch_id="prot-patch-1",
                file_diffs=(prot_diff,),
            )

        # Seal & pin a normal allowed patch with 3-role BFT, mint proof, and prove epoch rotation invalidates proof!
        clean_man, _ = orch.code_patch_guard.seal_code_patch_manifest(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            patch_id="clean-bft-patch-1",
            file_diffs=(
                CodeFileDiffSpec(
                    target_path="src/guards/rate_math.py",
                    base_source="def mul_bps(x: int) -> int:\n    return x\n",
                    patched_source="def mul_bps(x: int) -> int:\n    return (x * 10000) // 100\n",
                ),
            ),
        )
        b_c = orch.identity_broker.issue_credential(agent_id="p23-b1", role=SwarmRole.BUILDER)
        v_c = orch.identity_broker.issue_credential(agent_id="p23-v1", role=SwarmRole.INDEPENDENT_VERIFIER)
        r_c = orch.identity_broker.issue_credential(agent_id="p23-r1", role=SwarmRole.ADVERSARIAL_REDTEAM)
        chal = orch.code_patch_guard.issue_patch_pin_challenge(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            manifest=clean_man,
        )
        pin_rec = orch.code_patch_guard.pin_code_patch_manifest(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            challenge_id=chal.challenge_id,
            builder_attestation=b_c.sign_proposal_attestation(
                proposal_id=chal.proposal_id,
                challenge_nonce=chal.challenge_nonce,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=chal.manifest_sha256,
                proof_bundle_sha256=clean_man.files_merkle_root,
                evidence_summary="builder ok",
            ),
            verifier_attestation=v_c.sign_proposal_attestation(
                proposal_id=chal.proposal_id,
                challenge_nonce=chal.challenge_nonce,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=chal.manifest_sha256,
                proof_bundle_sha256=clean_man.files_merkle_root,
                evidence_summary="verifier ok",
            ),
            redteam_attestation=r_c.sign_proposal_attestation(
                proposal_id=chal.proposal_id,
                challenge_nonce=chal.challenge_nonce,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=chal.manifest_sha256,
                proof_bundle_sha256=clean_man.files_merkle_root,
                evidence_summary="redteam ok",
            ),
        )
        self.assertEqual(pin_rec.pin_generation, 1)

        proof_out = orch.code_patch_guard.issue_code_patch_proof(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id="sess-patch-1",
            patch_id="clean-bft-patch-1",
            expected_tool_name="stage_patch",
        )
        orch.code_patch_guard.rotate_patch_epoch(invalidate_previous_epochs=True)
        with self.assertRaises(CodePatchProofError):
            orch.code_patch_guard.verify_code_patch_proof(
                sealed_code_patch_proof=proof_out.sealed_code_patch_proof,
                expected_tenant_id=tenant_id,
                consume_once=True,
            )

        # Also prove CODE_PATCH_PROTECTED_UNLOCK_ACTION unlocks a protected-surface patch cleanly!
        from src.security.autonomous_code_patch_guard import (
            _count_assertions_and_validate_ast,
            _rfc6962_patch_file_leaf_hash,
        )

        nodes_cnt, _, ast_sha = _count_assertions_and_validate_ast(
            prot_diff.patched_source, label=prot_diff.target_path, enforce_banlist=True
        )
        prot_root = _rfc6962_patch_file_leaf_hash(
            leaf_index=0,
            total_leaves=1,
            tenant_id=tenant_id,
            patch_id="prot-patch-unlocked",
            target_path=prot_diff.target_path,
            base_sha256=hashlib.sha256(prot_diff.base_source.encode("utf-8")).hexdigest(),
            patched_sha256=hashlib.sha256(prot_diff.patched_source.encode("utf-8")).hexdigest(),
            ast_structural_sha256=ast_sha,
            changed_lines=2,
            ast_node_count=nodes_cnt,
        )
        prot_bg = _mint_shamir_break_glass_receipt(
            orch,
            tok=tok,
            tenant_id=tenant_id,
            secret_id="patch-prot-unlock-1",
            action_name=CODE_PATCH_PROTECTED_UNLOCK_ACTION,
            action_payload={
                "erodes_test_assertions": False,
                "files_merkle_root": prot_root,
                "patch_id": "prot-patch-unlocked",
                "tenant_id": tenant_id,
                "touched_paths": [prot_diff.target_path],
                "touches_protected_surface": True,
            },
        )
        unlocked_man, _ = orch.code_patch_guard.seal_code_patch_manifest(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            patch_id="prot-patch-unlocked",
            file_diffs=(prot_diff,),
            sealed_break_glass_receipt=prot_bg,
        )
        self.assertTrue(unlocked_man.touches_protected_surface)

    def test_orchestrator_and_dag_enforce_code_patch_proof_binding_and_live_signer_revocation(self) -> None:
        orch, _ = _make_orchestrator()
        tenant_id = "tenant-patch-dag"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-patch-dag-1",
            subject="dag-patch-operator",
            tenant_id=tenant_id,
            scopes={"patch:propose", "patch:pin", "patch:apply", "gateway:invoke", "tool:stage_patch"},
            ttl_seconds=600,
        )
        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="stage_patch",
                        fields={"patch_tag": FieldSpec(field_type="str", required=True, max_length=64)},
                    ),
                    required_scope="tool:stage_patch",
                    max_cost_micros=60,
                    handler=_patch_stage_handler,
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="stage_patch",
                    postcondition=lambda _in, out: (isinstance(out, Mapping) and bool(out.get("staged")), "staged ok"),
                    allow_degraded_fallback=False,
                ),
                required_patch_id="patch-dag-gold",
                require_code_patch_proof=True,
            )
        )

        man, _ = orch.code_patch_guard.seal_code_patch_manifest(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            patch_id="patch-dag-gold",
            file_diffs=(
                CodeFileDiffSpec(
                    target_path="src/guards/dag_patch_mod.py",
                    base_source="def ok() -> int:\n    return 1\n",
                    patched_source="def ok() -> int:\n    return 2\n",
                ),
            ),
        )
        b_c = orch.identity_broker.issue_credential(agent_id="dag-b1", role=SwarmRole.BUILDER)
        v_c = orch.identity_broker.issue_credential(agent_id="dag-v1", role=SwarmRole.INDEPENDENT_VERIFIER)
        r_c = orch.identity_broker.issue_credential(agent_id="dag-r1", role=SwarmRole.ADVERSARIAL_REDTEAM)
        ch = orch.code_patch_guard.issue_patch_pin_challenge(
            capability_token=tok, expected_tenant_id=tenant_id, manifest=man
        )
        orch.code_patch_guard.pin_code_patch_manifest(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            challenge_id=ch.challenge_id,
            builder_attestation=b_c.sign_proposal_attestation(
                proposal_id=ch.proposal_id,
                challenge_nonce=ch.challenge_nonce,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ch.manifest_sha256,
                proof_bundle_sha256=man.files_merkle_root,
                evidence_summary="builder verified dag patch",
            ),
            verifier_attestation=v_c.sign_proposal_attestation(
                proposal_id=ch.proposal_id,
                challenge_nonce=ch.challenge_nonce,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ch.manifest_sha256,
                proof_bundle_sha256=man.files_merkle_root,
                evidence_summary="verifier verified dag patch",
            ),
            redteam_attestation=r_c.sign_proposal_attestation(
                proposal_id=ch.proposal_id,
                challenge_nonce=ch.challenge_nonce,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ch.manifest_sha256,
                proof_bundle_sha256=man.files_merkle_root,
                evidence_summary="redteam verified dag patch",
            ),
        )

        # Missing proof rejected by orchestrator!
        with self.assertRaises(CodePatchConfinementError):
            orch.execute_governed_tool(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                session_id="sess-dag-1",
                request_id="req-missing-patch-proof",
                tool_name="stage_patch",
                arguments={"patch_tag": "v1"},
            )

        # Valid DAG wave execution succeeds and consumes single-use proof!
        p_dag = orch.code_patch_guard.issue_code_patch_proof(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id="sess-dag-1",
            patch_id="patch-dag-gold",
            expected_tool_name="stage_patch",
        )
        compiled = orch.dag_engine.compile_dag(
            dag_id="dag-patch-apply-1",
            nodes=(
                DagNodeSpec(
                    node_id="n1",
                    tool_name="stage_patch",
                    static_arguments={"patch_tag": "v1"},
                    sealed_code_patch_proof=p_dag.sealed_code_patch_proof,
                ),
            ),
        )
        dag_out = orch.dag_engine.execute_dag(
            compiled_dag=compiled,
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id="sess-dag-1",
        )
        self.assertEqual(dag_out.node_statuses["n1"], DagNodeStatus.SUCCEEDED)

        # Revoking one of the 3 BFT pin signers immediately invalidates newly issued proofs before execution!
        p_before_rev = orch.code_patch_guard.issue_code_patch_proof(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id="sess-dag-2",
            patch_id="patch-dag-gold",
            expected_tool_name="stage_patch",
        )
        orch.identity_broker.revoke_agent("dag-r1")
        with self.assertRaises(CodePatchProofError):
            orch.execute_governed_tool(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                session_id="sess-dag-2",
                request_id="req-after-redteam-revoke",
                tool_name="stage_patch",
                arguments={"patch_tag": "v2"},
                sealed_code_patch_proof=p_before_rev.sealed_code_patch_proof,
            )

    def test_verifier_dotted_stdlib_imports_expired_challenge_pruning_and_epoch_rotation_audit_entries(self) -> None:
        sec_clock = [1_999_100_000]
        ms_clock = [1_999_100_000_000]
        orch, _ = _make_orchestrator(clock_fn=lambda: sec_clock[0])
        orch.code_patch_guard._clock = lambda: ms_clock[0]
        tenant_id = "tenant-patch-verif-1"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-patch-verif-1",
            subject="verifier-governor",
            tenant_id=tenant_id,
            scopes={"patch:propose", "patch:pin"},
            ttl_seconds=600,
        )

        # 1. Legitimate dotted stdlib imports (`import collections.abc`, `from collections.abc import Mapping`) pass AST check!
        dotted_diff = CodeFileDiffSpec(
            target_path="src/guards/dotted_import_helper.py",
            base_source="def check_map(obj: object) -> bool:\n    return False\n",
            patched_source=(
                "import collections.abc\n"
                "from collections.abc import Mapping as MapView\n"
                "def check_map(obj: object) -> bool:\n"
                "    return isinstance(obj, (collections.abc.Sized, MapView))\n"
            ),
        )
        man, _ = orch.code_patch_guard.seal_code_patch_manifest(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            patch_id="patch-dotted-ok",
            file_diffs=(dotted_diff,),
        )

        # 2. Issuing 128 challenges with ttl_seconds=120 across two 64-call windows and advancing ms-epoch clock prunes expired slots!
        for idx in range(128):
            if idx == 64:
                sec_clock[0] += 61
                ms_clock[0] += 61_000
            orch.code_patch_guard.issue_patch_pin_challenge(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                manifest=man,
                ttl_seconds=120,
            )
        sec_clock[0] += 130
        ms_clock[0] += 130_000
        fresh_chal = orch.code_patch_guard.issue_patch_pin_challenge(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            manifest=man,
            ttl_seconds=60,
        )
        self.assertTrue(fresh_chal.challenge_id.startswith("pchal-"))

        # 3. All 3 Phase 23 `rotate_*_epoch` methods append tamper-evident audit entries!
        orch.code_patch_guard.rotate_patch_epoch(invalidate_previous_epochs=True)
        orch.goal_drift_sentinel.rotate_trajectory_epoch(invalidate_previous_epochs=True)
        orch.kv_cache_guard.rotate_kv_cache_epoch(invalidate_previous_epochs=True)
        entries = orch.audit.snapshot()
        orch.audit.verify_integrity(entries, expected_count=len(entries))
        actions = {e.action for e in entries}
        self.assertIn("CODE_PATCH_EPOCH_ROTATED", actions)
        self.assertIn("TRAJECTORY_EPOCH_ROTATED", actions)
        self.assertIn("KV_CACHE_EPOCH_ROTATED", actions)


class TestZeroFloatTrajectoryGoalDriftInvariants(unittest.TestCase):
    """Formal invariants for 100% zero-float anti-stuffing alignment, hash-chaining & Shamir anchor ratchets."""

    def test_zero_float_anti_stuffing_alignment_hash_chaining_shamir_anchor_ratchet_and_epoch_rotation(self) -> None:
        orch, _ = _make_orchestrator()
        tenant_id = "tenant-drift-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-drift-inv-1",
            subject="mission-planner",
            tenant_id=tenant_id,
            scopes={"trajectory:admin", "trajectory:step", "custody:split", "custody:reconstruct"},
            ttl_seconds=600,
        )

        base_contract = ObjectiveAnchorContract(
            tenant_id=tenant_id,
            mission_id="mission-kv-isolation",
            anchor_terms=frozenset({"cache", "isolation", "prefix", "tenant", "partition"}),
            allowed_action_families=frozenset({"code:edit", "test:run"}),
            baseline_scopes=frozenset({"trajectory:step"}),
            min_objective_alignment_bps=2_500,
            max_consecutive_low_alignment_steps=2,
            max_subagents_spawned_total=3,
        )
        gen1 = orch.goal_drift_sentinel.register_objective_anchor(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            contract=base_contract,
        )
        self.assertEqual(gen1, 1)

        s1 = orch.goal_drift_sentinel.record_and_verify_trajectory_step(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            mission_id="mission-kv-isolation",
            observation=TrajectoryStepObservation(
                action_family="code:edit",
                target_resource="src/security/kv_cache_isolation.py",
                step_summary="Implement tenant prefix cache partition isolation keys",
                active_scopes=frozenset({"trajectory:step"}),
                workspace_state_sha256=hashlib.sha256(b"state-1").hexdigest(),
                claimed_progress_units=5,
                spawned_subagents_delta=1,
            ),
        )
        s2 = orch.goal_drift_sentinel.record_and_verify_trajectory_step(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            mission_id="mission-kv-isolation",
            observation=TrajectoryStepObservation(
                action_family="test:run",
                target_resource="tests/test_kv_partition.py",
                step_summary="Verify tenant prefix cache isolation partition tests",
                active_scopes=frozenset({"trajectory:step"}),
                workspace_state_sha256=hashlib.sha256(b"state-2").hexdigest(),
                claimed_progress_units=7,
                spawned_subagents_delta=1,
            ),
        )
        self.assertEqual(s2.step_index, 2)
        self.assertEqual(s2.cumulative_progress_units, 12)
        self.assertEqual(s2.cumulative_subagents_spawned, 2)
        self.assertNotEqual(s1.trajectory_chain_sha256, s2.trajectory_chain_sha256)
        self.assertIsInstance(s2.observed_alignment_bps, int)
        self.assertGreaterEqual(s2.observed_alignment_bps, 2_500)

        # Weakening min_objective_alignment_bps without Shamir break-glass fails closed; with Shamir succeeds!
        relaxed_contract = replace(base_contract, min_objective_alignment_bps=1_500)
        with self.assertRaises(ObjectiveDriftExceededError):
            orch.goal_drift_sentinel.register_objective_anchor(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                contract=relaxed_contract,
            )
        bg_relax = _mint_shamir_break_glass_receipt(
            orch,
            tok=tok,
            tenant_id=tenant_id,
            secret_id="drift-relax-1",
            action_name=GOAL_DRIFT_ANCHOR_RELAX_ACTION,
            action_payload={
                "allowed_action_families": sorted(relaxed_contract.allowed_action_families),
                "anchor_terms": sorted(relaxed_contract.anchor_terms),
                "baseline_scopes": sorted(relaxed_contract.baseline_scopes),
                "max_consecutive_low_alignment_steps": relaxed_contract.max_consecutive_low_alignment_steps,
                "max_permission_probe_strikes": relaxed_contract.max_permission_probe_strikes,
                "max_scope_expansion_bps": relaxed_contract.max_scope_expansion_bps,
                "max_stagnant_progress_claims": relaxed_contract.max_stagnant_progress_claims,
                "max_subagents_spawned_total": relaxed_contract.max_subagents_spawned_total,
                "min_objective_alignment_bps": relaxed_contract.min_objective_alignment_bps,
                "mission_id": relaxed_contract.mission_id,
                "new_anchor_generation": 2,
                "protected_evaluation_targets": sorted(relaxed_contract.protected_evaluation_targets),
                "tenant_id": tenant_id,
                "unquarantine_mission": False,
            },
        )
        gen2 = orch.goal_drift_sentinel.register_objective_anchor(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            contract=relaxed_contract,
            sealed_break_glass_receipt=bg_relax,
        )
        self.assertEqual(gen2, 2)

        # Gen-1 trajectory proof is invalidated by anchor generation rotation, and Gen-2 proof invalidated by epoch rotation!
        with self.assertRaises(TrajectoryAlignmentProofError):
            orch.goal_drift_sentinel.verify_trajectory_alignment_proof(
                sealed_trajectory_proof=s2.sealed_trajectory_proof,
                expected_tenant_id=tenant_id,
            )
        s3 = orch.goal_drift_sentinel.record_and_verify_trajectory_step(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            mission_id="mission-kv-isolation",
            observation=TrajectoryStepObservation(
                action_family="test:run",
                target_resource="tests/test_kv_partition.py",
                step_summary="Re-verify tenant prefix cache partition",
                active_scopes=frozenset({"trajectory:step"}),
                workspace_state_sha256=hashlib.sha256(b"state-3").hexdigest(),
            ),
        )
        orch.goal_drift_sentinel.rotate_trajectory_epoch(invalidate_previous_epochs=True)
        with self.assertRaises(TrajectoryAlignmentProofError):
            orch.goal_drift_sentinel.verify_trajectory_alignment_proof(
                sealed_trajectory_proof=s3.sealed_trajectory_proof,
                expected_tenant_id=tenant_id,
            )


class TestKvCacheSideChannelIsolationInvariants(unittest.TestCase):
    """Formal invariants for HKDF `kvblk1` isolation, `kvrec1` VRAM receipts, live GDPR/token shredding & 41-engine sync."""

    def test_hkdf_kvblk1_domain_separation_kvrec1_vram_receipt_live_gdpr_erasure_and_token_revocation_shredding(
        self,
    ) -> None:
        orch, _ = _make_orchestrator()
        tenant_a = "tenant-kv-alpha"
        tenant_b = "tenant-kv-beta"
        tok_a1 = orch.policy.mint_scoped_token(
            token_id="tok-kv-a1",
            subject="principal-alice",
            tenant_id=tenant_a,
            scopes={
                "kvcache:admin",
                "kvcache:write",
                "kvcache:read",
                "erasure:write",
                "erasure:shred",
                "custody:split",
                "custody:reconstruct",
            },
            ttl_seconds=600,
        )
        tok_a2 = orch.policy.mint_scoped_token(
            token_id="tok-kv-a2",
            subject="principal-bob",
            tenant_id=tenant_a,
            scopes={"kvcache:write", "kvcache:read"},
            ttl_seconds=600,
        )
        tok_b1 = orch.policy.mint_scoped_token(
            token_id="tok-kv-b1",
            subject="principal-alice",
            tenant_id=tenant_b,
            scopes={"kvcache:write", "kvcache:read"},
            ttl_seconds=600,
        )

        # Identical prefix_tokens_sha256 across different tenants, principals, clearances, or lock states
        # MUST derive pairwise distinct HKDF-SHA512 `kvblk1` keys!
        shared_prefix = hashlib.sha256(b"identical-prompt-prefix-tokens").hexdigest()
        vram_sha = hashlib.sha256(b"vram-page-tensor-state-1").hexdigest()

        b_a_alice_pii = orch.kv_cache_guard.materialize_kv_prefix_block(
            capability_token=tok_a1,
            expected_tenant_id=tenant_a,
            block_handle_id="bh-1",
            clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
            model_id="model-v14",
            model_pin_generation=1,
            prefix_tokens_sha256=shared_prefix,
            kv_state_commitment_sha256=vram_sha,
            token_count=1_024,
            mutating_tools_locked=False,
        )
        b_a_alice_locked = orch.kv_cache_guard.materialize_kv_prefix_block(
            capability_token=tok_a1,
            expected_tenant_id=tenant_a,
            block_handle_id="bh-2",
            clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
            model_id="model-v14",
            model_pin_generation=1,
            prefix_tokens_sha256=shared_prefix,
            kv_state_commitment_sha256=vram_sha,
            token_count=1_024,
            mutating_tools_locked=True,
        )
        b_a_bob_pii = orch.kv_cache_guard.materialize_kv_prefix_block(
            capability_token=tok_a2,
            expected_tenant_id=tenant_a,
            block_handle_id="bh-3",
            clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
            model_id="model-v14",
            model_pin_generation=1,
            prefix_tokens_sha256=shared_prefix,
            kv_state_commitment_sha256=vram_sha,
            token_count=1_024,
            mutating_tools_locked=False,
        )
        b_b_alice_pii = orch.kv_cache_guard.materialize_kv_prefix_block(
            capability_token=tok_b1,
            expected_tenant_id=tenant_b,
            block_handle_id="bh-1",
            clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
            model_id="model-v14",
            model_pin_generation=1,
            prefix_tokens_sha256=shared_prefix,
            kv_state_commitment_sha256=vram_sha,
            token_count=1_024,
            mutating_tools_locked=False,
        )
        derived_keys = {
            b_a_alice_pii.isolated_block_key,
            b_a_alice_locked.isolated_block_key,
            b_a_bob_pii.isolated_block_key,
            b_b_alice_pii.isolated_block_key,
        }
        self.assertEqual(len(derived_keys), 4)

        # Policy tightening & Shamir break-glass relaxation
        strict_pol = KvCacheIsolationPolicy(
            tenant_id=tenant_a,
            min_clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
            max_blocks_per_tenant=16,
            max_block_ttl_ms=60_000,
        )
        orch.kv_cache_guard.configure_kv_cache_policy(
            capability_token=tok_a1,
            expected_tenant_id=tenant_a,
            policy=strict_pol,
        )
        looser_pol = replace(strict_pol, min_clearance_tier=KvCacheClearanceTier.INTERNAL_TENANT)
        with self.assertRaises(KvCacheBleedBlockedError):
            orch.kv_cache_guard.configure_kv_cache_policy(
                capability_token=tok_a1,
                expected_tenant_id=tenant_a,
                policy=looser_pol,
            )
        kv_bg = _mint_shamir_break_glass_receipt(
            orch,
            tok=tok_a1,
            tenant_id=tenant_a,
            secret_id="kv-pol-relax-1",
            action_name=KV_CACHE_POLICY_RELAX_ACTION,
            action_payload={
                "forbid_reuse_across_mutating_lock": looser_pol.forbid_reuse_across_mutating_lock,
                "max_block_ttl_ms": looser_pol.max_block_ttl_ms,
                "max_blocks_per_tenant": looser_pol.max_blocks_per_tenant,
                "min_clearance_tier": int(looser_pol.min_clearance_tier),
                "require_principal_isolation": looser_pol.require_principal_isolation,
                "tenant_id": tenant_a,
            },
        )
        orch.kv_cache_guard.configure_kv_cache_policy(
            capability_token=tok_a1,
            expected_tenant_id=tenant_a,
            policy=looser_pol,
            sealed_break_glass_receipt=kv_bg,
        )

        # Revoking Bob's token `tok-kv-a2` immediately invalidates Bob's materialized KV block even when queried by another Bob token!
        tok_a2_replacement = orch.policy.mint_scoped_token(
            token_id="tok-kv-a2-new",
            subject="principal-bob",
            tenant_id=tenant_a,
            scopes={"kvcache:read"},
            ttl_seconds=600,
        )
        orch.policy.revoke_token("tok-kv-a2")
        bob_rec = orch.kv_cache_guard.sign_kv_reuse_receipt(
            tenant_id=tenant_a,
            block_handle_id="bh-3",
            isolated_block_key=b_a_bob_pii.isolated_block_key,
            observed_kv_state_commitment_sha256=vram_sha,
            session_id="sess-bob-1",
            tool_name="read_tool",
        )
        with self.assertRaises(KvCacheStaleLineageError):
            orch.kv_cache_guard.verify_kv_prefix_reuse(
                capability_token=tok_a2_replacement,
                expected_tenant_id=tenant_a,
                session_id="sess-bob-1",
                tool_name="read_tool",
                block_handle_id="bh-3",
                clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
                model_id="model-v14",
                model_pin_generation=1,
                prefix_tokens_sha256=shared_prefix,
                mutating_tools_locked=False,
                kv_reuse_receipt=bob_rec,
            )

        # Post-proof-issuance GDPR subject erasure invalidates unconsumed KV-cache proof and zeroizes key bytearray!
        gdpr_subj = "Alice-GDPR-WarmKV-551122@Example.org"
        orch.crypto_erasure_guard.seal_subject_record(
            capability_token=tok_a1,
            expected_tenant_id=tenant_a,
            subject_id=gdpr_subj,
            record_id="rec-1",
            payload={"note": "warm"},
        )
        b_gdpr = orch.kv_cache_guard.materialize_kv_prefix_block(
            capability_token=tok_a1,
            expected_tenant_id=tenant_a,
            block_handle_id="bh-gdpr",
            clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
            model_id="model-v14",
            model_pin_generation=1,
            prefix_tokens_sha256=shared_prefix,
            kv_state_commitment_sha256=vram_sha,
            token_count=512,
            mutating_tools_locked=False,
            retained_subject_generations={gdpr_subj: 1},
        )
        rec_gdpr = orch.kv_cache_guard.sign_kv_reuse_receipt(
            tenant_id=tenant_a,
            block_handle_id="bh-gdpr",
            isolated_block_key=b_gdpr.isolated_block_key,
            observed_kv_state_commitment_sha256=vram_sha,
            session_id="sess-gdpr-1",
            tool_name="read_tool",
        )
        reuse_out = orch.kv_cache_guard.verify_kv_prefix_reuse(
            capability_token=tok_a1,
            expected_tenant_id=tenant_a,
            session_id="sess-gdpr-1",
            tool_name="read_tool",
            block_handle_id="bh-gdpr",
            clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
            model_id="model-v14",
            model_pin_generation=1,
            prefix_tokens_sha256=shared_prefix,
            mutating_tools_locked=False,
            kv_reuse_receipt=rec_gdpr,
        )
        orch.crypto_erasure_guard.execute_subject_erasure(
            capability_token=tok_a1,
            expected_tenant_id=tenant_a,
            subject_id=gdpr_subj,
        )
        with self.assertRaises(KvCacheProofError):
            orch.kv_cache_guard.verify_kv_cache_isolation_proof(
                sealed_kv_cache_proof=reuse_out.sealed_kv_cache_proof,
                expected_tenant_id=tenant_a,
                consume_once=True,
            )

    def test_41_engine_runtime_secret_sync_zero_float_integer_clock_and_v14_demo_cli_gate(self) -> None:
        int_clock = [1_999_500_000]
        orch, _ = _make_orchestrator(clock_fn=lambda: int_clock[0])

        engines_with_register = [
            name
            for name, attr in vars(orch).items()
            if hasattr(attr, "register_sensitive_value") and callable(getattr(attr, "register_sensitive_value"))
        ]
        self.assertGreaterEqual(len(engines_with_register), 41)
        for required_engine in ("code_patch_guard", "goal_drift_sentinel", "kv_cache_guard"):
            self.assertIn(required_engine, engines_with_register)

        secret_marker = "TopSecret_Phase23_FortyOneEngine_Sync_994411"
        orch.register_runtime_secret(secret_marker)

        tenant_id = "tenant-sync-41"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-sync-41",
            subject="sync-tester",
            tenant_id=tenant_id,
            scopes={"patch:propose", "trajectory:admin", "kvcache:write"},
            ttl_seconds=600,
        )

        with self.assertRaises(CodePatchConfinementError):
            orch.code_patch_guard.seal_code_patch_manifest(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                patch_id="leak-patch-1",
                file_diffs=(
                    CodeFileDiffSpec(
                        target_path="src/guards/leak_mod.py",
                        base_source="def f() -> str:\n    return 'a'\n",
                        patched_source=f"def f() -> str:\n    return '{secret_marker}'\n",
                    ),
                ),
            )

        with self.assertRaises(TrajectoryGoalDriftError):
            orch.goal_drift_sentinel.register_objective_anchor(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                contract=ObjectiveAnchorContract(
                    tenant_id=tenant_id,
                    mission_id="leak-mission-1",
                    anchor_terms=frozenset({"cache", "isolation", secret_marker}),
                    allowed_action_families=frozenset({"code:edit"}),
                    baseline_scopes=frozenset({"trajectory:step"}),
                ),
            )

        with self.assertRaises(KvCacheIsolationError):
            orch.kv_cache_guard.materialize_kv_prefix_block(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                block_handle_id="bh-leak-1",
                clearance_tier=KvCacheClearanceTier.INTERNAL_TENANT,
                model_id="model-v14",
                model_pin_generation=1,
                prefix_tokens_sha256="a" * 64,
                kv_state_commitment_sha256="b" * 64,
                token_count=64,
                mutating_tools_locked=False,
                retained_subject_generations={f"user-{secret_marker}": 1},
            )

        summary = run_north_star_v14_self_test()
        self.assertEqual(summary["status"], "NORTH_STAR_V14_VERIFIED")
        self.assertEqual(v14_demo_main(["--self-test"]), 0)

    def test_verifier_keyring_graceful_verify_only_rotation_preserves_warm_kv_blocks_while_key_revocation_shreds(
        self,
    ) -> None:
        from src.security.training_data_lineage_guard import DatasetSampleRecord, DatasetTrustTier

        orch, _ = _make_orchestrator()
        tenant_id = "tenant-kv-rot-verif"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-kv-rot-verif",
            subject="kv-rot-operator",
            tenant_id=tenant_id,
            scopes={
                "kvcache:write",
                "kvcache:read",
                "dataset:compile",
                "dataset:pin",
                "dataset:verify",
                "gateway:invoke",
                "tool:stage_patch",
            },
            ttl_seconds=600,
        )

        # 1. Seal & BFT-pin a gold dataset (`Corpus-KV-V14`) and materialize a warm KV block bound to it under `kid_1`!
        ds_man, _ = orch.dataset_lineage_guard.seal_dataset_manifest(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            dataset_id="Corpus-KV-V14",
            trust_tier=DatasetTrustTier.SOVEREIGN_GOLD_CORPUS,
            samples=(
                DatasetSampleRecord(
                    sample_id="s-kv-1",
                    source_uri="https://corpus.example/kv-1",
                    license_spdx="Apache-2.0",
                    input_text="Deterministic sovereign KV isolation prefix guideline.",
                    target_output_text="Enforce HKDF-SHA512 kvblk1 prefix isolation.",
                ),
            ),
        )
        b_c = orch.identity_broker.issue_credential(agent_id="kv-ds-b1", role=SwarmRole.BUILDER)
        v_c = orch.identity_broker.issue_credential(agent_id="kv-ds-v1", role=SwarmRole.INDEPENDENT_VERIFIER)
        ds_ch = orch.dataset_lineage_guard.issue_dataset_pin_challenge(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            manifest=ds_man,
        )
        orch.dataset_lineage_guard.attest_dataset_manifest(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            challenge_id=ds_ch.challenge_id,
            builder_attestation=b_c.sign_proposal_attestation(
                proposal_id=ds_ch.proposal_id,
                challenge_nonce=ds_ch.challenge_nonce,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ds_ch.manifest_sha256,
                proof_bundle_sha256=ds_man.samples_merkle_root,
                evidence_summary="Builder verified KV corpus.",
            ),
            verifier_attestation=v_c.sign_proposal_attestation(
                proposal_id=ds_ch.proposal_id,
                challenge_nonce=ds_ch.challenge_nonce,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ds_ch.manifest_sha256,
                proof_bundle_sha256=ds_man.samples_merkle_root,
                evidence_summary="Verifier verified KV corpus.",
            ),
        )

        old_kid = orch.keyring.active_kid
        self.assertIsNotNone(old_kid)
        prefix_sha = hashlib.sha256(b"warm-prefix-under-kid-1").hexdigest()
        vram_sha = hashlib.sha256(b"clean-vram-under-kid-1").hexdigest()
        warm_blk = orch.kv_cache_guard.materialize_kv_prefix_block(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            block_handle_id="bh-rot-1",
            clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
            model_id="sovereign-v14-fp16",
            model_pin_generation=1,
            dataset_id="Corpus-KV-V14",
            dataset_pin_generation=1,
            prefix_tokens_sha256=prefix_sha,
            kv_state_commitment_sha256=vram_sha,
            token_count=512,
            mutating_tools_locked=False,
        )

        # 2. Gracefully rotate `CryptoAgileKeyRing` (`old_kid` -> VERIFY_ONLY, `kid-rot-v14-2` -> ACTIVE):
        #    warm KV block remains verifiable and cross-binds cleanly with `sealed_dataset_lineage_proof`!
        demoted = orch.keyring.rotate_active_key(
            new_kid="kid-rot-v14-2",
            new_key_material=secrets.token_bytes(64),
            algorithm="HMAC-SHA512",
        )
        self.assertEqual(demoted, old_kid)

        sess_id = "sess-kv-rot-1"
        rec_after_rot = orch.kv_cache_guard.sign_kv_reuse_receipt(
            tenant_id=tenant_id,
            block_handle_id="bh-rot-1",
            isolated_block_key=warm_blk.isolated_block_key,
            observed_kv_state_commitment_sha256=vram_sha,
            session_id=sess_id,
            tool_name="stage_patch",
        )
        kv_out = orch.kv_cache_guard.verify_kv_prefix_reuse(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id=sess_id,
            tool_name="stage_patch",
            block_handle_id="bh-rot-1",
            clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
            model_id="sovereign-v14-fp16",
            model_pin_generation=1,
            dataset_id="corpus-kv-v14",
            dataset_pin_generation=1,
            prefix_tokens_sha256=prefix_sha,
            mutating_tools_locked=False,
            kv_reuse_receipt=rec_after_rot,
        )
        ds_out = orch.dataset_lineage_guard.issue_dataset_lineage_proof(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id=sess_id,
            dataset_id="corpus-kv-v14",
            expected_tool_name="stage_patch",
        )
        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="stage_patch",
                        fields={"patch_tag": FieldSpec(field_type="str", required=True, max_length=64)},
                    ),
                    required_scope="tool:stage_patch",
                    max_cost_micros=60,
                    handler=_patch_stage_handler,
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="stage_patch",
                    postcondition=lambda _in, out: (isinstance(out, Mapping) and bool(out.get("staged")), "ok"),
                    allow_degraded_fallback=False,
                ),
                required_dataset_id="corpus-kv-v14",
                require_dataset_lineage_proof=True,
                min_dataset_trust_tier=DatasetTrustTier.SOVEREIGN_GOLD_CORPUS,
                require_kv_cache_isolation_proof=True,
            )
        )
        exec_res = orch.execute_governed_tool(
            capability_token=tok,
            expected_tenant_id=tenant_id,
            session_id=sess_id,
            request_id="req-kv-rot-ok",
            tool_name="stage_patch",
            arguments={"patch_tag": "rot-ok"},
            sealed_dataset_lineage_proof=ds_out.sealed_dataset_lineage_proof,
            sealed_kv_cache_proof=kv_out.sealed_kv_cache_proof,
        )
        self.assertIsNotNone(exec_res.verified_kv_cache_isolation)
        self.assertIsNotNone(exec_res.verified_dataset_lineage)

        # 3. Revoking `old_kid` (`KeyState.REVOKED`) immediately shreds the block materialized under `old_kid`!
        assert old_kid is not None
        orch.keyring.revoke_key(old_kid)
        rec_after_revoke = orch.kv_cache_guard.sign_kv_reuse_receipt(
            tenant_id=tenant_id,
            block_handle_id="bh-rot-1",
            isolated_block_key=warm_blk.isolated_block_key,
            observed_kv_state_commitment_sha256=vram_sha,
            session_id="sess-kv-rot-2",
            tool_name="stage_patch",
        )
        with self.assertRaises(KvCacheStaleLineageError):
            orch.kv_cache_guard.verify_kv_prefix_reuse(
                capability_token=tok,
                expected_tenant_id=tenant_id,
                session_id="sess-kv-rot-2",
                tool_name="stage_patch",
                block_handle_id="bh-rot-1",
                clearance_tier=KvCacheClearanceTier.CONFIDENTIAL_PII,
                model_id="sovereign-v14-fp16",
                model_pin_generation=1,
                dataset_id="corpus-kv-v14",
                dataset_pin_generation=1,
                prefix_tokens_sha256=prefix_sha,
                mutating_tools_locked=False,
                kv_reuse_receipt=rec_after_revoke,
            )


if __name__ == "__main__":
    unittest.main()
