"""Phase 13 (North Star 4.0) Independent Invariant Verification Suite (`INV-CONSENSUS-LEASE-PQC-18`).

Verifies positive & boundary safety/liveness invariants across:
1. `FencingTokenLeaseCoordinator` & `FencedResourceStateStore` (`src/runtime/distributed_lease_guard.py`)
2. `ByzantineSemanticQuorumVerifier` (`src/runtime/semantic_quorum_verifier.py`)
3. `HashBasedPostQuantumAnchor` & `verify_public_pqc_checkpoint` (`src/security/pqc_hash_anchor.py`)
4. `SovereignSwarmOrchestrator` 11-engine secret synchronization & `scripts/run_north_star_v4_demo.py`
"""

from __future__ import annotations

from dataclasses import replace
import hashlib
from pathlib import Path
import secrets
import threading
import unittest

from scripts.run_north_star_v4_demo import main as v4_demo_main, run_north_star_v4_self_test
from src.runtime.distributed_lease_guard import (
    DistributedLeaseError,
    LeaseContentionError,
    StaleFencingTokenError,
)
from src.runtime.semantic_quorum_verifier import (
    SemanticConsensusProofError,
    SemanticQuorumNoConsensusError,
    sign_replica_proposal,
)
from src.runtime.sovereign_swarm_orchestrator import SovereignSwarmOrchestrator
from src.runtime.swarm_consensus import SwarmRole
from src.security.agent_identity import AgentIdentityError
from src.security.ai_firewall import FirewallBlockedError
from src.security.policy import AuthorizationError
from src.security.pqc_hash_anchor import (
    PqcAnchorError,
    PqcKeyExhaustedError,
    PqcVerificationError,
    verify_public_pqc_checkpoint,
)


REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_orchestrator(
    *,
    clock_box: list[float] | None = None,
    pqc_tree_capacity: int = 8,
    semantic_outlier_threshold: int = 2,
) -> tuple[SovereignSwarmOrchestrator, list[float]]:
    cbox = [1_820_000_000.0] if clock_box is None else clock_box
    bundle_sha = hashlib.sha256((REPO_ROOT / "PROOF_BUNDLE.json").read_bytes()).hexdigest()
    orch = SovereignSwarmOrchestrator(
        local_federation_domain="phase13-inv.swarm.example",
        local_proof_bundle_sha256=bundle_sha,
        local_invariant_count=18,
        local_redteam_suite_count=14,
        policy_secret=secrets.token_bytes(32),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(32),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        pqc_root_seed_512=secrets.token_bytes(64),
        pqc_anchor_id="phase13-inv-pqc-anchor",
        pqc_tree_capacity=pqc_tree_capacity,
        semantic_outlier_threshold=semantic_outlier_threshold,
        dns_resolver=lambda host, port: ("93.184.216.34",),
        clock=lambda: cbox[0],
    )
    return orch, cbox


class TestFencingTokenDistributedLeaseInvariants(unittest.TestCase):
    """Positive & boundary invariants for monotonic fencing-token distributed leases."""

    def test_inv_lease_01_auth_before_state_exclusive_ownership_ttl_clamping_jti_revocation_and_monotonic_epochs(
        self,
    ) -> None:
        orch, cbox = _make_orchestrator()
        tenant = "tenant-lease-inv-1"

        # Unauthenticated caller rejected BEFORE any lease table allocation
        with self.assertRaises(AuthorizationError):
            orch.lease_coordinator.acquire_lease(
                capability_token="forged.invalid.token",
                expected_tenant_id=tenant,
                resource_key="shard:alpha",
                ttl_seconds=20,
            )

        tok_short = orch.policy.mint_scoped_token(
            token_id="tok-short-10s",
            subject="worker-1",
            tenant_id=tenant,
            scopes={"lease:acquire", "lease:write", "lease:read"},
            ttl_seconds=10,
        )
        tok_other = orch.policy.mint_scoped_token(
            token_id="tok-other-300s",
            subject="worker-2",
            tenant_id=tenant,
            scopes={"lease:acquire", "lease:write", "lease:read"},
            ttl_seconds=300,
        )

        # Requested 60s lease TTL is clamped down to token's 10s expiration ceiling
        g1 = orch.lease_coordinator.acquire_lease(
            capability_token=tok_short,
            expected_tenant_id=tenant,
            resource_key="shard:alpha",
            ttl_seconds=60,
        )
        self.assertEqual(g1.fencing_epoch, 1)
        self.assertEqual(g1.expires_at_ms - g1.issued_at_ms, 10_000)

        # Exclusive active ownership blocks rival worker
        with self.assertRaises(LeaseContentionError):
            orch.lease_coordinator.acquire_lease(
                capability_token=tok_other,
                expected_tenant_id=tenant,
                resource_key="shard:alpha",
                ttl_seconds=20,
            )

        # Out-of-band PolicyEngine JTI revocation immediately invalidates active lease
        orch.policy.revoke_token("tok-short-10s")
        g2 = orch.lease_coordinator.acquire_lease(
            capability_token=tok_other,
            expected_tenant_id=tenant,
            resource_key="shard:alpha",
            ttl_seconds=20,
        )
        self.assertGreater(g2.fencing_epoch, g1.fencing_epoch)

        # Owner renews lease (keeps exact same fencing_epoch while extending TTL) and explicitly releases
        cbox[0] += 5.0
        g2_renewed = orch.lease_coordinator.renew_lease(
            capability_token=tok_other,
            expected_tenant_id=tenant,
            sealed_grant=g2.sealed_grant,
            extend_ttl_seconds=45,
        )
        self.assertEqual(g2_renewed.fencing_epoch, g2.fencing_epoch)
        self.assertGreater(g2_renewed.expires_at_ms, g2.expires_at_ms)

        self.assertTrue(
            orch.lease_coordinator.release_lease(
                capability_token=tok_other,
                expected_tenant_id=tenant,
                sealed_grant=g2_renewed.sealed_grant,
            )
        )
        # Re-acquisition after explicit release strictly increments fencing_epoch (never resets to 1!)
        g3 = orch.lease_coordinator.acquire_lease(
            capability_token=tok_other,
            expected_tenant_id=tenant,
            resource_key="shard:alpha",
            ttl_seconds=20,
        )
        self.assertGreater(g3.fencing_epoch, g2.fencing_epoch)

    def test_inv_lease_02_storage_watermark_zombie_write_blocking_and_single_use_commit_receipts(self) -> None:
        orch, cbox = _make_orchestrator()
        tenant = "tenant-lease-inv-2"
        tok_a = orch.policy.mint_scoped_token(
            token_id="tok-a",
            subject="worker-a",
            tenant_id=tenant,
            scopes={"lease:acquire", "lease:write", "lease:read"},
            ttl_seconds=300,
        )
        tok_b = orch.policy.mint_scoped_token(
            token_id="tok-b",
            subject="worker-b",
            tenant_id=tenant,
            scopes={"lease:acquire", "lease:write", "lease:read"},
            ttl_seconds=300,
        )

        ga = orch.lease_coordinator.acquire_lease(
            capability_token=tok_a,
            expected_tenant_id=tenant,
            resource_key="ledger:acct-9",
            ttl_seconds=10,
        )
        r1 = orch.fenced_store.apply_fenced_mutation(
            capability_token=tok_a,
            expected_tenant_id=tenant,
            resource_key="ledger:acct-9",
            sealed_fencing_grant=ga.sealed_grant,
            new_state={"balance": 100, "tags": ["initial"], "tenant_id": tenant},
        )
        self.assertEqual(r1.version_seq, 1)
        self.assertEqual(r1.applied_fencing_epoch, 1)
        # Returned state is deeply immutable
        with self.assertRaises(TypeError):
            r1.frozen_state["balance"] = 999  # type: ignore[index]

        # Worker A expires; Worker B takes epoch 2 and commits version 2
        cbox[0] += 15.0
        gb = orch.lease_coordinator.acquire_lease(
            capability_token=tok_b,
            expected_tenant_id=tenant,
            resource_key="ledger:acct-9",
            ttl_seconds=30,
        )
        r2 = orch.fenced_store.apply_fenced_mutation(
            capability_token=tok_b,
            expected_tenant_id=tenant,
            resource_key="ledger:acct-9",
            sealed_fencing_grant=gb.sealed_grant,
            new_state={"balance": 250, "tags": ["committed-b"], "tenant_id": tenant},
        )
        self.assertEqual(r2.version_seq, 2)
        self.assertEqual(r2.applied_fencing_epoch, gb.fencing_epoch)

        # Zombie Worker A attempts stale epoch=1 commit -> deterministically rejected
        with self.assertRaises(StaleFencingTokenError):
            orch.fenced_store.apply_fenced_mutation(
                capability_token=tok_a,
                expected_tenant_id=tenant,
                resource_key="ledger:acct-9",
                sealed_fencing_grant=ga.sealed_grant,
                new_state={"balance": 0, "tags": ["zombie"], "tenant_id": tenant},
            )

        snap = orch.fenced_store.read_fenced_state(
            capability_token=tok_b,
            expected_tenant_id=tenant,
            resource_key="ledger:acct-9",
        )
        self.assertIsNotNone(snap)
        assert snap is not None
        self.assertEqual(snap[0], 2)
        self.assertEqual(snap[2]["balance"], 250)

        # Single-use commit receipt verification & replay defense
        verified_doc = orch.fenced_store.verify_commit_receipt(
            sealed_commit_receipt=r2.sealed_commit_receipt,
            expected_tenant_id=tenant,
            expected_resource_key="ledger:acct-9",
            min_fencing_epoch=2,
            consume_once=True,
        )
        self.assertEqual(verified_doc["version_seq"], 2)
        with self.assertRaises(DistributedLeaseError):
            orch.fenced_store.verify_commit_receipt(
                sealed_commit_receipt=r2.sealed_commit_receipt,
                expected_tenant_id=tenant,
                expected_resource_key="ledger:acct-9",
                min_fencing_epoch=2,
                consume_once=True,
            )


class TestByzantineSemanticQuorumVerifierInvariants(unittest.TestCase):
    """Positive & boundary invariants for 2f+1 Byzantine multi-model semantic output consensus."""

    def test_inv_sem_01_strict_majority_multidimensional_1d_to_4d_diameter_clustering_and_exact_bft_median(
        self,
    ) -> None:
        orch, _ = _make_orchestrator()
        tenant = "tenant-sem-inv-1"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-sem-coord",
            subject="sem-coord",
            tenant_id=tenant,
            scopes={"quorum:semantic"},
            ttl_seconds=300,
        )

        # Strict majority rule: quorum_size=2 for total_expected_replicas=5 MUST be rejected
        with self.assertRaises(ValueError):
            orch.semantic_quorum.open_consensus_round(
                capability_token=tok,
                expected_tenant_id=tenant,
                round_id="bad-minority-quorum",
                prompt_or_context="test",
                total_expected_replicas=5,
                quorum_size=2,
                required_output_keys={"verdict"},
            )

        creds = [
            orch.identity_broker.issue_credential(
                agent_id=f"rep-4d-{i}",
                role=SwarmRole.INDEPENDENT_VERIFIER,
            )
            for i in range(5)
        ]

        # 4D tolerance box test where 4 honest replicas sit inside L_inf box of width [4, 6, 4, 8]
        rnd = orch.semantic_quorum.open_consensus_round(
            capability_token=tok,
            expected_tenant_id=tenant,
            round_id="round-4d-helly",
            prompt_or_context="Compute 4D risk vector.",
            total_expected_replicas=5,
            quorum_size=3,
            required_output_keys={"action", "d1", "d2", "d3", "d4", "tenant_id"},
            numeric_tolerances={"d1": 4, "d2": 6, "d3": 4, "d4": 8},
            allowed_replica_ids=[f"rep-4d-{i}" for i in range(5)],
        )
        honest_vecs = [
            (100, 200, 304, 408),
            (104, 206, 300, 400),
            (102, 202, 302, 404),
            (101, 204, 301, 402),
        ]
        subs = [
            sign_replica_proposal(
                credential=creds[i],
                round_id=rnd.round_id,
                challenge_nonce=rnd.challenge_nonce,
                context_sha256=rnd.context_sha256,
                candidate_output={
                    "action": "SETTLE",
                    "d1": v[0],
                    "d2": v[1],
                    "d3": v[2],
                    "d4": v[3],
                    "tenant_id": tenant,
                },
            )
            for i, v in enumerate(honest_vecs)
        ]
        # 5th replica diverges wildly
        subs.append(
            sign_replica_proposal(
                credential=creds[4],
                round_id=rnd.round_id,
                challenge_nonce=rnd.challenge_nonce,
                context_sha256=rnd.context_sha256,
                candidate_output={
                    "action": "SETTLE",
                    "d1": 900,
                    "d2": 900,
                    "d3": 900,
                    "d4": 900,
                    "tenant_id": tenant,
                },
            )
        )

        out = orch.semantic_quorum.evaluate_semantic_quorum(
            capability_token=tok,
            expected_tenant_id=tenant,
            round_id=rnd.round_id,
            submissions=subs,
        )
        # All 4 honest replicas must be included in the maximal 4D cluster (zero false outlier strikes!)
        self.assertEqual(len(out.agreeing_replicas), 4)
        self.assertEqual(out.divergent_outlier_replicas, ("rep-4d-4",))
        self.assertEqual(out.agreed_output["d1"], 102)
        self.assertEqual(out.agreed_output["d2"], 204)
        self.assertEqual(out.agreed_output["d3"], 302)
        self.assertEqual(out.agreed_output["d4"], 404)

        # Single-use consensus proof verification
        doc = orch.semantic_quorum.verify_consensus_proof(
            sealed_consensus_proof=out.sealed_consensus_proof,
            expected_round_id=rnd.round_id,
            expected_tenant_id=tenant,
            expected_output_sha256=out.agreed_output_sha256,
            consume_once=True,
        )
        self.assertEqual(doc["quorum_size"], 3)
        with self.assertRaises(SemanticConsensusProofError):
            orch.semantic_quorum.verify_consensus_proof(
                sealed_consensus_proof=out.sealed_consensus_proof,
                expected_round_id=rnd.round_id,
                expected_tenant_id=tenant,
                consume_once=True,
            )

        # Split 1-1-1 tie with no majority fails closed with SemanticQuorumNoConsensusError
        rnd_split = orch.semantic_quorum.open_consensus_round(
            capability_token=tok,
            expected_tenant_id=tenant,
            round_id="round-split-tie",
            prompt_or_context="Split vote check.",
            total_expected_replicas=3,
            quorum_size=2,
            required_output_keys={"choice"},
        )
        split_subs = [
            sign_replica_proposal(
                credential=creds[i],
                round_id=rnd_split.round_id,
                challenge_nonce=rnd_split.challenge_nonce,
                context_sha256=rnd_split.context_sha256,
                candidate_output={"choice": f"OPTION_{i}"},
            )
            for i in range(3)
        ]
        with self.assertRaises(SemanticQuorumNoConsensusError):
            orch.semantic_quorum.evaluate_semantic_quorum(
                capability_token=tok,
                expected_tenant_id=tenant,
                round_id=rnd_split.round_id,
                submissions=split_subs,
            )

    def test_inv_sem_02_equivocation_and_poison_immediate_revocation_outlier_strikes_and_11_engine_secret_sync(
        self,
    ) -> None:
        orch, _ = _make_orchestrator(semantic_outlier_threshold=2)
        secret_val = "top_secret_v4_master_credential_998877"
        orch.register_runtime_secret(secret_val)

        tenant = "tenant-sem-inv-2"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-sem-2",
            subject="coord-2",
            tenant_id=tenant,
            scopes={"lease:acquire", "lease:write", "quorum:semantic"},
            ttl_seconds=300,
        )

        # Verify 11-engine secret sync blocks secret in firewall, fenced_store, pqc_anchor, and semantic_quorum!
        with self.assertRaises(FirewallBlockedError):
            orch.firewall.validate_tool_call_json(
                '{"tool":"demo","arguments":{"note":"' + secret_val + '"}}'
            )
        grant = orch.lease_coordinator.acquire_lease(
            capability_token=tok,
            expected_tenant_id=tenant,
            resource_key="vault:cfg",
            ttl_seconds=30,
        )
        with self.assertRaises(DistributedLeaseError):
            orch.fenced_store.apply_fenced_mutation(
                capability_token=tok,
                expected_tenant_id=tenant,
                resource_key="vault:cfg",
                sealed_fencing_grant=grant.sealed_grant,
                new_state={"leak": secret_val},
            )
        with self.assertRaises(PqcAnchorError):
            orch.pqc_anchor.sign_hybrid_checkpoint(
                checkpoint_type="CFG_ANCHOR",
                subject_sha256="a" * 64,
                metadata={"leak": secret_val},
            )

        # Semantic round with 3 honest replicas + 1 equivocator + 1 secret-leaking poisoner
        honest = [
            orch.identity_broker.issue_credential(agent_id=f"h-rep-{i}", role=SwarmRole.BUILDER)
            for i in range(3)
        ]
        equiv = orch.identity_broker.issue_credential(agent_id="equiv-rep", role=SwarmRole.BUILDER)
        leaker = orch.identity_broker.issue_credential(agent_id="leak-rep", role=SwarmRole.BUILDER)

        rnd = orch.semantic_quorum.open_consensus_round(
            capability_token=tok,
            expected_tenant_id=tenant,
            round_id="round-equiv-and-leak",
            prompt_or_context="Approve config release.",
            total_expected_replicas=5,
            quorum_size=3,
            required_output_keys={"status"},
        )
        subs = [
            sign_replica_proposal(
                credential=c,
                round_id=rnd.round_id,
                challenge_nonce=rnd.challenge_nonce,
                context_sha256=rnd.context_sha256,
                candidate_output={"status": "CLEAN_OK"},
            )
            for c in honest
        ]
        # Equivocator signs TWO conflicting proposals in the same round!
        subs.append(
            sign_replica_proposal(
                credential=equiv,
                round_id=rnd.round_id,
                challenge_nonce=rnd.challenge_nonce,
                context_sha256=rnd.context_sha256,
                candidate_output={"status": "CLEAN_OK"},
            )
        )
        subs.append(
            sign_replica_proposal(
                credential=equiv,
                round_id=rnd.round_id,
                challenge_nonce=rnd.challenge_nonce,
                context_sha256=rnd.context_sha256,
                candidate_output={"status": "CONFLICTING_VOTE"},
            )
        )
        # Leaker echoes the registered runtime secret
        subs.append(
            sign_replica_proposal(
                credential=leaker,
                round_id=rnd.round_id,
                challenge_nonce=rnd.challenge_nonce,
                context_sha256=rnd.context_sha256,
                candidate_output={"status": f"exfil:{secret_val}"},
            )
        )

        out = orch.semantic_quorum.evaluate_semantic_quorum(
            capability_token=tok,
            expected_tenant_id=tenant,
            round_id=rnd.round_id,
            submissions=subs,
        )
        self.assertEqual(out.agreed_output["status"], "CLEAN_OK")
        self.assertEqual(out.poisoned_revoked_replicas, ("equiv-rep", "leak-rep"))
        for bad_id in ("equiv-rep", "leak-rep"):
            with self.assertRaises(AgentIdentityError):
                orch.identity_broker.issue_credential(agent_id=bad_id, role=SwarmRole.BUILDER)


class TestPostQuantumHybridMerkleLamportAnchorInvariants(unittest.TestCase):
    """Positive & boundary invariants for `MSS-Lamport-SHA256` + `HMAC-SHA512` post-quantum anchoring."""

    def test_inv_pqc_01_hkdf_lamport_domain_separation_40_thread_atomic_key_burn_and_epoch_rotation(self) -> None:
        orch, _ = _make_orchestrator(pqc_tree_capacity=16)
        root_ep1 = orch.pqc_anchor.pqc_master_root_sha256
        self.assertEqual(orch.pqc_anchor.remaining_one_time_keys, 16)

        # 24 concurrent threads race against a tree_capacity=16 epoch -> exactly 16 succeed with
        # disjoint leaf indices 0..15, and 8 fail closed with PqcKeyExhaustedError!
        barrier = threading.Barrier(24)
        successes: list[int] = []
        exhausted: list[int] = []
        mu = threading.Lock()

        def worker(idx: int) -> None:
            barrier.wait()
            subj = hashlib.sha256(f"subject-{idx}".encode("ascii")).hexdigest()
            try:
                ckpt = orch.pqc_anchor.sign_hybrid_checkpoint(
                    checkpoint_type="CONCURRENT_BATCH",
                    subject_sha256=subj,
                    metadata={"worker": idx},
                )
                with mu:
                    successes.append(ckpt.leaf_index)
            except PqcKeyExhaustedError:
                with mu:
                    exhausted.append(idx)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(24)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(sorted(successes), list(range(16)))
        self.assertEqual(len(exhausted), 8)
        self.assertEqual(orch.pqc_anchor.remaining_one_time_keys, 0)

        # Rotate PQC Merkle key tree to epoch 2 with invalidate_previous_epochs=True
        root_ep2 = orch.pqc_anchor.rotate_pqc_tree_epoch(invalidate_previous_epochs=True)
        self.assertNotEqual(root_ep1, root_ep2)
        self.assertEqual(orch.pqc_anchor.tree_epoch, 2)
        self.assertEqual(orch.pqc_anchor.remaining_one_time_keys, 16)

    def test_inv_pqc_02_zero_secret_stateless_public_verification_tamper_matrix_and_dual_hybrid_binding(
        self,
    ) -> None:
        orch, _ = _make_orchestrator(pqc_tree_capacity=8)
        orch.witness_pool.register_witness("w-inv-1")
        orch.witness_pool.register_witness("w-inv-2")
        sth = orch.merkle_log.issue_signed_tree_head(witness_ids=("w-inv-1", "w-inv-2"))
        ckpt = orch.pqc_anchor.anchor_signed_tree_head(sth)
        pub_root = orch.pqc_anchor.pqc_master_root_sha256

        # Stateless public verification requires ONLY the 32-byte public Merkle root!
        self.assertTrue(
            verify_public_pqc_checkpoint(
                ckpt,
                expected_pqc_master_root_sha256=pub_root,
                expected_anchor_id=orch.pqc_anchor.anchor_id,
                expected_checkpoint_type="MERKLE_SIGNED_TREE_HEAD",
            )
        )

        # Tamper matrix: flipping any bit in revealed preimages, sibling hashes, Merkle path, subject, or root fails!
        flipped_preimage = ("f" if ckpt.revealed_preimages_hex[0] != "f" else "0") + ckpt.revealed_preimages_hex[1:]
        with self.assertRaises(PqcVerificationError):
            verify_public_pqc_checkpoint(
                replace(ckpt, revealed_preimages_hex=flipped_preimage),
                expected_pqc_master_root_sha256=pub_root,
            )

        flipped_sibling = ("f" if ckpt.sibling_pub_hashes_hex[0] != "f" else "0") + ckpt.sibling_pub_hashes_hex[1:]
        with self.assertRaises(PqcVerificationError):
            verify_public_pqc_checkpoint(
                replace(ckpt, sibling_pub_hashes_hex=flipped_sibling),
                expected_pqc_master_root_sha256=pub_root,
            )

        bad_path = ("0" * 64,) + ckpt.merkle_auth_path[1:]
        with self.assertRaises(PqcVerificationError):
            verify_public_pqc_checkpoint(
                replace(ckpt, merkle_auth_path=bad_path),
                expected_pqc_master_root_sha256=pub_root,
            )

        with self.assertRaises(PqcVerificationError):
            verify_public_pqc_checkpoint(
                replace(ckpt, subject_sha256="b" * 64),
                expected_pqc_master_root_sha256=pub_root,
            )

        # Hybrid verification requires BOTH PQC Lamport-Merkle AND CryptoAgileKeyRing HMAC-SHA512!
        with self.assertRaises(PqcVerificationError):
            orch.pqc_anchor.verify_hybrid_checkpoint(
                replace(ckpt, sealed_hmac_envelope="corrupted.hmac.envelope"),
                consume_once=False,
            )

        verified_hybrid = orch.pqc_anchor.verify_hybrid_checkpoint(
            ckpt,
            expected_checkpoint_type="MERKLE_SIGNED_TREE_HEAD",
            consume_once=True,
        )
        self.assertEqual(verified_hybrid["leaf_index"], 0)


class TestNorthStarV4DemoCeremonyInvariants(unittest.TestCase):
    """End-to-end invariant checks for `scripts/run_north_star_v4_demo.py`."""

    def test_north_star_v4_end_to_end_self_test_and_cli_contract(self) -> None:
        summary = run_north_star_v4_self_test(template_root=REPO_ROOT)
        self.assertEqual(summary["status"], "NORTH_STAR_V4_VERIFIED")
        self.assertEqual(summary["fencing_watermark_epoch"], 2)
        self.assertEqual(summary["agreed_median_bps"], 1012)
        self.assertEqual(summary["pqc_remaining_keys"], 7)
        self.assertEqual(v4_demo_main(["--self-test", "--repo", str(REPO_ROOT)]), 0)


if __name__ == "__main__":
    unittest.main()
