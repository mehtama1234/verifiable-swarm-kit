"""Phase 15 (North Star 6.0) Independent Invariant Verification Suite.

Mechanically proves `INV-IFC-COMMIT-DRR-20` across:
1. `DynamicIfcFlowGuard` & `IfcSecurityLabel` (Denning Bell-LaPadula/Biba dual taint lattice,
   Lethal-Trifecta defeat, `(k, n)` Shamir break-glass declassification/endorsement, and
   single-use ledger-anchored `ifc:flow-clearance-v1` proofs).
2. `CommitRevealAntiCollusionCoordinator` (two-phase blinded `SHA-256` commitments, RFC 6962
   `seal_commit_phase` Merkle freeze, Phase-A & Phase-C equivocation/bait-and-switch
   auto-revocation, and seamless bridge to `ByzantineSemanticQuorumVerifier`).
3. `ByzantineFairSwarmScheduler` (exact zero-float Shreedhar-Varghese DRR micro-credit
   fairness, intra-tenant-only priority isolation, multi-quantum liveness, No-Hoard
   empty-queue deficit reset, and 17-subsystem `SovereignSwarmOrchestrator` integration).
"""

from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import secrets
import unittest

from scripts.run_north_star_v6_demo import REPO_ROOT, run_north_star_v6_self_test
from src.runtime.fair_swarm_scheduler import (
    SchedulerProofVerificationError,
    SwarmTaskPriority,
)
from src.runtime.sovereign_swarm_orchestrator import SovereignSwarmOrchestrator
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.security.agent_identity import AgentIdentityError
from src.security.commit_reveal_ceremony import (
    CommitRevealError,
    CommitRevealPhaseError,
    CommitRevealProofVerificationError,
    RevealedProposalSubmission,
    sign_revealed_proposal,
    sign_sealed_proposal_commitment,
)
from src.security.ifc_taint_lattice import (
    IFC_DECLASSIFY_BREAK_GLASS_ACTION,
    IfcConfidentialityLeakError,
    IfcConfidentialityLevel,
    IfcIntegrityContaminationError,
    IfcIntegrityLevel,
    IfcProofVerificationError,
    IfcSecurityLabel,
    IfcSinkClearancePolicy,
)


def _make_v6_orchestrator(clock_ref: list[float] | None = None) -> tuple[SovereignSwarmOrchestrator, list[float]]:
    sim_clock = [1_885_000_000.0] if clock_ref is None else clock_ref
    orch = SovereignSwarmOrchestrator(
        local_federation_domain="v6-invariants.swarm.example",
        local_proof_bundle_sha256="a" * 64,
        local_invariant_count=20,
        local_redteam_suite_count=16,
        policy_secret=secrets.token_bytes(32),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(32),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        threshold_custody_secret_512=secrets.token_bytes(64),
        dns_resolver=lambda host, port: ("93.184.216.34",),
        clock=lambda: sim_clock[0],
    )
    orch.containment._config = replace(orch.containment._config, tenant_anomaly_threshold=25)
    return orch, sim_clock


class TestDynamicIfcTaintLatticeInvariants(unittest.TestCase):
    """Formal lattice laws and end-to-end Bell-LaPadula/Biba sink enforcement."""

    def test_denning_dual_lattice_partial_order_laws_and_monotonic_join_lub(self) -> None:
        comp_subsets = (
            frozenset(),
            frozenset({"FIN"}),
            frozenset({"PII"}),
            frozenset({"FIN", "PII"}),
        )
        universe: list[IfcSecurityLabel] = []
        for c_lvl in IfcConfidentialityLevel:
            for comps in comp_subsets:
                if comps and c_lvl == IfcConfidentialityLevel.PUBLIC:
                    continue
                for i_lvl in IfcIntegrityLevel:
                    universe.append(IfcSecurityLabel(confidentiality=c_lvl, compartments=comps, integrity=i_lvl))

        self.assertEqual(len(universe), 52)

        for a in universe:
            self.assertTrue(a.can_flow_to(a))
            self.assertEqual(IfcSecurityLabel.join((a, a)), a)
            for b in universe:
                if a.can_flow_to(b) and b.can_flow_to(a):
                    self.assertEqual(a, b)
                ab = IfcSecurityLabel.join((a, b))
                ba = IfcSecurityLabel.join((b, a))
                self.assertEqual(ab, ba)
                self.assertTrue(a.can_flow_to(ab))
                self.assertTrue(b.can_flow_to(ab))
                for u in universe:
                    if a.can_flow_to(u) and b.can_flow_to(u):
                        self.assertTrue(ab.can_flow_to(u))

        sample = universe[::7]
        for x in sample:
            for y in sample:
                for z in sample:
                    if x.can_flow_to(y) and y.can_flow_to(z):
                        self.assertTrue(x.can_flow_to(z))
                    lhs = IfcSecurityLabel.join((IfcSecurityLabel.join((x, y)), z))
                    rhs = IfcSecurityLabel.join((x, IfcSecurityLabel.join((y, z))))
                    self.assertEqual(lhs, rhs)

    def test_lethal_trifecta_blocked_by_bell_lapadula_and_biba_until_shamir_break_glass_declassification(self) -> None:
        orch, _ = _make_v6_orchestrator()
        orch.register_runtime_secret("v6_inv_vault_root_secret_112233")
        tid = "tenant-ifc-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-ifc-inv",
            subject="ifc-operator",
            tenant_id=tid,
            scopes={"ifc:label", "ifc:declassify", "ifc:flow", "custody:split", "custody:reconstruct"},
            ttl_seconds=300,
        )

        orch.ifc_guard.register_sink_policy(
            IfcSinkClearancePolicy(
                sink_id="ext_webhook",
                max_confidentiality=IfcConfidentialityLevel.PUBLIC,
                allowed_compartments=frozenset(),
                min_integrity=IfcIntegrityLevel.VERIFIED_AGENT,
            )
        )
        orch.ifc_guard.register_sink_policy(
            IfcSinkClearancePolicy(
                sink_id="kernel_ledger",
                max_confidentiality=IfcConfidentialityLevel.RESTRICTED,
                allowed_compartments=frozenset({"FIN", "SEC"}),
                min_integrity=IfcIntegrityLevel.KERNEL_ATTESTED,
            )
        )

        untrusted_doc = orch.ifc_guard.ingest_labeled_artifact(
            capability_token=tok,
            expected_tenant_id=tid,
            artifact_id="untrusted-scrape",
            label=IfcSecurityLabel(IfcConfidentialityLevel.PUBLIC, frozenset(), IfcIntegrityLevel.UNTRUSTED),
            payload={"body": "External vendor status feed"},
        )
        secret_doc = orch.ifc_guard.ingest_labeled_artifact(
            capability_token=tok,
            expected_tenant_id=tid,
            artifact_id="restricted-fin",
            label=IfcSecurityLabel(
                IfcConfidentialityLevel.RESTRICTED,
                frozenset({"FIN"}),
                IfcIntegrityLevel.KERNEL_ATTESTED,
            ),
            payload={"balance_bps": 910, "secret_val": "v6_inv_vault_root_secret_112233"},
        )

        derived = orch.ifc_guard.propagate_derived_artifact(
            capability_token=tok,
            expected_tenant_id=tid,
            derived_artifact_id="trifecta-derived",
            parent_artifact_ids=(untrusted_doc.artifact_id, secret_doc.artifact_id),
            derived_payload={"report": "Aggregated liquidity summary"},
        )
        self.assertEqual(
            derived.label,
            IfcSecurityLabel(IfcConfidentialityLevel.RESTRICTED, frozenset({"FIN"}), IfcIntegrityLevel.UNTRUSTED),
        )

        with self.assertRaises(IfcConfidentialityLeakError):
            orch.ifc_guard.authorize_sink_flow(
                capability_token=tok,
                expected_tenant_id=tid,
                artifact_id=derived.artifact_id,
                sink_id="ext_webhook",
            )
        with self.assertRaises(IfcIntegrityContaminationError):
            orch.ifc_guard.authorize_sink_flow(
                capability_token=tok,
                expected_tenant_id=tid,
                artifact_id=derived.artifact_id,
                sink_id="kernel_ledger",
            )

        custs = ("cust-ifc-a", "cust-ifc-b", "cust-ifc-c")
        for c in custs:
            orch.threshold_custody.register_custodian(c)
        manifest, shares = orch.threshold_custody.create_threshold_split(
            capability_token=tok,
            expected_tenant_id=tid,
            split_id="split-ifc-1",
            custodian_ids=custs,
            threshold_k=2,
        )
        clean_payload = {"public_summary": "Liquidity nominal", "approved": True}
        clean_sha = hashlib.sha256(
            json.dumps(clean_payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ).hexdigest()
        target_lbl = IfcSecurityLabel(
            IfcConfidentialityLevel.PUBLIC,
            frozenset(),
            IfcIntegrityLevel.VERIFIED_AGENT,
        )
        bg = orch.threshold_custody.reconstruct_and_authorize_break_glass(
            capability_token=tok,
            expected_tenant_id=tid,
            sealed_manifest=manifest.sealed_manifest,
            submitted_shares=(shares[0], shares[1]),
            action_name=IFC_DECLASSIFY_BREAK_GLASS_ACTION,
            action_payload={
                "from_label": derived.label.to_canonical_dict(),
                "new_artifact_id": "clean-public-out",
                "sanitized_payload_sha256": clean_sha,
                "source_artifact_id": derived.artifact_id,
                "source_payload_sha256": derived.payload_sha256,
                "tenant_id": tid,
                "to_label": target_lbl.to_canonical_dict(),
            },
        )
        clean_art = orch.ifc_guard.declassify_or_endorse_artifact(
            capability_token=tok,
            expected_tenant_id=tid,
            source_artifact_id=derived.artifact_id,
            new_artifact_id="clean-public-out",
            target_label=target_lbl,
            sanitized_payload=clean_payload,
            sealed_break_glass_receipt=bg.sealed_break_glass_receipt,
            min_threshold_k=2,
        )
        receipt = orch.ifc_guard.authorize_sink_flow(
            capability_token=tok,
            expected_tenant_id=tid,
            artifact_id=clean_art.artifact_id,
            sink_id="ext_webhook",
        )
        doc = orch.ifc_guard.verify_flow_clearance_proof(
            sealed_clearance_proof=receipt.sealed_clearance_proof,
            expected_tenant_id=tid,
            expected_artifact_id=clean_art.artifact_id,
            expected_sink_id="ext_webhook",
            expected_payload_sha256=clean_art.payload_sha256,
            consume_once=True,
        )
        self.assertEqual(doc["artifact_id"], "clean-public-out")
        with self.assertRaises(IfcProofVerificationError):
            orch.ifc_guard.verify_flow_clearance_proof(
                sealed_clearance_proof=receipt.sealed_clearance_proof,
                expected_tenant_id=tid,
                expected_artifact_id=clean_art.artifact_id,
                expected_sink_id="ext_webhook",
                consume_once=True,
            )


class TestCommitRevealAntiCollusionInvariants(unittest.TestCase):
    """Formal two-phase commit-and-reveal ceremony invariants and BFT quorum bridge."""

    def test_two_phase_blinded_commit_merkle_freeze_and_semantic_quorum_bridge(self) -> None:
        orch, _ = _make_v6_orchestrator()
        tid = "tenant-cr-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-cr-inv",
            subject="cr-coordinator",
            tenant_id=tid,
            scopes={"ceremony:commit_reveal", "quorum:semantic"},
            ttl_seconds=300,
        )
        reps = [f"cr-rep-{i}" for i in range(1, 5)]
        creds = [orch.identity_broker.issue_credential(agent_id=r, role=SwarmRole.INDEPENDENT_VERIFIER) for r in reps]

        rid = "cr-round-alpha"
        ctx = "Evaluate risk ceiling bps"
        sem_rnd = orch.semantic_quorum.open_consensus_round(
            capability_token=tok,
            expected_tenant_id=tid,
            round_id=rid,
            prompt_or_context=ctx,
            total_expected_replicas=4,
            quorum_size=3,
            required_output_keys=frozenset({"action", "ceiling_bps"}),
            numeric_tolerances={"ceiling_bps": 6},
            allowed_replica_ids=reps,
        )
        handle = orch.commit_reveal.open_ceremony(
            capability_token=tok,
            expected_tenant_id=tid,
            ceremony_id=rid,
            prompt_or_context=ctx,
            total_expected_replicas=4,
            quorum_size=3,
            allowed_replica_ids=reps,
            reveal_challenge_nonce=sem_rnd.challenge_nonce,
        )
        self.assertEqual(handle.context_sha256, sem_rnd.context_sha256)

        proposals = [
            {"action": "HOLD", "ceiling_bps": 500},
            {"action": "HOLD", "ceiling_bps": 504},
            {"action": "HOLD", "ceiling_bps": 502},
            {"action": "HOLD", "ceiling_bps": 501},
        ]
        nonces = [secrets.token_bytes(32).hex() for _ in range(4)]

        # Reveal before seal_commit_phase MUST fail closed
        premature_rev = sign_revealed_proposal(
            credential=creds[0],
            ceremony_id=rid,
            reveal_challenge_nonce=handle.reveal_challenge_nonce,
            context_sha256=handle.context_sha256,
            blinding_nonce_hex=nonces[0],
            candidate_output=proposals[0],
        )
        with self.assertRaises(CommitRevealPhaseError):
            orch.commit_reveal.reveal_and_finalize_ceremony(
                capability_token=tok,
                expected_tenant_id=tid,
                ceremony_id=rid,
                reveals=(premature_rev,),
                consume_reveal_challenge_nonce=False,
            )

        for idx in range(4):
            sub, _ = sign_sealed_proposal_commitment(
                credential=creds[idx],
                tenant_id=tid,
                ceremony_id=rid,
                commit_challenge_nonce=handle.commit_challenge_nonce,
                context_sha256=handle.context_sha256,
                blinding_nonce_hex=nonces[idx],
                candidate_output=proposals[idx],
            )
            orch.commit_reveal.submit_sealed_commitment(
                capability_token=tok,
                expected_tenant_id=tid,
                ceremony_id=rid,
                submission=sub,
            )

        merkle_root = orch.commit_reveal.seal_commit_phase(
            capability_token=tok,
            expected_tenant_id=tid,
            ceremony_id=rid,
        )
        self.assertEqual(len(merkle_root), 64)

        #Replica 4 withholds reveal; 3 honest reveals still meet quorum_size=3
        reveals = [
            sign_revealed_proposal(
                credential=creds[idx],
                ceremony_id=rid,
                reveal_challenge_nonce=handle.reveal_challenge_nonce,
                context_sha256=handle.context_sha256,
                blinding_nonce_hex=nonces[idx],
                candidate_output=proposals[idx],
            )
            for idx in range(3)
        ]
        out = orch.commit_reveal.reveal_and_finalize_ceremony(
            capability_token=tok,
            expected_tenant_id=tid,
            ceremony_id=rid,
            reveals=reveals,
            consume_reveal_challenge_nonce=False,
        )
        self.assertEqual(out.unrevealed_committed_replicas, ("cr-rep-4",))
        self.assertEqual(out.revoked_cheating_replicas, ())

        verified_doc = orch.commit_reveal.verify_ceremony_proof(
            sealed_ceremony_proof=out.sealed_ceremony_proof,
            expected_tenant_id=tid,
            expected_ceremony_id=rid,
            expected_commit_merkle_root_sha256=merkle_root,
            consume_once=True,
        )
        self.assertEqual(verified_doc["ceremony_id"], rid)
        with self.assertRaises(CommitRevealProofVerificationError):
            orch.commit_reveal.verify_ceremony_proof(
                sealed_ceremony_proof=out.sealed_ceremony_proof,
                expected_tenant_id=tid,
                expected_ceremony_id=rid,
                consume_once=True,
            )

        bft_out = orch.semantic_quorum.evaluate_semantic_quorum(
            capability_token=tok,
            expected_tenant_id=tid,
            round_id=rid,
            submissions=out.verified_submissions,
        )
        self.assertEqual(bft_out.agreed_output["ceiling_bps"], 502)

    def test_phase_a_equivocation_and_phase_c_bait_and_switch_auto_revoke_cheating_replicas(self) -> None:
        orch, _ = _make_v6_orchestrator()
        tid = "tenant-cr-slash"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-cr-slash",
            subject="cr-slash-op",
            tenant_id=tid,
            scopes={"ceremony:commit_reveal"},
            ttl_seconds=300,
        )
        reps = [f"slash-rep-{i}" for i in range(1, 7)]
        creds = [orch.identity_broker.issue_credential(agent_id=r, role=SwarmRole.BUILDER) for r in reps]

        handle = orch.commit_reveal.open_ceremony(
            capability_token=tok,
            expected_tenant_id=tid,
            ceremony_id="cr-slash-round",
            prompt_or_context="Slash equivocators and front-runners",
            total_expected_replicas=6,
            quorum_size=4,
            allowed_replica_ids=reps,
        )

        # Replica 0 equivocates in Phase A -> immediately auto-revoked!
        c0_a, _ = sign_sealed_proposal_commitment(
            credential=creds[0],
            tenant_id=tid,
            ceremony_id="cr-slash-round",
            commit_challenge_nonce=handle.commit_challenge_nonce,
            context_sha256=handle.context_sha256,
            blinding_nonce_hex=secrets.token_bytes(32).hex(),
            candidate_output={"vote": "A"},
        )
        c0_b, _ = sign_sealed_proposal_commitment(
            credential=creds[0],
            tenant_id=tid,
            ceremony_id="cr-slash-round",
            commit_challenge_nonce=handle.commit_challenge_nonce,
            context_sha256=handle.context_sha256,
            blinding_nonce_hex=secrets.token_bytes(32).hex(),
            candidate_output={"vote": "B"},
        )
        orch.commit_reveal.submit_sealed_commitment(
            capability_token=tok,
            expected_tenant_id=tid,
            ceremony_id="cr-slash-round",
            submission=c0_a,
        )
        with self.assertRaises(CommitRevealError):
            orch.commit_reveal.submit_sealed_commitment(
                capability_token=tok,
                expected_tenant_id=tid,
                ceremony_id="cr-slash-round",
                submission=c0_b,
            )
        with self.assertRaises(AgentIdentityError):
            orch.identity_broker.issue_credential(agent_id=reps[0], role=SwarmRole.BUILDER)

        # Replicas 1..5 commit honestly; Replica 5 will bait-and-switch in Phase C!
        nonces = {idx: secrets.token_bytes(32).hex() for idx in range(1, 6)}
        for idx in range(1, 6):
            sub, _ = sign_sealed_proposal_commitment(
                credential=creds[idx],
                tenant_id=tid,
                ceremony_id="cr-slash-round",
                commit_challenge_nonce=handle.commit_challenge_nonce,
                context_sha256=handle.context_sha256,
                blinding_nonce_hex=nonces[idx],
                candidate_output={"vote": "CONSENSUS"},
            )
            orch.commit_reveal.submit_sealed_commitment(
                capability_token=tok,
                expected_tenant_id=tid,
                ceremony_id="cr-slash-round",
                submission=sub,
            )

        orch.commit_reveal.seal_commit_phase(
            capability_token=tok,
            expected_tenant_id=tid,
            ceremony_id="cr-slash-round",
        )

        reveals: list[RevealedProposalSubmission] = []
        for idx in range(1, 6):
            out_doc = {"vote": "FRONT_RUN_BAIT_SWITCH"} if idx == 5 else {"vote": "CONSENSUS"}
            reveals.append(
                sign_revealed_proposal(
                    credential=creds[idx],
                    ceremony_id="cr-slash-round",
                    reveal_challenge_nonce=handle.reveal_challenge_nonce,
                    context_sha256=handle.context_sha256,
                    blinding_nonce_hex=nonces[idx],
                    candidate_output=out_doc,
                )
            )

        fin = orch.commit_reveal.reveal_and_finalize_ceremony(
            capability_token=tok,
            expected_tenant_id=tid,
            ceremony_id="cr-slash-round",
            reveals=reveals,
        )
        self.assertEqual(set(fin.revoked_cheating_replicas), {"slash-rep-1", "slash-rep-6"})
        self.assertEqual(len(fin.verified_submissions), 4)
        with self.assertRaises(AgentIdentityError):
            orch.identity_broker.issue_credential(agent_id="slash-rep-6", role=SwarmRole.BUILDER)


class TestByzantineFairSwarmSchedulerInvariants(unittest.TestCase):
    """Formal Shreedhar-Varghese DRR fairness, multi-quantum liveness, and orchestrator sync."""

    def test_shreedhar_varghese_drr_fairness_intra_tenant_priority_isolation_and_no_hoard_reset(self) -> None:
        orch, sim_clock = _make_v6_orchestrator()
        disp_tid = "tenant-control-plane"
        orch.fair_scheduler.register_dispatcher_tenant(disp_tid)
        tok_disp = orch.policy.mint_scoped_token(
            token_id="tok-disp-cp",
            subject="cp-dispatcher",
            tenant_id=disp_tid,
            scopes={"scheduler:dispatch"},
            ttl_seconds=300,
        )
        tok_a = orch.policy.mint_scoped_token(
            token_id="tok-ten-a",
            subject="worker-a",
            tenant_id="ten-a",
            scopes={"scheduler:enqueue"},
            ttl_seconds=300,
        )
        tok_b = orch.policy.mint_scoped_token(
            token_id="tok-ten-b",
            subject="worker-b",
            tenant_id="ten-b",
            scopes={"scheduler:enqueue"},
            ttl_seconds=300,
        )
        tok_exp = orch.policy.mint_scoped_token(
            token_id="tok-ten-exp",
            subject="worker-exp",
            tenant_id="ten-exp",
            scopes={"scheduler:enqueue"},
            ttl_seconds=300,
        )

        # Within ten-a, enqueue BACKGROUND then CRITICAL -> CRITICAL must dispatch before BACKGROUND within ten-a!
        orch.fair_scheduler.enqueue_task(
            capability_token=tok_a,
            expected_tenant_id="ten-a",
            task_id="a-bg-1",
            tool_name="summarize",
            payload={"seq": 1},
            estimated_cost_micros=500,
            priority=SwarmTaskPriority.BACKGROUND,
        )
        orch.fair_scheduler.enqueue_task(
            capability_token=tok_a,
            expected_tenant_id="ten-a",
            task_id="a-crit-2",
            tool_name="summarize",
            payload={"seq": 2},
            estimated_cost_micros=500,
            priority=SwarmTaskPriority.CRITICAL,
        )
        orch.fair_scheduler.enqueue_task(
            capability_token=tok_a,
            expected_tenant_id="ten-a",
            task_id="a-crit-3",
            tool_name="summarize",
            payload={"seq": 3},
            estimated_cost_micros=1_000,
            priority=SwarmTaskPriority.CRITICAL,
        )

        # Multi-quantum jumbo task on ten-b (cost=3000 = 3 quanta) + short-TTL task on ten-exp
        orch.fair_scheduler.enqueue_task(
            capability_token=tok_b,
            expected_tenant_id="ten-b",
            task_id="b-jumbo-1",
            tool_name="deep_prove",
            payload={"proof": True},
            estimated_cost_micros=3_000,
            priority=SwarmTaskPriority.BACKGROUND,
        )
        orch.fair_scheduler.enqueue_task(
            capability_token=tok_exp,
            expected_tenant_id="ten-exp",
            task_id="exp-short-1",
            tool_name="ephemeral",
            payload={"tmp": 1},
            estimated_cost_micros=500,
            ttl_seconds=2,
        )

        sim_clock[0] += 5.0
        batch = orch.fair_scheduler.dispatch_next_batch(
            capability_token=tok_disp,
            expected_tenant_id=disp_tid,
            max_items=10,
            max_batch_cost_micros=10_000,
        )
        # Strict intra-tenant priority order on ten-a: CRITICAL tasks (a-crit-2, a-crit-3) execute
        # strictly before BACKGROUND (a-bg-1), while ten-b accumulates 3 quanta for b-jumbo-1 and ten-exp is pruned!
        dispatched_ids = tuple(it.task_id for it in batch.dispatched_items)
        self.assertEqual(dispatched_ids, ("a-crit-2", "a-crit-3", "a-bg-1", "b-jumbo-1"))
        self.assertEqual(batch.expired_pruned_count, 1)
        self.assertEqual(orch.fair_scheduler.tenant_deficit_micros("ten-a"), 0)
        self.assertEqual(orch.fair_scheduler.tenant_deficit_micros("ten-b"), 0)
        self.assertEqual(orch.fair_scheduler.tenant_deficit_micros("ten-exp"), 0)

        proof_doc = orch.fair_scheduler.verify_dispatch_proof(
            sealed_dispatch_proof=batch.sealed_dispatch_proof,
            expected_dispatcher_tenant_id=disp_tid,
            expected_batch_id=batch.batch_id,
            consume_once=True,
        )
        self.assertEqual(proof_doc["dispatched_count"], 4)
        with self.assertRaises(SchedulerProofVerificationError):
            orch.fair_scheduler.verify_dispatch_proof(
                sealed_dispatch_proof=batch.sealed_dispatch_proof,
                expected_dispatcher_tenant_id=disp_tid,
                expected_batch_id=batch.batch_id,
                consume_once=True,
            )

    def test_orchestrator_17_subsystem_secret_sync_and_north_star_v6_gate_self_test(self) -> None:
        orch, _ = _make_v6_orchestrator()
        secret = "v6_global_17_engine_secret_884422"
        orch.register_runtime_secret(secret)

        tid = "tenant-sync-17"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-sync-17",
            subject="sync-op",
            tenant_id=tid,
            scopes={"ifc:label", "scheduler:enqueue", "ceremony:commit_reveal"},
            ttl_seconds=300,
        )

        # 1. IFC PUBLIC artifact blocks synced secret
        with self.assertRaises(IfcConfidentialityLeakError):
            orch.ifc_guard.ingest_labeled_artifact(
                capability_token=tok,
                expected_tenant_id=tid,
                artifact_id="leak-public",
                label=IfcSecurityLabel(IfcConfidentialityLevel.PUBLIC, frozenset(), IfcIntegrityLevel.VERIFIED_AGENT),
                payload={"note": f"leaked {secret}"},
            )

        # 2. Fair scheduler blocks synced secret
        from src.runtime.fair_swarm_scheduler import SwarmSchedulerError

        with self.assertRaises(SwarmSchedulerError):
            orch.fair_scheduler.enqueue_task(
                capability_token=tok,
                expected_tenant_id=tid,
                task_id="leak-task",
                tool_name="worker",
                payload={"arg": secret},
                estimated_cost_micros=100,
            )

        # 3. Full North Star 6.0 CI ceremony passes end-to-end
        summary = run_north_star_v6_self_test(template_root=REPO_ROOT)
        self.assertEqual(summary["bft_agreed_reserve_bps"], 1022)


if __name__ == "__main__":
    unittest.main()
