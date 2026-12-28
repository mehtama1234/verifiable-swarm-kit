"""Phase 5 Adversarial Red-Team Suite for verifiable-swarm-kit.

Attacks:
1. `AttenuatedDelegationAuthority` (`src/runtime/swarm_consensus.py`)
2. `VerificationQuorumGate` (`src/runtime/swarm_consensus.py`)
3. `encode_html_safe_json`, `build_cockpit_html`, `export_cockpit_file`, `main` (`scripts/export_proof_cockpit.py`)
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import tempfile
import threading
import unittest

from src.runtime.secure_gateway import RECEIPT_PURPOSE
from src.runtime.swarm_consensus import (
    AttestationVerdict,
    AttenuatedDelegationAuthority,
    DelegatedGrant,
    DelegationAttenuationError,
    QUORUM_CERTIFICATE_PURPOSE,
    QuorumDigestMismatchError,
    QuorumSybilError,
    QuorumVetoError,
    SwarmConsensusError,
    SwarmRole,
    VerificationQuorumGate,
)
from src.security.crypto_agility import CryptoAgileKeyRing
from src.security.policy import AuthorizationError, PolicyEngine
from src.security.provenance import PROVENANCE_PURPOSE
from src.telemetry.audit_chain import TamperEvidentAuditLog


POLICY_KEY = b"P" * 32
AUDIT_KEY = b"A" * 32
RING_KEY_A = b"K" * 32
RING_KEY_B = b"M" * 64
ARTIFACT_HASH = "a" * 64
BUNDLE_HASH = "b" * 64
STALE_HASH = "c" * 64


class RedTeamAttenuatedDelegationTests(unittest.TestCase):
    """40-thread budget-carving TOCTOU, cascading/out-of-band revocation, & sub-second TTL escalation."""

    def test_40_thread_toctou_budget_carving_zero_amplification(self) -> None:
        """40 concurrent threads carving 250 micros from a 1,000-micro root may mint at most 4 children."""
        now_box = [1_700_000_000.0]
        policy = PolicyEngine(POLICY_KEY, clock=lambda: now_box[0])
        authority = AttenuatedDelegationAuthority(policy_engine=policy, clock=lambda: now_box[0])

        root = authority.create_root_grant(
            subject="coord-root",
            tenant_id="tenant-swarm",
            scopes={"docs:read", "tools:search"},
            ttl_seconds=300,
            token_id="root-toctou",
            budget_micros=1_000,
        )

        barrier = threading.Barrier(40)
        minted: list[DelegatedGrant] = []
        rejected = 0
        unexpected: list[BaseException] = []
        lock = threading.Lock()

        def worker(idx: int) -> None:
            nonlocal rejected
            try:
                barrier.wait(timeout=5.0)
                child = authority.delegate_subagent(
                    parent_token=root.token,
                    expected_tenant_id="tenant-swarm",
                    child_subject=f"subagent-{idx}",
                    child_token_id=f"child-toctou-{idx}",
                    requested_scopes={"docs:read"},
                    requested_ttl_seconds=120,
                    carved_budget_micros=250,
                )
                with lock:
                    minted.append(child)
            except DelegationAttenuationError:
                with lock:
                    rejected += 1
            except BaseException as exc:  # pragma: no cover
                with lock:
                    unexpected.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(40)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        self.assertEqual(unexpected, [])
        self.assertEqual(len(minted), 4, "Budget amplification! More than 4 x 250-micro children minted.")
        self.assertEqual(rejected, 36)
        self.assertEqual(authority.remaining_budget("root-toctou"), 0)
        total_system_remaining = authority.remaining_budget("root-toctou") + sum(
            authority.remaining_budget(c.token_id) for c in minted
        )
        self.assertEqual(total_system_remaining, 1_000)

    def test_40_thread_concurrent_consume_and_revoke_cascade_race(self) -> None:
        """Concurrent spend + delegation raced against revoke_cascade must conserve budget and kill all descendants."""
        now_box = [1_700_000_000.0]
        policy = PolicyEngine(POLICY_KEY, clock=lambda: now_box[0])
        authority = AttenuatedDelegationAuthority(policy_engine=policy, clock=lambda: now_box[0])

        # Phase 1: 40 threads attacking a 400-micro grandchild grant (50 micros each -> max 8 succeed)
        root = authority.create_root_grant(
            subject="root",
            tenant_id="t1",
            scopes={"tools:run"},
            ttl_seconds=300,
            token_id="root-spend",
            budget_micros=1_000,
        )
        child = authority.delegate_subagent(
            parent_token=root.token,
            expected_tenant_id="t1",
            child_subject="child",
            child_token_id="child-spend",
            requested_scopes={"tools:run"},
            requested_ttl_seconds=200,
            carved_budget_micros=400,
        )

        barrier1 = threading.Barrier(40)
        spent_count = 0
        exhausted_count = 0
        lock = threading.Lock()

        def spender() -> None:
            nonlocal spent_count, exhausted_count
            barrier1.wait(timeout=5.0)
            try:
                authority.consume_grant_budget(
                    token=child.token,
                    expected_tenant_id="t1",
                    required_scope="tools:run",
                    cost_micros=50,
                )
                with lock:
                    spent_count += 1
            except DelegationAttenuationError:
                with lock:
                    exhausted_count += 1

        threads1 = [threading.Thread(target=spender) for _ in range(40)]
        for t in threads1:
            t.start()
        for t in threads1:
            t.join(timeout=10.0)

        self.assertEqual(spent_count, 8)
        self.assertEqual(exhausted_count, 32)
        self.assertEqual(authority.remaining_budget("child-spend"), 0)

        # Phase 2: Race 39 delegators/spenders against 1 thread firing revoke_cascade on the root
        root2 = authority.create_root_grant(
            subject="root2",
            tenant_id="t1",
            scopes={"tools:run"},
            ttl_seconds=300,
            token_id="root-race",
            budget_micros=2_000,
        )
        child2 = authority.delegate_subagent(
            parent_token=root2.token,
            expected_tenant_id="t1",
            child_subject="child2",
            child_token_id="child-race",
            requested_scopes={"tools:run"},
            requested_ttl_seconds=200,
            carved_budget_micros=1_500,
        )

        barrier2 = threading.Barrier(40)
        minted_grandchildren: list[DelegatedGrant] = []
        total_consumed = 0

        def race_worker(idx: int) -> None:
            nonlocal total_consumed
            barrier2.wait(timeout=5.0)
            if idx == 0:
                authority.revoke_cascade("root-race")
                return
            if idx % 2 == 0:
                try:
                    gc = authority.delegate_subagent(
                        parent_token=child2.token,
                        expected_tenant_id="t1",
                        child_subject=f"gc-{idx}",
                        child_token_id=f"gc-race-{idx}",
                        requested_scopes={"tools:run"},
                        requested_ttl_seconds=100,
                        carved_budget_micros=50,
                    )
                    with lock:
                        minted_grandchildren.append(gc)
                except (AuthorizationError, DelegationAttenuationError):
                    pass
            else:
                try:
                    authority.consume_grant_budget(
                        token=child2.token,
                        expected_tenant_id="t1",
                        required_scope="tools:run",
                        cost_micros=50,
                    )
                    with lock:
                        total_consumed += 50
                except (AuthorizationError, DelegationAttenuationError):
                    pass

        threads2 = [threading.Thread(target=race_worker, args=(i,)) for i in range(40)]
        for t in threads2:
            t.start()
        for t in threads2:
            t.join(timeout=10.0)

        self.assertLessEqual(total_consumed, 1_500)
        # After revoke_cascade completes, neither root2, child2, nor ANY concurrently minted grandchild may operate!
        for dead_grant in [root2, child2, *minted_grandchildren]:
            with self.assertRaises(AuthorizationError):
                authority.consume_grant_budget(
                    token=dead_grant.token,
                    expected_tenant_id="t1",
                    required_scope="tools:run",
                    cost_micros=1,
                )

    def test_out_of_band_policy_engine_parent_revocation_blocks_descendant_spend_and_delegation(self) -> None:
        """If PolicyEngine revokes a parent/root token directly (e.g. Canary tripwire), all descendants must fail."""
        now_box = [1_700_000_000.0]
        policy = PolicyEngine(POLICY_KEY, clock=lambda: now_box[0])
        authority = AttenuatedDelegationAuthority(policy_engine=policy, clock=lambda: now_box[0])

        root = authority.create_root_grant(
            subject="root-agent",
            tenant_id="tenant-1",
            scopes={"tools:read", "tools:write"},
            ttl_seconds=300,
            token_id="root-oob",
            budget_micros=1_000,
        )
        child = authority.delegate_subagent(
            parent_token=root.token,
            expected_tenant_id="tenant-1",
            child_subject="child-agent",
            child_token_id="child-oob",
            requested_scopes={"tools:read"},
            requested_ttl_seconds=200,
            carved_budget_micros=500,
        )
        grandchild = authority.delegate_subagent(
            parent_token=child.token,
            expected_tenant_id="tenant-1",
            child_subject="grandchild-agent",
            child_token_id="grandchild-oob",
            requested_scopes={"tools:read"},
            requested_ttl_seconds=100,
            carved_budget_micros=200,
        )

        # Out-of-band revocation directly on PolicyEngine (exact behavior of CanaryTripwireRegistry!)
        policy.revoke_token("root-oob")

        with self.subTest(case="descendant_consume_grant_budget_blocked_when_root_revoked_in_policy"):
            with self.assertRaises(
                AuthorizationError,
                msg="Grandchild continued spending budget after root ancestor was revoked in PolicyEngine!",
            ):
                authority.consume_grant_budget(
                    token=grandchild.token,
                    expected_tenant_id="tenant-1",
                    required_scope="tools:read",
                    cost_micros=10,
                )

        with self.subTest(case="descendant_sub_delegation_blocked_when_root_revoked_in_policy"):
            with self.assertRaises(
                AuthorizationError,
                msg="Child spawned a new subagent after root ancestor was revoked in PolicyEngine!",
            ):
                authority.delegate_subagent(
                    parent_token=child.token,
                    expected_tenant_id="tenant-1",
                    child_subject="rogue-spawn",
                    child_token_id="great-grandchild-oob",
                    requested_scopes={"tools:read"},
                    requested_ttl_seconds=50,
                    carved_budget_micros=50,
                )

    def test_subsecond_clock_boundary_and_clock_rollback_cannot_escalate_child_ttl_past_parent(self) -> None:
        """Child bearer token expiration must NEVER exceed parent.expires_at across sub-second boundaries or rollbacks."""
        with self.subTest(case="subsecond_boundary_crossing_during_delegate_subagent"):
            # Root minted at t=1000.0 with ttl=10 -> parent expires strictly at t=1010.
            # At t=1000.95, clock ticks by +0.05s on each read (crossing 1000.95 -> 1001.00 -> 1001.05).
            ticks = iter([1000.0, 1000.0, 1000.0, 1000.90, 1000.95, 1001.05, 1010.5, 1010.5])
            last_val = [1000.0]

            def stepping_clock() -> float:
                try:
                    last_val[0] = next(ticks)
                except StopIteration:
                    pass
                return last_val[0]

            policy = PolicyEngine(POLICY_KEY, clock=stepping_clock)
            authority = AttenuatedDelegationAuthority(policy_engine=policy, clock=stepping_clock)
            root = authority.create_root_grant(
                subject="root",
                tenant_id="t1",
                scopes={"docs:read"},
                ttl_seconds=10,
                token_id="root-subsec",
                budget_micros=500,
            )
            self.assertEqual(root.expires_at, 1010)

            child: DelegatedGrant | None = None
            try:
                child = authority.delegate_subagent(
                    parent_token=root.token,
                    expected_tenant_id="t1",
                    child_subject="child",
                    child_token_id="child-subsec",
                    requested_scopes={"docs:read"},
                    requested_ttl_seconds=10,
                    carved_budget_micros=100,
                )
            except DelegationAttenuationError:
                # Rejecting requested_ttl_seconds=10 when <10.0s remain on parent is secure!
                pass

            if child is not None:
                self.assertLessEqual(child.expires_at, root.expires_at)
                # Advance to t=1010.5 (parent is now EXPIRED!). Child bearer token MUST ALSO be expired!
                last_val[0] = 1010.5
                with self.assertRaises(
                    AuthorizationError,
                    msg="Child JWT remained valid in PolicyEngine at t=1010.5 after parent expired at t=1010!",
                ):
                    policy.authorize(
                        token=child.token,
                        expected_tenant_id="t1",
                        required_scope="docs:read",
                    )

        with self.subTest(case="clock_rollback_cannot_mint_child_exceeding_parent_ttl"):
            now_box = [1_000.0]
            policy2 = PolicyEngine(POLICY_KEY, clock=lambda: now_box[0])
            authority2 = AttenuatedDelegationAuthority(policy_engine=policy2, clock=lambda: now_box[0])
            root2 = authority2.create_root_grant(
                subject="root",
                tenant_id="t1",
                scopes={"docs:read"},
                ttl_seconds=20,
                token_id="root-rb",
                budget_micros=500,
            )
            # Roll clock backward by 4s (within PolicyEngine's 5s iat skew tolerance) and ask for 24s (> parent's 20s!)
            now_box[0] = 996.0
            with self.assertRaises((DelegationAttenuationError, AuthorizationError, ValueError)):
                authority2.delegate_subagent(
                    parent_token=root2.token,
                    expected_tenant_id="t1",
                    child_subject="child",
                    child_token_id="child-rb",
                    requested_scopes={"docs:read"},
                    requested_ttl_seconds=24,
                    carved_budget_micros=100,
                )

    def test_type_confusion_scope_escalation_and_cross_tenant_replay_blocked(self) -> None:
        now_box = [1_700_000_000.0]
        policy = PolicyEngine(POLICY_KEY, clock=lambda: now_box[0])
        authority = AttenuatedDelegationAuthority(policy_engine=policy, clock=lambda: now_box[0])

        with self.assertRaises((ValueError, TypeError)):
            authority.create_root_grant(
                subject="r",
                tenant_id="t1",
                scopes="admin",  # type: ignore[arg-type]
                ttl_seconds=60,
                token_id="r-str",
                budget_micros=100,
            )
        with self.assertRaises((ValueError, TypeError)):
            authority.create_root_grant(
                subject="r",
                tenant_id="t1",
                scopes={"read"},
                ttl_seconds=60,
                token_id="r-bool",
                budget_micros=True,  # type: ignore[arg-type]
            )

        root = authority.create_root_grant(
            subject="r",
            tenant_id="tenant-a",
            scopes={"docs:read"},
            ttl_seconds=120,
            token_id="root-valid",
            budget_micros=200,
        )

        # Cross-tenant replay
        with self.assertRaises(AuthorizationError):
            authority.delegate_subagent(
                parent_token=root.token,
                expected_tenant_id="tenant-b",
                child_subject="c",
                child_token_id="c-cross",
                requested_scopes={"docs:read"},
                requested_ttl_seconds=60,
                carved_budget_micros=50,
            )

        # Scope escalation must deterministically raise DelegationAttenuationError regardless of PYTHONHASHSEED!
        with self.subTest(case="scope_escalation_deterministic_delegation_attenuation_error"):
            with self.assertRaises(DelegationAttenuationError):
                authority.delegate_subagent(
                    parent_token=root.token,
                    expected_tenant_id="tenant-a",
                    child_subject="c",
                    child_token_id="c-esc",
                    requested_scopes={"docs:read", "docs:admin"},
                    requested_ttl_seconds=60,
                    carved_budget_micros=50,
                )

        for bad_val in (True, False, 0, -10):
            with self.subTest(bad_ttl_val=repr(bad_val)):
                with self.assertRaises((DelegationAttenuationError, ValueError)):
                    authority.delegate_subagent(
                        parent_token=root.token,
                        expected_tenant_id="tenant-a",
                        child_subject="c",
                        child_token_id="c-bad",
                        requested_scopes={"docs:read"},
                        requested_ttl_seconds=bad_val,  # type: ignore[arg-type]
                        carved_budget_micros=50,
                    )


class RedTeamVerificationQuorumTests(unittest.TestCase):
    """Case-variant Sybil self-approval, veto suppression, flood DoS, key revocation & forged cert roles."""

    def _new_gate(self) -> tuple[VerificationQuorumGate, CryptoAgileKeyRing, TamperEvidentAuditLog]:
        ring = CryptoAgileKeyRing(minimum_algorithm="HMAC-SHA256")
        ring.add_key(kid="q-k1", key_material=RING_KEY_A, algorithm="HMAC-SHA256", make_active=True)
        audit = TamperEvidentAuditLog(AUDIT_KEY, clock=lambda: 100.0)
        gate = VerificationQuorumGate(keyring=ring, audit_log=audit)
        return gate, ring, audit

    def test_case_folding_sybil_self_approval_blocked(self) -> None:
        """One agent varying uppercase/lowercase ('agent-alpha' vs 'Agent-Alpha' vs 'AGENT-ALPHA') must trip QuorumSybilError."""
        gate, _, _ = self._new_gate()
        a_build = gate.sign_attestation(
            proposal_id="prop-sybil",
            agent_id="agent-alpha",
            role=SwarmRole.BUILDER,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH,
            proof_bundle_sha256=BUNDLE_HASH,
            evidence_summary="Built feature implementation diff.",
        )
        a_ver = gate.sign_attestation(
            proposal_id="prop-sybil",
            agent_id="Agent-Alpha",
            role=SwarmRole.INDEPENDENT_VERIFIER,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH,
            proof_bundle_sha256=BUNDLE_HASH,
            evidence_summary="Verified invariants independently.",
        )
        a_rt = gate.sign_attestation(
            proposal_id="prop-sybil",
            agent_id="AGENT-ALPHA",
            role=SwarmRole.ADVERSARIAL_REDTEAM,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH,
            proof_bundle_sha256=BUNDLE_HASH,
            evidence_summary="Executed adversarial attack suite.",
        )

        with self.assertRaises(
            QuorumSybilError,
            msg="Single agent self-approved all 3 BFT roles using case-variant agent_ids!",
        ):
            gate.evaluate_quorum(
                proposal_id="prop-sybil",
                expected_artifact_sha256=ARTIFACT_HASH,
                expected_proof_bundle_sha256=BUNDLE_HASH,
                sealed_attestations=[a_build, a_ver, a_rt],
            )

    def test_authentic_veto_cannot_be_masked_or_audit_suppressed_by_prepended_noise(self) -> None:
        """Prepending a Sybil duplicate or stale-digest attestation before a valid REJECT veto must NOT suppress QuorumVetoError or QUORUM_RELEASE_VETOED audit logging."""
        b_ok = lambda g: g.sign_attestation(
            proposal_id="prop-veto",
            agent_id="builder-1",
            role=SwarmRole.BUILDER,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH,
            proof_bundle_sha256=BUNDLE_HASH,
            evidence_summary="Builder candidate release artifact.",
        )
        v_ok = lambda g: g.sign_attestation(
            proposal_id="prop-veto",
            agent_id="verifier-1",
            role=SwarmRole.INDEPENDENT_VERIFIER,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH,
            proof_bundle_sha256=BUNDLE_HASH,
            evidence_summary="Verifier invariant checks green.",
        )
        rt_veto = lambda g: g.sign_attestation(
            proposal_id="prop-veto",
            agent_id="redteam-1",
            role=SwarmRole.ADVERSARIAL_REDTEAM,
            verdict=AttestationVerdict.REJECT,
            artifact_sha256=ARTIFACT_HASH,
            proof_bundle_sha256=BUNDLE_HASH,
            evidence_summary="CRITICAL SSRF bypass confirmed in candidate diff.",
        )

        with self.subTest(case="veto_buried_after_sybil_duplicate"):
            gate1, _, audit1 = self._new_gate()
            dup_builder = b_ok(gate1)
            with self.assertRaises(
                QuorumVetoError,
                msg="Prepended duplicate Sybil attestation masked QuorumVetoError and suppressed veto audit log!",
            ):
                gate1.evaluate_quorum(
                    proposal_id="prop-veto",
                    expected_artifact_sha256=ARTIFACT_HASH,
                    expected_proof_bundle_sha256=BUNDLE_HASH,
                    sealed_attestations=[dup_builder, dup_builder, v_ok(gate1), rt_veto(gate1)],
                )
            self.assertTrue(any(e.action == "QUORUM_RELEASE_VETOED" for e in audit1.snapshot()))

        with self.subTest(case="veto_buried_after_stale_digest_attestation"):
            gate2, _, audit2 = self._new_gate()
            stale_att = gate2.sign_attestation(
                proposal_id="prop-veto",
                agent_id="verifier-stale",
                role=SwarmRole.INDEPENDENT_VERIFIER,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=STALE_HASH,
                proof_bundle_sha256=BUNDLE_HASH,
                evidence_summary="Attestation from old stale commit.",
            )
            with self.assertRaises(
                QuorumVetoError,
                msg="Prepended stale-digest attestation masked QuorumVetoError and suppressed veto audit log!",
            ):
                gate2.evaluate_quorum(
                    proposal_id="prop-veto",
                    expected_artifact_sha256=ARTIFACT_HASH,
                    expected_proof_bundle_sha256=BUNDLE_HASH,
                    sealed_attestations=[stale_att, b_ok(gate2), v_ok(gate2), rt_veto(gate2)],
                )
            self.assertTrue(any(e.action == "QUORUM_RELEASE_VETOED" for e in audit2.snapshot()))

        with self.subTest(case="cross_proposal_veto_replay_rejected_as_digest_mismatch"):
            gate3, _, audit3 = self._new_gate()
            other_prop_veto = gate3.sign_attestation(
                proposal_id="prop-OTHER",
                agent_id="redteam-old",
                role=SwarmRole.ADVERSARIAL_REDTEAM,
                verdict=AttestationVerdict.REJECT,
                artifact_sha256=ARTIFACT_HASH,
                proof_bundle_sha256=BUNDLE_HASH,
                evidence_summary="Veto belonging to a different proposal.",
            )
            rt_approve = gate3.sign_attestation(
                proposal_id="prop-veto",
                agent_id="redteam-1",
                role=SwarmRole.ADVERSARIAL_REDTEAM,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ARTIFACT_HASH,
                proof_bundle_sha256=BUNDLE_HASH,
                evidence_summary="All red-team checks passed for prop-veto.",
            )
            with self.assertRaises(QuorumDigestMismatchError):
                gate3.evaluate_quorum(
                    proposal_id="prop-veto",
                    expected_artifact_sha256=ARTIFACT_HASH,
                    expected_proof_bundle_sha256=BUNDLE_HASH,
                    sealed_attestations=[b_ok(gate3), v_ok(gate3), rt_approve, other_prop_veto],
                )
            self.assertFalse(any(e.action == "QUORUM_RELEASE_VETOED" for e in audit3.snapshot()))

    def test_volumetric_attestation_flood_and_bool_thresholds_rejected(self) -> None:
        gate, _, _ = self._new_gate()
        att = gate.sign_attestation(
            proposal_id="prop-dos",
            agent_id="builder-1",
            role=SwarmRole.BUILDER,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH,
            proof_bundle_sha256=BUNDLE_HASH,
            evidence_summary="Valid single builder attestation.",
        )

        with self.assertRaises((ValueError, TypeError)):
            gate.evaluate_quorum(
                proposal_id="prop-dos",
                expected_artifact_sha256=ARTIFACT_HASH,
                expected_proof_bundle_sha256=BUNDLE_HASH,
                sealed_attestations=[att],
                min_verifiers=True,  # type: ignore[arg-type]
            )
        with self.assertRaises((ValueError, TypeError)):
            gate.evaluate_quorum(
                proposal_id="prop-dos",
                expected_artifact_sha256=ARTIFACT_HASH,
                expected_proof_bundle_sha256=BUNDLE_HASH,
                sealed_attestations=[att],
                min_redteam=True,  # type: ignore[arg-type]
            )

        # 300 valid distinct-agent attestations must be rejected up front by a bounded MAX_ATTESTATIONS cap
        flood_batch = [
            gate.sign_attestation(
                proposal_id="prop-dos",
                agent_id=f"builder-flood-{i}",
                role=SwarmRole.BUILDER,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ARTIFACT_HASH,
                proof_bundle_sha256=BUNDLE_HASH,
                evidence_summary="Flooding valid builder attestations.",
            )
            for i in range(300)
        ] + [
            gate.sign_attestation(
                proposal_id="prop-dos",
                agent_id="verifier-ok",
                role=SwarmRole.INDEPENDENT_VERIFIER,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ARTIFACT_HASH,
                proof_bundle_sha256=BUNDLE_HASH,
                evidence_summary="Valid verifier attestation.",
            ),
            gate.sign_attestation(
                proposal_id="prop-dos",
                agent_id="redteam-ok",
                role=SwarmRole.ADVERSARIAL_REDTEAM,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=ARTIFACT_HASH,
                proof_bundle_sha256=BUNDLE_HASH,
                evidence_summary="Valid redteam attestation.",
            ),
        ]
        with self.assertRaises(
            (SwarmConsensusError, ValueError),
            msg="evaluate_quorum accepted an unbounded 302-attestation batch (CPU/certificate amplification DoS)!",
        ):
            gate.evaluate_quorum(
                proposal_id="prop-dos",
                expected_artifact_sha256=ARTIFACT_HASH,
                expected_proof_bundle_sha256=BUNDLE_HASH,
                sealed_attestations=flood_batch,
            )

    def test_key_rotation_revocation_cross_purpose_and_forged_certificate_role_invariants(self) -> None:
        gate, ring, _ = self._new_gate()

        # Builder signs under q-k1 (HMAC-SHA256); then keyring rotates to q-k2 (HMAC-SHA512)
        b_att = gate.sign_attestation(
            proposal_id="prop-rot",
            agent_id="builder-1",
            role=SwarmRole.BUILDER,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH,
            proof_bundle_sha256=BUNDLE_HASH,
            evidence_summary="Signed before key rotation.",
        )
        ring.rotate_active_key(new_kid="q-k2", new_key_material=RING_KEY_B, algorithm="HMAC-SHA512")
        v_att = gate.sign_attestation(
            proposal_id="prop-rot",
            agent_id="verifier-1",
            role=SwarmRole.INDEPENDENT_VERIFIER,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH,
            proof_bundle_sha256=BUNDLE_HASH,
            evidence_summary="Signed after key rotation to SHA-512.",
        )
        rt_att = gate.sign_attestation(
            proposal_id="prop-rot",
            agent_id="redteam-1",
            role=SwarmRole.ADVERSARIAL_REDTEAM,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH,
            proof_bundle_sha256=BUNDLE_HASH,
            evidence_summary="Red-team signed under SHA-512.",
        )

        # Succeeds while q-k1 is VERIFY_ONLY
        decision = gate.evaluate_quorum(
            proposal_id="prop-rot",
            expected_artifact_sha256=ARTIFACT_HASH,
            expected_proof_bundle_sha256=BUNDLE_HASH,
            sealed_attestations=[b_att, v_att, rt_att],
        )
        gate.verify_release_certificate(
            sealed_certificate=decision.sealed_certificate,
            expected_proposal_id="prop-rot",
            expected_artifact_sha256=ARTIFACT_HASH,
            expected_proof_bundle_sha256=BUNDLE_HASH,
        )

        # Revoking q-k1 MUST reject b_att in any subsequent quorum evaluation
        ring.revoke_key("q-k1")
        with self.assertRaises(SwarmConsensusError):
            gate.evaluate_quorum(
                proposal_id="prop-rot",
                expected_artifact_sha256=ARTIFACT_HASH,
                expected_proof_bundle_sha256=BUNDLE_HASH,
                sealed_attestations=[b_att, v_att, rt_att],
            )

        # Cross-purpose envelopes from RECEIPT_PURPOSE or PROVENANCE_PURPOSE must fail
        for wrong_purpose in (RECEIPT_PURPOSE, PROVENANCE_PURPOSE):
            forged = ring.seal(
                payload=json.dumps(
                    {
                        "schema": "quorum-release-certificate-v1",
                        "proposal_id": "prop-rot",
                        "artifact_sha256": ARTIFACT_HASH,
                        "proof_bundle_sha256": BUNDLE_HASH,
                    }
                ).encode("utf-8"),
                purpose=wrong_purpose,
            )
            with self.assertRaises(SwarmConsensusError):
                gate.verify_release_certificate(
                    sealed_certificate=forged,
                    expected_proposal_id="prop-rot",
                    expected_artifact_sha256=ARTIFACT_HASH,
                    expected_proof_bundle_sha256=BUNDLE_HASH,
                )

        # Certificate payloads missing required roles or containing overlapping Sybil roles must be rejected!
        bad_cert_docs = {
            "empty_verifiers_list": {
                "schema": "quorum-release-certificate-v1",
                "proposal_id": "prop-rot",
                "artifact_sha256": ARTIFACT_HASH,
                "proof_bundle_sha256": BUNDLE_HASH,
                "builder_agents": ["b1"],
                "verifier_agents": [],
                "redteam_agents": ["rt1"],
            },
            "sybil_overlap_in_certificate": {
                "schema": "quorum-release-certificate-v1",
                "proposal_id": "prop-rot",
                "artifact_sha256": ARTIFACT_HASH,
                "proof_bundle_sha256": BUNDLE_HASH,
                "builder_agents": ["same-agent"],
                "verifier_agents": ["Same-Agent"],
                "redteam_agents": ["rt1"],
            },
        }
        for label, bad_doc in bad_cert_docs.items():
            with self.subTest(cert_tamper=label):
                bad_cert = ring.seal(
                    payload=json.dumps(bad_doc).encode("utf-8"),
                    purpose=QUORUM_CERTIFICATE_PURPOSE,
                )
                with self.assertRaises(
                    SwarmConsensusError,
                    msg=f"verify_release_certificate accepted invalid BFT role list ({label})!",
                ):
                    gate.verify_release_certificate(
                        sealed_certificate=bad_cert,
                        expected_proposal_id="prop-rot",
                        expected_artifact_sha256=ARTIFACT_HASH,
                        expected_proof_bundle_sha256=BUNDLE_HASH,
                    )

        # Revoking q-k2 invalidates previously minted release certificate
        ring.revoke_key("q-k2")
        with self.assertRaises(SwarmConsensusError):
            gate.verify_release_certificate(
                sealed_certificate=decision.sealed_certificate,
                expected_proposal_id="prop-rot",
                expected_artifact_sha256=ARTIFACT_HASH,
                expected_proof_bundle_sha256=BUNDLE_HASH,
            )


class RedTeamProofCockpitExporterTests(unittest.TestCase):
    """Stored XSS breakout payloads, dangling/nested symlinks, bool flags, and AST/drift gate enforcement."""

    def _create_mini_repo(self, root: Path, *, summary_override: str | None = None) -> Path:
        (root / "src").mkdir(parents=True, exist_ok=True)
        (root / "scripts").mkdir(parents=True, exist_ok=True)
        (root / "tests").mkdir(parents=True, exist_ok=True)

        (root / "src" / "core.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
        (root / "tests" / "test_inv.py").write_text(
            "import unittest\n"
            "from src.core import add\n\n"
            "class CoreInvTests(unittest.TestCase):\n"
            "    def test_add(self) -> None:\n"
            "        self.assertEqual(add(2, 3), 5)\n",
            encoding="utf-8",
        )
        (root / "tests" / "test_rt.py").write_text(
            "import unittest\n"
            "from src.core import add\n\n"
            "class CoreRtTests(unittest.TestCase):\n"
            "    def test_neg(self) -> None:\n"
            "        self.assertEqual(add(-2, 2), 0)\n",
            encoding="utf-8",
        )

        xss_summary = (
            summary_override
            or "Summary </script><script>window.XSS=1</script> <!-- comment --> ]]> "
            "<img src=x onerror=alert(1)> \u2028 \u2029 & safe tail padding."
        )
        bundle = {
            "schema_version": "1.0",
            "blast_radius": {
                "summary": xss_summary,
                "fail_mode": "FAIL_CLOSED",
                "protected_modules": ["src/core.py"],
            },
            "invariants": [
                {
                    "id": "INV-XSS-1",
                    "statement": "Invariant with </script><svg onload=alert(1)> and \u2028 line separator.",
                    "verified_by_tests": ["tests/test_inv.py::CoreInvTests.test_add"],
                }
            ],
            "adversarial_findings": [
                {
                    "attack_vector": "Vector </script><img src=x onerror=alert(2)>",
                    "mitigation": "Mitigation <!-- breakout --> ]]> \u2029 escaped via textContent.",
                    "verified_by_tests": ["tests/test_rt.py::CoreRtTests.test_neg"],
                }
            ],
            "rollback_plan": {
                "max_recovery_seconds": 30,
                "commands": ["git revert HEAD && echo '</script><script>alert(3)</script>'"],
            },
        }
        bundle_path = root / "PROOF_BUNDLE.json"
        bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
        return bundle_path

    def test_stored_xss_script_breakout_neutralized_and_json_roundtrips(self) -> None:
        from scripts.export_proof_cockpit import build_cockpit_html

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle_path = self._create_mini_repo(root)
            html = build_cockpit_html(
                repo_root=root,
                bundle_path=bundle_path,
                chaos_seed=7,
                chaos_steps=25,
            )

            # Extract embedded JSON block; if any unescaped </script> existed, regex stops early and JSON.parse fails!
            match = re.search(
                r'<script id="cockpit-data" type="application/json">(.*?)</script>',
                html,
                flags=re.DOTALL | re.IGNORECASE,
            )
            self.assertIsNotNone(match)
            assert match is not None
            embedded_json = match.group(1)

            self.assertNotIn("</script", embedded_json.lower())
            self.assertNotIn("<!--", embedded_json)
            self.assertNotIn("<img", embedded_json.lower())
            self.assertNotIn("\u2028", embedded_json)
            self.assertNotIn("\u2029", embedded_json)
            self.assertNotIn("innerHTML", html)
            self.assertNotIn("outerHTML", html)
            self.assertNotIn("insertAdjacentHTML", html)
            self.assertNotIn("document.write", html)

            parsed = json.loads(embedded_json)
            self.assertIn("</script><script>window.XSS=1</script>", parsed["bundle"]["blast_radius"]["summary"])
            self.assertIn("\u2028", parsed["bundle"]["blast_radius"]["summary"])

    def test_symlinks_dangling_parents_bool_args_drift_and_ast_policy_violations_blocked(self) -> None:
        from scripts.export_proof_cockpit import (
            CockpitExportError,
            build_cockpit_html,
            export_cockpit_file,
            main as cockpit_main,
        )

        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as ext_tmp:
            root = Path(tmp)
            outside = Path(ext_tmp)
            bundle_path = self._create_mini_repo(root)

            # 1. Bool arguments for chaos_seed / chaos_steps must raise ValueError
            with self.subTest(case="bool_seed_and_steps_rejected"):
                with self.assertRaises((ValueError, TypeError)):
                    build_cockpit_html(repo_root=root, bundle_path=bundle_path, chaos_seed=True, chaos_steps=10)
                with self.assertRaises((ValueError, TypeError)):
                    build_cockpit_html(repo_root=root, bundle_path=bundle_path, chaos_seed=1, chaos_steps=True)

            # 2. Direct symlinked output file
            with self.subTest(case="direct_symlink_output_file"):
                victim_file = outside / "victim.html"
                victim_file.write_text("ORIGINAL", encoding="utf-8")
                sym_out = root / "sym_out.html"
                os.symlink(victim_file, sym_out)
                with self.assertRaises(CockpitExportError):
                    export_cockpit_file(
                        repo_root=root,
                        bundle_path=bundle_path,
                        output_path=sym_out,
                        chaos_steps=10,
                    )
                self.assertEqual(victim_file.read_text(encoding="utf-8"), "ORIGINAL")

            # 3. Symlinked parent directory with non-existent nested subdirectory
            with self.subTest(case="symlinked_parent_with_nonexistent_child_subdir"):
                sym_dir = root / "sym_dir"
                os.symlink(outside, sym_dir)
                with self.assertRaises(CockpitExportError):
                    export_cockpit_file(
                        repo_root=root,
                        bundle_path=bundle_path,
                        output_path=sym_dir / "new_nested" / "cockpit.html",
                        chaos_steps=10,
                    )

            # 4. Dangling symlinked parent directory (points to outside/nonexistent_dir so .exists() is False!)
            with self.subTest(case="dangling_symlink_parent_directory_raises_cockpit_error"):
                dangling_dir = root / "dangling_parent_link"
                os.symlink(outside / "does_not_exist_yet", dangling_dir)
                with self.assertRaises(
                    CockpitExportError,
                    msg="Dangling symlink parent bypassed _validate_safe_output_path (.exists() was False)!",
                ):
                    export_cockpit_file(
                        repo_root=root,
                        bundle_path=bundle_path,
                        output_path=dangling_dir / "cockpit.html",
                        chaos_steps=10,
                    )
                self.assertEqual(
                    cockpit_main(
                        [
                            "--repo-root",
                            str(root),
                            "--bundle",
                            str(bundle_path),
                            "--output",
                            str(dangling_dir / "cockpit.html"),
                            "--steps",
                            "10",
                        ]
                    ),
                    1,
                )

            # 5. Symlinked PROOF_BUNDLE.json escaping repo_root must be rejected
            with self.subTest(case="symlinked_proof_bundle_rejected"):
                ext_bundle = outside / "EXTERNAL_BUNDLE.json"
                ext_bundle.write_text(bundle_path.read_text(encoding="utf-8"), encoding="utf-8")
                sym_bundle = root / "SYM_BUNDLE.json"
                os.symlink(ext_bundle, sym_bundle)
                with self.assertRaises(
                    CockpitExportError,
                    msg="build_cockpit_html followed a symlinked PROOF_BUNDLE.json pointing outside repo_root!",
                ):
                    build_cockpit_html(repo_root=root, bundle_path=sym_bundle, chaos_steps=10)
                sym_bundle.unlink(missing_ok=True)

            # 6. Untracked .py module drift in src/ refuses export
            with self.subTest(case="untracked_src_module_drift_blocks_export"):
                rogue = root / "src" / "untracked_drift.py"
                rogue.write_text("x = 1\n", encoding="utf-8")
                try:
                    with self.assertRaises(CockpitExportError):
                        build_cockpit_html(repo_root=root, bundle_path=bundle_path, chaos_steps=10)
                finally:
                    rogue.unlink(missing_ok=True)

            # 7. Tracked module containing an AST policy violation (e.g. `import random`) must NOT export as "TRACKED & GATED"!
            with self.subTest(case="ast_policy_violation_in_tracked_module_blocks_export"):
                clean_src = (root / "src" / "core.py").read_text(encoding="utf-8")
                (root / "src" / "core.py").write_text(
                    clean_src + "\nimport random\nBAD = random.randint(1, 9)\n",
                    encoding="utf-8",
                )
                try:
                    with self.assertRaises(
                        CockpitExportError,
                        msg="Cockpit exported 'TRACKED & GATED' HTML despite src/core.py failing policy_gate.py!",
                    ):
                        build_cockpit_html(repo_root=root, bundle_path=bundle_path, chaos_steps=10)
                finally:
                    (root / "src" / "core.py").write_text(clean_src, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
