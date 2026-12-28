"""Phase 5 Independent Formal Invariant Verification Suite.

Verifies formal invariants across:
1. `AttenuatedDelegationAuthority` (`src/runtime/swarm_consensus.py`):
   - Monotonic scope subsetting (equal or narrower scopes succeed; any scope
     absent from parent fails closed without deducting parent budget).
   - Monotonic TTL clamping (`requested_ttl_seconds <= parent remaining TTL`
     succeeds; longer raises `DelegationAttenuationError`).
   - Atomic parent-budget carving across multi-level trees (`root -> child ->
     grandchild`), `consume_grant_budget` enforcement, `max_delegation_depth`,
     `max_grants_per_root`, and transitive `revoke_cascade` invalidating target
     and all descendants in `PolicyEngine` while leaving sibling branches active.
2. `VerificationQuorumGate` (`src/runtime/swarm_consensus.py`):
   - Requires distinct `BUILDER` + `>= min_verifiers` `INDEPENDENT_VERIFIER` +
     `>= min_redteam` `ADVERSARIAL_REDTEAM` approvals bound to exact
     `(proposal_id, artifact_sha256, proof_bundle_sha256)`.
   - Blocks Sybil self-approval across roles and duplicate votes (`QuorumSybilError`).
   - Enforces unconditional security veto on any `AttestationVerdict.REJECT`
     (`QuorumVetoError` + `QUORUM_RELEASE_VETOED` audit entry).
   - Emits verifiable `QUORUM_CERTIFICATE_PURPOSE` release certificates.
3. `scripts/export_proof_cockpit.py`:
   - `encode_html_safe_json` escapes `<`, `>`, `&`, U+2028, and U+2029 so
     `</script><script>alert(1)</script>` cannot break out of `<script>` tags
     while round-tripping identically through `json.loads`.
   - `build_cockpit_html` / `export_cockpit_file` / `main()` export verified HTML
     (`exit 0`) when proof bundle & drift gates pass, and refuse to export
     (`CockpitExportError` / `exit 1`) on tampered proof bundles, untracked module
     drift, or symlinked output paths (`exit 2` on invalid CLI args).
"""

from __future__ import annotations

import io
import json
import math
from pathlib import Path
import re
import tempfile
import threading
import unittest
from unittest.mock import patch

from src.runtime.swarm_consensus import (
    AttestationVerdict,
    AttenuatedDelegationAuthority,
    DelegationAttenuationError,
    QuorumDigestMismatchError,
    QuorumSybilError,
    QuorumThresholdError,
    QuorumVetoError,
    SwarmConsensusError,
    SwarmRole,
    VerificationQuorumGate,
)
from src.security.crypto_agility import CryptoAgileKeyRing
from src.security.policy import AuthorizationError, PolicyEngine
from src.telemetry.audit_chain import TamperEvidentAuditLog


POLICY_KEY = b"0123456789abcdef0123456789abcdef"
AUDIT_KEY = b"fedcba9876543210fedcba9876543210"
RING_KEY_256 = b"q" * 32
ARTIFACT_HASH_A = "a" * 64
ARTIFACT_HASH_B = "b" * 64
BUNDLE_HASH_A = "c" * 64
BUNDLE_HASH_B = "d" * 64


class FakeClock:
    """Deterministic thread-safe clock shared between PolicyEngine and DelegationAuthority."""

    def __init__(self, initial: float = 1_800_000_000.0) -> None:
        self._now = float(initial)
        self._lock = threading.Lock()

    def __call__(self) -> float:
        with self._lock:
            return self._now

    def advance(self, seconds: float) -> float:
        with self._lock:
            self._now += seconds
            return self._now


class TestAttenuatedDelegationAuthorityInvariants(unittest.TestCase):
    """Formal invariants for AttenuatedDelegationAuthority."""

    def _make_authority(
        self,
        *,
        max_depth: int = 3,
        max_per_root: int = 8,
        max_roots: int = 16,
    ) -> tuple[FakeClock, PolicyEngine, AttenuatedDelegationAuthority]:
        clock = FakeClock()
        policy = PolicyEngine(POLICY_KEY, clock=clock)
        authority = AttenuatedDelegationAuthority(
            policy_engine=policy,
            clock=clock,
            max_delegation_depth=max_depth,
            max_grants_per_root=max_per_root,
            max_tracked_roots=max_roots,
        )
        return clock, policy, authority

    def test_constructor_root_bounds_and_expired_root_eviction(self) -> None:
        clock = FakeClock()
        policy = PolicyEngine(POLICY_KEY, clock=clock)

        with self.assertRaises(TypeError):
            AttenuatedDelegationAuthority(policy_engine="bad")  # type: ignore[arg-type]
        for bad_depth in (0, 17, True):
            with self.assertRaises(ValueError):
                AttenuatedDelegationAuthority(
                    policy_engine=policy,
                    max_delegation_depth=bad_depth,  # type: ignore[arg-type]
                )
        with self.assertRaises(ValueError):
            AttenuatedDelegationAuthority(policy_engine=policy, max_grants_per_root=1)
        with self.assertRaises(ValueError):
            AttenuatedDelegationAuthority(policy_engine=policy, max_tracked_roots=0)

        authority = AttenuatedDelegationAuthority(
            policy_engine=policy,
            clock=clock,
            max_tracked_roots=1,
        )
        with self.assertRaises(ValueError):
            authority.create_root_grant(
                subject="root-agent",
                tenant_id="tenant-a",
                scopes={"docs:read"},
                ttl_seconds=60,
                token_id="root-0",
                budget_micros=0,
            )

        g1 = authority.create_root_grant(
            subject="root-agent",
            tenant_id="tenant-a",
            scopes={"docs:read"},
            ttl_seconds=60,
            token_id="root-1",
            budget_micros=500,
        )
        self.assertEqual(g1.depth, 0)
        self.assertIsNone(g1.parent_token_id)

        # Duplicate token_id rejected; active root cap enforced before expiry.
        with self.assertRaises(ValueError):
            authority.create_root_grant(
                subject="root-agent",
                tenant_id="tenant-a",
                scopes={"docs:read"},
                ttl_seconds=60,
                token_id="root-1",
                budget_micros=500,
            )
        with self.assertRaises(DelegationAttenuationError):
            authority.create_root_grant(
                subject="root-agent-2",
                tenant_id="tenant-a",
                scopes={"docs:read"},
                ttl_seconds=60,
                token_id="root-2",
                budget_micros=500,
            )

        # Once root-1 expires, _evict_expired_roots_locked reclaims the root slot.
        clock.advance(61.0)
        g2 = authority.create_root_grant(
            subject="root-agent-2",
            tenant_id="tenant-a",
            scopes={"docs:read"},
            ttl_seconds=60,
            token_id="root-2",
            budget_micros=500,
        )
        self.assertEqual(g2.token_id, "root-2")

    def test_monotonic_scope_subsetting_and_ttl_clamping(self) -> None:
        clock, _, authority = self._make_authority()
        root = authority.create_root_grant(
            subject="orchestrator",
            tenant_id="tenant-alpha",
            scopes={"repo:read", "repo:comment", "tests:run"},
            ttl_seconds=300,
            token_id="jti-root",
            budget_micros=1_000,
        )

        # 1. Equal scopes and strictly narrower scopes both succeed.
        equal_child = authority.delegate_subagent(
            parent_token=root.token,
            expected_tenant_id="tenant-alpha",
            child_subject="worker-equal",
            child_token_id="jti-equal",
            requested_scopes={"repo:read", "repo:comment", "tests:run"},
            requested_ttl_seconds=120,
            carved_budget_micros=200,
        )
        self.assertEqual(equal_child.scopes, root.scopes)

        narrow_child = authority.delegate_subagent(
            parent_token=root.token,
            expected_tenant_id="tenant-alpha",
            child_subject="worker-narrow",
            child_token_id="jti-narrow",
            requested_scopes={"tests:run"},
            requested_ttl_seconds=60,
            carved_budget_micros=100,
        )
        self.assertEqual(narrow_child.scopes, frozenset({"tests:run"}))
        self.assertEqual(authority.remaining_budget("jti-root"), 700)

        # 2. Scope escalation attempts (empty, wildcard, or scope absent from parent) MUST fail closed
        #    and leave parent's remaining 700 micro-dollar budget completely untouched.
        for bad_scopes in (
            set(),
            {"repo:*"},
            {"repo:read", "repo:comment", "tests:run", "prod:deploy"},
        ):
            with self.assertRaises((DelegationAttenuationError, AuthorizationError)):
                authority.delegate_subagent(
                    parent_token=root.token,
                    expected_tenant_id="tenant-alpha",
                    child_subject="rogue-child",
                    child_token_id="jti-escalate",
                    requested_scopes=bad_scopes,
                    requested_ttl_seconds=30,
                    carved_budget_micros=50,
                )
        self.assertEqual(authority.remaining_budget("jti-root"), 700)

        # Cross-tenant delegation attempt fails closed with AuthorizationError.
        with self.assertRaises(AuthorizationError):
            authority.delegate_subagent(
                parent_token=root.token,
                expected_tenant_id="tenant-beta",
                child_subject="cross-tenant-child",
                child_token_id="jti-cross",
                requested_scopes={"tests:run"},
                requested_ttl_seconds=30,
                carved_budget_micros=50,
            )

        # 3. Monotonic TTL clamping: advance clock by 180s -> 120s remaining on root.
        clock.advance(180.0)
        with self.assertRaises(DelegationAttenuationError):
            authority.delegate_subagent(
                parent_token=root.token,
                expected_tenant_id="tenant-alpha",
                child_subject="long-lived-child",
                child_token_id="jti-ttl-over",
                requested_scopes={"tests:run"},
                requested_ttl_seconds=121,  # 1s past parent's remaining 120s
                carved_budget_micros=50,
            )
        self.assertEqual(authority.remaining_budget("jti-root"), 700)

        # Exact remaining TTL (120s) succeeds and clamps child expires_at == root.expires_at.
        exact_ttl_child = authority.delegate_subagent(
            parent_token=root.token,
            expected_tenant_id="tenant-alpha",
            child_subject="clamped-child",
            child_token_id="jti-ttl-exact",
            requested_scopes={"tests:run"},
            requested_ttl_seconds=120,
            carved_budget_micros=50,
        )
        self.assertEqual(exact_ttl_child.expires_at, root.expires_at)

    def test_multi_level_budget_carving_consume_depth_fanout_and_revoke_cascade(self) -> None:
        _, policy, authority = self._make_authority(max_depth=2, max_per_root=5)

        root = authority.create_root_grant(
            subject="lead-agent",
            tenant_id="tenant-a",
            scopes={"code:read", "code:verify"},
            ttl_seconds=600,
            token_id="root-g",
            budget_micros=1_000,
        )

        # Carve two sibling branches: branch_a (600) and branch_b (300) -> root has 100 left.
        branch_a = authority.delegate_subagent(
            parent_token=root.token,
            expected_tenant_id="tenant-a",
            child_subject="subagent-a",
            child_token_id="child-a",
            requested_scopes={"code:read", "code:verify"},
            requested_ttl_seconds=400,
            carved_budget_micros=600,
        )
        branch_b = authority.delegate_subagent(
            parent_token=root.token,
            expected_tenant_id="tenant-a",
            child_subject="subagent-b",
            child_token_id="child-b",
            requested_scopes={"code:read"},
            requested_ttl_seconds=400,
            carved_budget_micros=300,
        )
        self.assertEqual(authority.remaining_budget("root-g"), 100)

        # Attempting to carve 101 from root (> 100 remaining) raises DelegationAttenuationError.
        with self.assertRaises(DelegationAttenuationError):
            authority.delegate_subagent(
                parent_token=root.token,
                expected_tenant_id="tenant-a",
                child_subject="subagent-over",
                child_token_id="child-over",
                requested_scopes={"code:read"},
                requested_ttl_seconds=100,
                carved_budget_micros=101,
            )

        # Carve grandchild-a1 (250) from branch_a (depth=2 == max_delegation_depth).
        grandchild_a1 = authority.delegate_subagent(
            parent_token=branch_a.token,
            expected_tenant_id="tenant-a",
            child_subject="leaf-a1",
            child_token_id="grandchild-a1",
            requested_scopes={"code:verify"},
            requested_ttl_seconds=200,
            carved_budget_micros=250,
        )
        self.assertEqual(grandchild_a1.depth, 2)
        self.assertEqual(authority.remaining_budget("child-a"), 350)

        # Depth 3 (> max_delegation_depth=2) is blocked!
        with self.assertRaises(DelegationAttenuationError):
            authority.delegate_subagent(
                parent_token=grandchild_a1.token,
                expected_tenant_id="tenant-a",
                child_subject="too-deep",
                child_token_id="great-grandchild",
                requested_scopes={"code:verify"},
                requested_ttl_seconds=100,
                carved_budget_micros=50,
            )

        # Add one more child under branch_a to reach 5 total nodes == max_grants_per_root; 6th fails!
        authority.delegate_subagent(
            parent_token=branch_a.token,
            expected_tenant_id="tenant-a",
            child_subject="leaf-a2",
            child_token_id="grandchild-a2",
            requested_scopes={"code:read"},
            requested_ttl_seconds=200,
            carved_budget_micros=100,
        )
        with self.assertRaises(DelegationAttenuationError):
            authority.delegate_subagent(
                parent_token=root.token,
                expected_tenant_id="tenant-a",
                child_subject="fanout-overflow",
                child_token_id="child-overflow",
                requested_scopes={"code:read"},
                requested_ttl_seconds=100,
                carved_budget_micros=50,
            )

        # consume_grant_budget deducts accurately and blocks overspend on grandchild-a1 (250 budget).
        rem = authority.consume_grant_budget(
            token=grandchild_a1.token,
            expected_tenant_id="tenant-a",
            required_scope="code:verify",
            cost_micros=180,
        )
        self.assertEqual(rem, 70)
        with self.assertRaises(DelegationAttenuationError):
            authority.consume_grant_budget(
                token=grandchild_a1.token,
                expected_tenant_id="tenant-a",
                required_scope="code:verify",
                cost_micros=71,
            )

        # Transitive revoke_cascade("child-a") revokes child-a + grandchild-a1 + grandchild-a2
        # in both authority and PolicyEngine, while sibling child-b and root-g stay active!
        revoked = authority.revoke_cascade("child-a")
        self.assertEqual(set(revoked), {"child-a", "grandchild-a1", "grandchild-a2"})
        self.assertEqual(authority.remaining_budget("child-a"), 0)
        self.assertEqual(authority.remaining_budget("grandchild-a1"), 0)

        for dead_grant, req_scope in ((branch_a, "code:read"), (grandchild_a1, "code:verify")):
            with self.assertRaises(AuthorizationError):
                policy.authorize(
                    token=dead_grant.token,
                    expected_tenant_id="tenant-a",
                    required_scope=req_scope,
                )
            with self.assertRaises(AuthorizationError):
                authority.consume_grant_budget(
                    token=dead_grant.token,
                    expected_tenant_id="tenant-a",
                    required_scope=req_scope,
                    cost_micros=10,
                )

        # Sibling branch_b and root remain completely operational.
        self.assertEqual(
            authority.consume_grant_budget(
                token=branch_b.token,
                expected_tenant_id="tenant-a",
                required_scope="code:read",
                cost_micros=120,
            ),
            180,
        )
        self.assertEqual(
            authority.consume_grant_budget(
                token=root.token,
                expected_tenant_id="tenant-a",
                required_scope="code:read",
                cost_micros=40,
            ),
            60,
        )


class TestVerificationQuorumGateInvariants(unittest.TestCase):
    """Formal invariants for VerificationQuorumGate."""

    def _make_quorum_gate(self) -> tuple[CryptoAgileKeyRing, TamperEvidentAuditLog, VerificationQuorumGate]:
        ring = CryptoAgileKeyRing()
        ring.add_key(kid="quorum-k1", key_material=RING_KEY_256, algorithm="HMAC-SHA256")
        audit = TamperEvidentAuditLog(AUDIT_KEY, clock=FakeClock())
        gate = VerificationQuorumGate(keyring=ring, audit_log=audit)
        return ring, audit, gate

    def test_requires_distinct_role_thresholds_exact_digests_and_verifies_certificate(self) -> None:
        _, audit, gate = self._make_quorum_gate()

        with self.assertRaises(TypeError):
            VerificationQuorumGate(keyring="bad")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            gate.sign_attestation(
                proposal_id="prop-1",
                agent_id="builder-1",
                role=SwarmRole.BUILDER,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256="not-hex",
                proof_bundle_sha256=BUNDLE_HASH_A,
                evidence_summary="Valid summary text here",
            )

        b_att = gate.sign_attestation(
            proposal_id="pr-2026-09",
            agent_id="builder-alpha",
            role=SwarmRole.BUILDER,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH_A,
            proof_bundle_sha256=BUNDLE_HASH_A,
            evidence_summary="Implemented feature with pre-reserved WalletShield guards.",
        )
        v1_att = gate.sign_attestation(
            proposal_id="pr-2026-09",
            agent_id="verifier-1",
            role=SwarmRole.INDEPENDENT_VERIFIER,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH_A,
            proof_bundle_sha256=BUNDLE_HASH_A,
            evidence_summary="24 deterministic boundary and conservation tests passed.",
        )
        v2_att = gate.sign_attestation(
            proposal_id="pr-2026-09",
            agent_id="verifier-2",
            role=SwarmRole.INDEPENDENT_VERIFIER,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH_A,
            proof_bundle_sha256=BUNDLE_HASH_A,
            evidence_summary="Independent state-machine transition matrix verified.",
        )
        rt_att = gate.sign_attestation(
            proposal_id="pr-2026-09",
            agent_id="redteam-1",
            role=SwarmRole.ADVERSARIAL_REDTEAM,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH_A,
            proof_bundle_sha256=BUNDLE_HASH_A,
            evidence_summary="SSRF, TOCTOU, and replay exploit suites failed closed.",
        )

        # Missing required roles or below min_verifiers=2 fails with QuorumThresholdError.
        for incomplete in (
            [],
            [v1_att, v2_att, rt_att],  # Missing BUILDER
            [b_att, v1_att, rt_att],  # Only 1 verifier when min_verifiers=2
            [b_att, v1_att, v2_att],  # Missing ADVERSARIAL_REDTEAM
        ):
            with self.assertRaises(QuorumThresholdError):
                gate.evaluate_quorum(
                    proposal_id="pr-2026-09",
                    expected_artifact_sha256=ARTIFACT_HASH_A,
                    expected_proof_bundle_sha256=BUNDLE_HASH_A,
                    sealed_attestations=incomplete,
                    min_verifiers=2,
                    min_redteam=1,
                )

        # Mismatched proposal_id, artifact_sha256, or proof_bundle_sha256 raises QuorumDigestMismatchError.
        for p_id, art_h, bun_h in (
            ("pr-other", ARTIFACT_HASH_A, BUNDLE_HASH_A),
            ("pr-2026-09", ARTIFACT_HASH_B, BUNDLE_HASH_A),
            ("pr-2026-09", ARTIFACT_HASH_A, BUNDLE_HASH_B),
        ):
            with self.assertRaises(QuorumDigestMismatchError):
                gate.evaluate_quorum(
                    proposal_id=p_id,
                    expected_artifact_sha256=art_h,
                    expected_proof_bundle_sha256=bun_h,
                    sealed_attestations=[b_att, v1_att, rt_att],
                )

        # Complete distinct quorum succeeds, audits QUORUM_RELEASE_APPROVED, and mints verifiable cert.
        decision = gate.evaluate_quorum(
            proposal_id="pr-2026-09",
            expected_artifact_sha256=ARTIFACT_HASH_A,
            expected_proof_bundle_sha256=BUNDLE_HASH_A,
            sealed_attestations=[b_att, v2_att, v1_att, rt_att],
            min_verifiers=2,
            min_redteam=1,
        )
        self.assertEqual(decision.builder_agents, ("builder-alpha",))
        self.assertEqual(decision.verifier_agents, ("verifier-1", "verifier-2"))
        self.assertEqual(decision.redteam_agents, ("redteam-1",))
        self.assertEqual(audit.snapshot()[-1].action, "QUORUM_RELEASE_APPROVED")

        cert_doc = gate.verify_release_certificate(
            sealed_certificate=decision.sealed_certificate,
            expected_proposal_id="pr-2026-09",
            expected_artifact_sha256=ARTIFACT_HASH_A,
            expected_proof_bundle_sha256=BUNDLE_HASH_A,
        )
        self.assertEqual(cert_doc["verifier_agents"], ["verifier-1", "verifier-2"])

        # Certificate fails verification if artifact digest or proposal_id changes post-approval,
        # or if an attestation envelope is substituted for a release certificate (HKDF purpose mismatch).
        with self.assertRaises(QuorumDigestMismatchError):
            gate.verify_release_certificate(
                sealed_certificate=decision.sealed_certificate,
                expected_proposal_id="pr-2026-09",
                expected_artifact_sha256=ARTIFACT_HASH_B,
                expected_proof_bundle_sha256=BUNDLE_HASH_A,
            )
        with self.assertRaises(SwarmConsensusError):
            gate.verify_release_certificate(
                sealed_certificate=b_att,
                expected_proposal_id="pr-2026-09",
                expected_artifact_sha256=ARTIFACT_HASH_A,
                expected_proof_bundle_sha256=BUNDLE_HASH_A,
            )

    def test_blocks_sybil_cross_role_self_approval_and_duplicate_votes(self) -> None:
        _, _, gate = self._make_quorum_gate()

        b_att = gate.sign_attestation(
            proposal_id="pr-sybil",
            agent_id="agent-colluder",
            role=SwarmRole.BUILDER,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH_A,
            proof_bundle_sha256=BUNDLE_HASH_A,
            evidence_summary="Builder attestation signed by colluder identity.",
        )
        self_verify_att = gate.sign_attestation(
            proposal_id="pr-sybil",
            agent_id="agent-colluder",  # Same agent_id trying to verify its own code!
            role=SwarmRole.INDEPENDENT_VERIFIER,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH_A,
            proof_bundle_sha256=BUNDLE_HASH_A,
            evidence_summary="Self-verification attempt under a second role.",
        )
        rt_att = gate.sign_attestation(
            proposal_id="pr-sybil",
            agent_id="redteam-honest",
            role=SwarmRole.ADVERSARIAL_REDTEAM,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH_A,
            proof_bundle_sha256=BUNDLE_HASH_A,
            evidence_summary="Honest red-team review on target artifact.",
        )

        # Cross-role self-approval blocked.
        with self.assertRaises(QuorumSybilError):
            gate.evaluate_quorum(
                proposal_id="pr-sybil",
                expected_artifact_sha256=ARTIFACT_HASH_A,
                expected_proof_bundle_sha256=BUNDLE_HASH_A,
                sealed_attestations=[b_att, self_verify_att, rt_att],
            )

        # Duplicate vote by the same verifier to meet min_verifiers=2 also blocked.
        v_honest = gate.sign_attestation(
            proposal_id="pr-sybil",
            agent_id="verifier-single",
            role=SwarmRole.INDEPENDENT_VERIFIER,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH_A,
            proof_bundle_sha256=BUNDLE_HASH_A,
            evidence_summary="First honest verifier vote for proposal.",
        )
        with self.assertRaises(QuorumSybilError):
            gate.evaluate_quorum(
                proposal_id="pr-sybil",
                expected_artifact_sha256=ARTIFACT_HASH_A,
                expected_proof_bundle_sha256=BUNDLE_HASH_A,
                sealed_attestations=[b_att, v_honest, v_honest, rt_att],
                min_verifiers=2,
            )

    def test_enforces_unconditional_security_veto_and_appends_veto_audit_entry(self) -> None:
        _, audit, gate = self._make_quorum_gate()

        b_att = gate.sign_attestation(
            proposal_id="pr-veto",
            agent_id="builder-1",
            role=SwarmRole.BUILDER,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH_A,
            proof_bundle_sha256=BUNDLE_HASH_A,
            evidence_summary="Builder believes implementation is ready.",
        )
        v_att = gate.sign_attestation(
            proposal_id="pr-veto",
            agent_id="verifier-1",
            role=SwarmRole.INDEPENDENT_VERIFIER,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH_A,
            proof_bundle_sha256=BUNDLE_HASH_A,
            evidence_summary="Functional invariants passed on happy path.",
        )
        rt_approve = gate.sign_attestation(
            proposal_id="pr-veto",
            agent_id="redteam-1",
            role=SwarmRole.ADVERSARIAL_REDTEAM,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=ARTIFACT_HASH_A,
            proof_bundle_sha256=BUNDLE_HASH_A,
            evidence_summary="Initial automated fuzzing campaign passed.",
        )
        rt_veto = gate.sign_attestation(
            proposal_id="pr-veto",
            agent_id="redteam-2",
            role=SwarmRole.ADVERSARIAL_REDTEAM,
            verdict=AttestationVerdict.REJECT,
            artifact_sha256=ARTIFACT_HASH_A,
            proof_bundle_sha256=BUNDLE_HASH_A,
            evidence_summary="CRITICAL: Found cross-tenant race condition under load.",
        )

        # Despite meeting 1 builder + 1 verifier + 1 redteam approval, redteam-2's REJECT vetoes release!
        with self.assertRaises(QuorumVetoError):
            gate.evaluate_quorum(
                proposal_id="pr-veto",
                expected_artifact_sha256=ARTIFACT_HASH_A,
                expected_proof_bundle_sha256=BUNDLE_HASH_A,
                sealed_attestations=[b_att, v_att, rt_approve, rt_veto],
            )

        entries = audit.snapshot()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].action, "QUORUM_RELEASE_VETOED")
        self.assertEqual(entries[0].actor, "redteam-2")
        self.assertTrue(audit.verify_integrity(expected_count=1))


class TestExportProofCockpitInvariants(unittest.TestCase):
    """Formal invariants for scripts/export_proof_cockpit.py."""

    def _create_verified_mini_repo(self, root: Path) -> Path:
        (root / "src").mkdir(parents=True, exist_ok=True)
        (root / "scripts").mkdir(parents=True, exist_ok=True)
        (root / "tests").mkdir(parents=True, exist_ok=True)

        (root / "src" / "__init__.py").write_text("", encoding="utf-8")
        (root / "src" / "guard.py").write_text(
            "def enforce_positive(x: int) -> int:\n    if x <= 0:\n        raise ValueError('bad')\n    return x\n",
            encoding="utf-8",
        )
        (root / "scripts" / "helper_gate.py").write_text(
            "def check() -> bool:\n    return True\n",
            encoding="utf-8",
        )
        (root / "tests" / "test_verifier.py").write_text(
            "\n".join(
                [
                    "import unittest",
                    "",
                    "class TestGuardVerifier(unittest.TestCase):",
                    "    def test_positive_accepted(self) -> None:",
                    "        self.assertEqual(2 + 2, 4)",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        (root / "tests" / "test_redteam.py").write_text(
            "\n".join(
                [
                    "import unittest",
                    "",
                    "class TestGuardRedTeam(unittest.TestCase):",
                    "    def test_zero_rejected(self) -> None:",
                    "        self.assertNotEqual(0, 1)",
                    "",
                ]
            ),
            encoding="utf-8",
        )

        # Include an XSS script-breakout probe directly inside blast_radius.summary!
        bundle = {
            "schema_version": "1.0",
            "blast_radius": {
                "summary": "Guarded module summary with XSS probe </script><script>alert(1)</script> & symbols.",
                "fail_mode": "FAIL_CLOSED",
                "protected_modules": [
                    "src/guard.py",
                    "scripts/helper_gate.py",
                ],
            },
            "invariants": [
                {
                    "id": "INV-P5-01",
                    "statement": "Positive integers pass through enforce_positive unchanged.",
                    "verified_by_tests": [
                        "tests/test_verifier.py::TestGuardVerifier.test_positive_accepted"
                    ],
                }
            ],
            "adversarial_findings": [
                {
                    "attack_vector": "Zero or negative boundary bypass attempt",
                    "mitigation": "Fail-closed integer check raises ValueError before work.",
                    "verified_by_tests": [
                        "tests/test_redteam.py::TestGuardRedTeam.test_zero_rejected"
                    ],
                }
            ],
            "rollback_plan": {
                "max_recovery_seconds": 45,
                "commands": ["git revert --no-edit HEAD"],
            },
        }
        bundle_path = root / "PROOF_BUNDLE.json"
        bundle_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
        return bundle_path

    def test_encode_html_safe_json_escapes_script_breakout_chars_and_roundtrips(self) -> None:
        from scripts.export_proof_cockpit import encode_html_safe_json

        with self.assertRaises(ValueError):
            encode_html_safe_json({"bad": math.nan})

        payload = {
            "xss": "</script><script>alert(1)</script><!--comment-->",
            "amp": "a & b &amp; c",
            "slashes": "backslash\\<tag>\\&end",
            "line_seps": "line\u2028sep\u2029done",
            "nested": [1, True, {"ok": "<svg onload=alert(1)>"}],
        }
        encoded = encode_html_safe_json(payload)

        # Raw '<', '>', '&', U+2028, and U+2029 must NEVER appear in the serialized output.
        for forbidden_char in ("<", ">", "&", "\u2028", "\u2029"):
            self.assertNotIn(forbidden_char, encoded)
        self.assertNotIn("</script>", encoded.lower())

        # Must still parse back to the exact original object via standard json.loads!
        self.assertEqual(json.loads(encoded), payload)

    def test_exports_valid_html_and_blocks_tamper_drift_symlinks_and_bad_cli_args(self) -> None:
        from scripts import export_proof_cockpit
        from scripts.export_proof_cockpit import (
            CockpitExportError,
            build_cockpit_html,
            export_cockpit_file,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle_path = self._create_verified_mini_repo(root)
            out_dir = root / "dist"
            out_html = out_dir / "cockpit.html"

            # 1. Valid build_cockpit_html & CLI export (exit 0)
            html_str = build_cockpit_html(
                repo_root=root,
                bundle_path=bundle_path,
                chaos_seed=7,
                chaos_steps=30,
            )
            self.assertIn("<!DOCTYPE html>", html_str)
            self.assertNotIn("</script><script>alert(1)</script>", html_str)

            match = re.search(
                r'<script id="cockpit-data" type="application/json">(.*?)</script>',
                html_str,
                flags=re.DOTALL,
            )
            self.assertIsNotNone(match)
            assert match is not None
            embedded = json.loads(match.group(1))
            self.assertIn("</script><script>alert(1)</script>", embedded["bundle"]["blast_radius"]["summary"])
            self.assertEqual(embedded["chaos_telemetry"]["seed"], 7)
            self.assertEqual(embedded["chaos_telemetry"]["steps_executed"], 30)

            stdout_ok = io.StringIO()
            with patch("sys.stdout", stdout_ok):
                rc_ok = export_proof_cockpit.main(
                    [
                        "--repo-root",
                        str(root),
                        "--bundle",
                        "PROOF_BUNDLE.json",
                        "--output",
                        str(out_html),
                        "--seed",
                        "7",
                        "--steps",
                        "25",
                    ]
                )
            self.assertEqual(rc_ok, 0)
            self.assertTrue(out_html.is_file())
            self.assertIn("[PASS]", stdout_ok.getvalue())

            # 2. Invalid CLI args return exit code 2
            for bad_argv in (
                ["--repo-root", str(root), "--output", str(out_html), "--seed", "-1"],
                ["--repo-root", str(root), "--output", str(out_html), "--steps", "0"],
                ["--repo-root", str(root), "--output", str(out_html), "--steps", "10001"],
            ):
                stderr_u = io.StringIO()
                with patch("sys.stderr", stderr_u):
                    self.assertEqual(export_proof_cockpit.main(bad_argv), 2)

            # 3. Symlinked output file & symlinked output parent directory MUST fail closed (CockpitExportError / exit 1)
            real_target = root / "victim.html"
            real_target.write_text("original", encoding="utf-8")
            sym_file = root / "sym_cockpit.html"
            sym_file.symlink_to(real_target)
            with self.assertRaises(CockpitExportError):
                export_cockpit_file(
                    repo_root=root,
                    bundle_path=bundle_path,
                    output_path=sym_file,
                    chaos_steps=20,
                )
            self.assertEqual(real_target.read_text(encoding="utf-8"), "original")

            sym_parent = root / "sym_dir"
            sym_parent.symlink_to(out_dir)
            stderr_sym = io.StringIO()
            with patch("sys.stderr", stderr_sym):
                rc_sym = export_proof_cockpit.main(
                    [
                        "--repo-root",
                        str(root),
                        "--output",
                        str(sym_parent / "escaped.html"),
                        "--steps",
                        "20",
                    ]
                )
            self.assertEqual(rc_sym, 1)
            self.assertIn("[BLOCKED]", stderr_sym.getvalue())

            # 4. Untracked module drift under src/ blocks cockpit export (CockpitExportError / exit 1)
            drift_file = root / "src" / "untracked_shadow.py"
            drift_file.write_text("SHADOW = True\n", encoding="utf-8")
            with self.assertRaises(CockpitExportError):
                build_cockpit_html(repo_root=root, bundle_path=bundle_path, chaos_steps=20)
            drift_file.unlink()

            # 5. Tampered PROOF_BUNDLE.json (> 60s rollback) blocks cockpit export (CockpitExportError / exit 1)
            tampered = json.loads(bundle_path.read_text(encoding="utf-8"))
            tampered["rollback_plan"]["max_recovery_seconds"] = 180
            bundle_path.write_text(json.dumps(tampered), encoding="utf-8")
            stderr_tamper = io.StringIO()
            with patch("sys.stderr", stderr_tamper):
                rc_tamper = export_proof_cockpit.main(
                    [
                        "--repo-root",
                        str(root),
                        "--output",
                        str(root / "should_not_exist.html"),
                        "--steps",
                        "20",
                    ]
                )
            self.assertEqual(rc_tamper, 1)
            self.assertFalse((root / "should_not_exist.html").exists())


if __name__ == "__main__":
    unittest.main()
