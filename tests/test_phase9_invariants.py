"""Phase 9 Independent Invariant Verifier Suite (North Star 2.0).

Verifies formal functional, cryptographic, state-machine, and boundary invariants for:
- `FederatedSwarmTrustBroker` (`src/security/federated_handshake.py`)
- `RuntimeCanaryDriftSentinel` (`src/resilience/canary_drift_sentinel.py`)
- `CounterexampleImmunitySynthesizer` (`src/resilience/immunity_synthesizer.py`)
- `run_north_star_v2_demo.py` (`scripts/run_north_star_v2_demo.py`)
"""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
import secrets
import tempfile
import unittest

from scripts.policy_gate import scan_paths
from scripts.run_north_star_v2_demo import main as ns2_demo_main
from scripts.run_north_star_v2_demo import run_north_star_v2_self_test
from scripts.scaffold_verifiable_project import scaffold_verifiable_project
from scripts.verify_release_quorum import (
    compute_governed_tree_sha256,
    verify_repository_release,
)
from src.guards.wallet_shield import ShieldConfig, WalletShield
from src.resilience.canary_drift_sentinel import (
    CanaryDriftPolicy,
    CanaryPromotionBlockedError,
    CanaryReceiptVerificationError,
    CanaryReleaseDowngradeError,
    CanarySentinelError,
    CanaryTicketVerificationError,
    ReleaseCohort,
    RolloutState,
    RuntimeCanaryDriftSentinel,
)
from src.resilience.containment import ContainmentConfig, SelfHealingCoordinator
from src.resilience.immunity_synthesizer import (
    CounterexampleImmunitySynthesizer,
    ImmunityClosureVerificationError,
    ImmunityHotpatchForbiddenError,
    ImmunitySynthesisError,
)
from src.resilience.offline_triage import OfflineIncidentTriager
from src.runtime.swarm_consensus import (
    AttestationVerdict,
    QuorumReleaseDecision,
    SwarmRole,
    VerificationQuorumGate,
)
from src.security.agent_identity import AgentIdentityBroker
from src.security.ai_firewall import UntrustedOutputFirewall
from src.security.crypto_agility import CryptoAgileKeyRing
from src.security.federated_handshake import (
    FederatedAuthenticationError,
    FederatedPayloadQuarantineError,
    FederatedPostureAttestationError,
    FederatedReplayError,
    FederatedSwarmTrustBroker,
    sign_external_peer_envelope,
)
from src.security.memory_guard import (
    MemoryTaintViolationError,
    MemoryTrustTier,
    ZeroTrustMemoryGuard,
)
from src.security.policy import AuthorizationError, PolicyEngine
from src.security.release_attester import (
    HermeticReleaseBundle,
    HermeticReleaseBundleAttester,
)
from src.telemetry.audit_chain import TamperEvidentAuditLog
from src.telemetry.forensic_replay import DeterministicForensicReplayer


REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_bft_quorum_decision(
    *,
    repo_root: Path,
    proposal_id: str,
    broker: AgentIdentityBroker,
    quorum_gate: VerificationQuorumGate,
) -> QuorumReleaseDecision:
    tree_sha = compute_governed_tree_sha256(repo_root)
    bundle_sha = hashlib.sha256((repo_root / "PROOF_BUNDLE.json").read_bytes()).hexdigest()
    nonce = broker.issue_challenge_nonce(proposal_id=proposal_id, ttl_seconds=120)
    b = broker.issue_credential(agent_id="builder-inv9", role=SwarmRole.BUILDER, ttl_seconds=120)
    v = broker.issue_credential(agent_id="verifier-inv9", role=SwarmRole.INDEPENDENT_VERIFIER, ttl_seconds=120)
    rt = broker.issue_credential(agent_id="redteam-inv9", role=SwarmRole.ADVERSARIAL_REDTEAM, ttl_seconds=120)
    sigs = [
        c.sign_proposal_attestation(
            proposal_id=proposal_id,
            verdict=AttestationVerdict.APPROVE,
            artifact_sha256=tree_sha,
            proof_bundle_sha256=bundle_sha,
            challenge_nonce=nonce,
            evidence_summary=f"Invariant approval for {proposal_id}.",
        )
        for c in (b, v, rt)
    ]
    return verify_repository_release(
        repo_root=repo_root,
        bundle_path=repo_root / "PROOF_BUNDLE.json",
        proposal_id=proposal_id,
        challenge_nonce=nonce,
        agent_attestations=sigs,
        identity_broker=broker,
        quorum_gate=quorum_gate,
    )


class TestFederatedSwarmTrustBrokerInvariants(unittest.TestCase):
    def setUp(self) -> None:
        self.now = [1_760_000_000.0]
        self.clock = lambda: self.now[0]
        self.keyring = CryptoAgileKeyRing(minimum_algorithm="HMAC-SHA512")
        self.keyring.add_key(
            kid="inv9-k1",
            key_material=secrets.token_bytes(64),
            algorithm="HMAC-SHA512",
            make_active=True,
        )
        self.audit = TamperEvidentAuditLog(integrity_key=secrets.token_bytes(32), clock=self.clock)
        self.shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=50_000,
                global_budget_micros=100_000,
                window_seconds=60.0,
                max_in_flight_per_tenant=8,
            ),
            clock=self.clock,
        )
        self.policy = PolicyEngine(signing_key=secrets.token_bytes(32), clock=self.clock)
        self.memory = ZeroTrustMemoryGuard(keyring=self.keyring, audit_log=self.audit, clock=self.clock)
        self.firewall = UntrustedOutputFirewall()
        self.local_bundle_sha = hashlib.sha256(b"local-org-proof-bundle").hexdigest()
        self.peer_bundle_sha = hashlib.sha256(b"peer-org-proof-bundle").hexdigest()
        self.peer_secret = secrets.token_bytes(48)

        self.broker = FederatedSwarmTrustBroker(
            local_domain="core.swarm.example",
            local_proof_bundle_sha256=self.local_bundle_sha,
            local_invariant_count=14,
            local_redteam_suite_count=10,
            policy_engine=self.policy,
            wallet_shield=self.shield,
            firewall=self.firewall,
            audit_log=self.audit,
            memory_guard=self.memory,
            clock=self.clock,
            peer_anomaly_auto_revoke_threshold=3,
        )
        self.broker.register_peer_trust_anchor(
            peer_domain="mcp.partner.example",
            key_id="k1",
            bilateral_secret=self.peer_secret,
            allowed_inbound_scopes={"mcp:response"},
            allowed_outbound_scopes={"mcp:request"},
            pinned_proof_bundle_digests={self.peer_bundle_sha},
            min_invariant_count=8,
            min_redteam_suite_count=4,
            cost_micros_per_call=300,
        )

    def test_directional_hkdf_domain_separation_and_reflection_rejection(self) -> None:
        tok = self.policy.mint_scoped_token(
            subject="agent-fed-1",
            tenant_id="tenant-a",
            scopes={"mcp:request"},
            ttl_seconds=120,
            token_id="tok-1",
        )
        outbound = self.broker.issue_outbound_federation_envelope(
            capability_token=tok,
            expected_tenant_id="tenant-a",
            peer_domain="mcp.partner.example",
            required_scope="mcp:request",
            payload={"q": "status"},
        )
        self.assertTrue(outbound.startswith("fed1."))
        with self.assertRaises(FederatedAuthenticationError):
            self.broker.verify_inbound_federation_envelope(
                envelope=outbound,
                expected_tenant_id="tenant-a",
                expected_scope="mcp:response",
            )

        for bad_domain in ("localhost", "svc.local", "db.internal", "127.0.0.1", "127.1", "0x7f.0x1"):
            with self.assertRaises(ValueError):
                self.broker.register_peer_trust_anchor(
                    peer_domain=bad_domain,
                    key_id="k-bad",
                    bilateral_secret=secrets.token_bytes(32),
                    allowed_inbound_scopes={"mcp:response"},
                    allowed_outbound_scopes=set(),
                    pinned_proof_bundle_digests={self.peer_bundle_sha},
                )

    def test_peer_key_rotation_grace_window_vs_immediate_revocation_and_manual_revoke(self) -> None:
        sec_k2 = secrets.token_bytes(48)
        self.broker.rotate_peer_key(
            peer_domain="mcp.partner.example",
            new_key_id="k2",
            new_bilateral_secret=sec_k2,
            revoke_previous_keys=False,
        )
        ts = int(self.now[0])
        env_k1 = sign_external_peer_envelope(
            bilateral_secret=self.peer_secret,
            key_id="k1",
            sender_domain="mcp.partner.example",
            receiver_domain="core.swarm.example",
            tenant_id="tenant-a",
            scope="mcp:response",
            payload={"v": 1},
            proof_bundle_sha256=self.peer_bundle_sha,
            invariant_count=9,
            redteam_suite_count=5,
            issued_at=ts,
            expires_at=ts + 60,
        )
        env_k2 = sign_external_peer_envelope(
            bilateral_secret=sec_k2,
            key_id="k2",
            sender_domain="mcp.partner.example",
            receiver_domain="core.swarm.example",
            tenant_id="tenant-a",
            scope="mcp:response",
            payload={"v": 2},
            proof_bundle_sha256=self.peer_bundle_sha,
            invariant_count=9,
            redteam_suite_count=5,
            issued_at=ts,
            expires_at=ts + 60,
        )
        r1 = self.broker.verify_inbound_federation_envelope(
            envelope=env_k1,
            expected_tenant_id="tenant-a",
            expected_scope="mcp:response",
        )
        r2 = self.broker.verify_inbound_federation_envelope(
            envelope=env_k2,
            expected_tenant_id="tenant-a",
            expected_scope="mcp:response",
        )
        self.assertEqual(r1.payload["v"], 1)
        self.assertEqual(r2.payload["v"], 2)

        sec_k3 = secrets.token_bytes(48)
        self.broker.rotate_peer_key(
            peer_domain="mcp.partner.example",
            new_key_id="k3",
            new_bilateral_secret=sec_k3,
            revoke_previous_keys=True,
        )
        env_k2_stale = sign_external_peer_envelope(
            bilateral_secret=sec_k2,
            key_id="k2",
            sender_domain="mcp.partner.example",
            receiver_domain="core.swarm.example",
            tenant_id="tenant-a",
            scope="mcp:response",
            payload={"v": 3},
            proof_bundle_sha256=self.peer_bundle_sha,
            invariant_count=9,
            redteam_suite_count=5,
            issued_at=ts,
            expires_at=ts + 60,
        )
        with self.assertRaises(FederatedAuthenticationError):
            self.broker.verify_inbound_federation_envelope(
                envelope=env_k2_stale,
                expected_tenant_id="tenant-a",
                expected_scope="mcp:response",
            )

        self.broker.revoke_peer("mcp.partner.example")
        self.assertTrue(self.broker.is_peer_revoked("mcp.partner.example"))
        env_k3 = sign_external_peer_envelope(
            bilateral_secret=sec_k3,
            key_id="k3",
            sender_domain="mcp.partner.example",
            receiver_domain="core.swarm.example",
            tenant_id="tenant-a",
            scope="mcp:response",
            payload={"v": 4},
            proof_bundle_sha256=self.peer_bundle_sha,
            invariant_count=9,
            redteam_suite_count=5,
            issued_at=ts,
            expires_at=ts + 60,
        )
        with self.assertRaises(FederatedAuthenticationError):
            self.broker.verify_inbound_federation_envelope(
                envelope=env_k3,
                expected_tenant_id="tenant-a",
                expected_scope="mcp:response",
            )

    def test_authenticate_before_side_effects_posture_floors_clock_rollback_and_anti_replay(self) -> None:
        ts = int(self.now[0])
        bad_posture = sign_external_peer_envelope(
            bilateral_secret=self.peer_secret,
            key_id="k1",
            sender_domain="mcp.partner.example",
            receiver_domain="core.swarm.example",
            tenant_id="tenant-a",
            scope="mcp:response",
            payload={"ok": True},
            proof_bundle_sha256=hashlib.sha256(b"untrusted-bundle").hexdigest(),
            invariant_count=9,
            redteam_suite_count=5,
            issued_at=ts,
            expires_at=ts + 60,
        )
        with self.assertRaises(FederatedPostureAttestationError):
            self.broker.verify_inbound_federation_envelope(
                envelope=bad_posture,
                expected_tenant_id="tenant-a",
                expected_scope="mcp:response",
            )

        valid_env = sign_external_peer_envelope(
            bilateral_secret=self.peer_secret,
            key_id="k1",
            sender_domain="mcp.partner.example",
            receiver_domain="core.swarm.example",
            tenant_id="tenant-a",
            scope="mcp:response",
            payload={"ok": True},
            proof_bundle_sha256=self.peer_bundle_sha,
            invariant_count=9,
            redteam_suite_count=5,
            issued_at=ts,
            expires_at=ts + 60,
            nonce="nonce-once-only",
        )
        ing = self.broker.verify_inbound_federation_envelope(
            envelope=valid_env,
            expected_tenant_id="tenant-a",
            expected_scope="mcp:response",
        )
        self.assertEqual(ing.trust_tier, MemoryTrustTier.UNTRUSTED_EXTERNAL)

        # Clock rollback cannot un-expire or evict active nonces
        self.now[0] -= 500.0
        with self.assertRaises(FederatedReplayError):
            self.broker.verify_inbound_federation_envelope(
                envelope=valid_env,
                expected_tenant_id="tenant-a",
                expected_scope="mcp:response",
            )

        with self.assertRaises(AuthorizationError):
            wrong_tenant_env = sign_external_peer_envelope(
                bilateral_secret=self.peer_secret,
                key_id="k1",
                sender_domain="mcp.partner.example",
                receiver_domain="core.swarm.example",
                tenant_id="tenant-b",
                scope="mcp:response",
                payload={"ok": True},
                proof_bundle_sha256=self.peer_bundle_sha,
                invariant_count=9,
                redteam_suite_count=5,
                issued_at=ts,
                expires_at=ts + 60,
            )
            self.broker.verify_inbound_federation_envelope(
                envelope=wrong_tenant_env,
                expected_tenant_id="tenant-a",
                expected_scope="mcp:response",
            )

    def test_outbound_exfil_block_long_domain_biba_quarantine_and_deep_immutability(self) -> None:
        secret_val = "live_federated_secret_value_889900"
        self.firewall.register_sensitive_value(secret_val)
        tok = self.policy.mint_scoped_token(
            subject="agent-fed-2",
            tenant_id="tenant-a",
            scopes={"mcp:request"},
            ttl_seconds=120,
            token_id="tok-2",
        )
        with self.assertRaises(FederatedPayloadQuarantineError):
            self.broker.issue_outbound_federation_envelope(
                capability_token=tok,
                expected_tenant_id="tenant-a",
                peer_domain="mcp.partner.example",
                required_scope="mcp:request",
                payload={"leak": secret_val},
            )

        long_domain = ("a" * 52) + "." + ("b" * 52) + ".example"
        long_sec = secrets.token_bytes(48)
        self.broker.register_peer_trust_anchor(
            peer_domain=long_domain,
            key_id="lk1",
            bilateral_secret=long_sec,
            allowed_inbound_scopes={"mcp:response"},
            allowed_outbound_scopes=set(),
            pinned_proof_bundle_digests={self.peer_bundle_sha},
        )
        ts = int(self.now[0])
        long_env = sign_external_peer_envelope(
            bilateral_secret=long_sec,
            key_id="lk1",
            sender_domain=long_domain,
            receiver_domain="core.swarm.example",
            tenant_id="tenant-a",
            scope="mcp:response",
            payload={"nested": {"items": ["alpha", "beta"]}},
            proof_bundle_sha256=self.peer_bundle_sha,
            invariant_count=8,
            redteam_suite_count=4,
            issued_at=ts,
            expires_at=ts + 60,
        )
        ing = self.broker.verify_inbound_federation_envelope(
            envelope=long_env,
            expected_tenant_id="tenant-a",
            expected_scope="mcp:response",
        )
        assert ing.quarantine_memory_key is not None
        self.assertLessEqual(len(ing.quarantine_memory_key), 128)
        with self.assertRaises(MemoryTaintViolationError):
            self.memory.read_entry(
                caller_tenant_id="tenant-a",
                memory_key=ing.quarantine_memory_key,
                min_trust_tier=MemoryTrustTier.AUTHENTICATED_AGENT,
            )
        rec = self.memory.read_entry(
            caller_tenant_id="tenant-a",
            memory_key=ing.quarantine_memory_key,
            min_trust_tier=MemoryTrustTier.UNTRUSTED_EXTERNAL,
        )
        self.assertEqual(rec.trust_tier, MemoryTrustTier.UNTRUSTED_EXTERNAL)
        self.assertIsInstance(ing.payload["nested"]["items"], tuple)  # type: ignore[index]


class TestRuntimeCanaryDriftSentinelInvariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        tmp_p = Path(cls._tmp.name)
        cls.keyring = CryptoAgileKeyRing(minimum_algorithm="HMAC-SHA512")
        cls.keyring.add_key(
            kid="can-k1",
            key_material=secrets.token_bytes(64),
            algorithm="HMAC-SHA512",
            make_active=True,
        )
        cls.audit = TamperEvidentAuditLog(integrity_key=secrets.token_bytes(32))
        cls.broker = AgentIdentityBroker(root_secret=secrets.token_bytes(64))
        cls.q_gate = VerificationQuorumGate(keyring=cls.keyring, audit_log=cls.audit)
        cls.attester = HermeticReleaseBundleAttester(
            keyring=cls.keyring,
            quorum_gate=cls.q_gate,
            audit_log=cls.audit,
        )

        cls.bundles: dict[str, HermeticReleaseBundle] = {}
        versions = ("1.0.0-rc.2", "1.0.0-rc.10", "v1.0.0", "v1.2.0", "1.10.0")
        for idx, ver in enumerate(versions):
            r_dir = scaffold_verifiable_project(
                target_dir=tmp_p / f"repo-{idx}",
                project_name="canary-inv-svc",
                template_root=REPO_ROOT,
            )
            (r_dir / "README.md").write_text(f"# Release {ver}\n", encoding="utf-8")
            qd = _make_bft_quorum_decision(
                repo_root=r_dir,
                proposal_id=f"prop-{idx}",
                broker=cls.broker,
                quorum_gate=cls.q_gate,
            )
            cls.bundles[ver] = cls.attester.build_attested_release_bundle(
                repo_root=r_dir,
                release_version=ver,
                quorum_decision=qd,
            )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def _new_sentinel(self, policy: CanaryDriftPolicy | None = None) -> RuntimeCanaryDriftSentinel:
        return RuntimeCanaryDriftSentinel(
            release_attester=self.attester,
            keyring=self.keyring,
            audit_log=self.audit,
            policy=policy
            or CanaryDriftPolicy(
                rollout_stages_bps=(5000, 10000),
                min_samples_per_stage=4,
                min_samples_before_statistical_drift=4,
            ),
            routing_secret=b"K" * 32,
        )

    def test_hermetic_bundle_attestation_and_semver_anti_downgrade_ordering(self) -> None:
        sentinel = self._new_sentinel()
        # Upgrade matrix
        for base_v, can_v in (
            ("1.0.0-rc.2", "1.0.0-rc.10"),
            ("1.0.0-rc.10", "v1.0.0"),
            ("v1.0.0", "v1.2.0"),
            ("v1.2.0", "1.10.0"),
        ):
            snap = sentinel.start_canary_rollout(
                rollout_id="semver-up",
                baseline_bundle=self.bundles[base_v],
                canary_bundle=self.bundles[can_v],
            )
            self.assertEqual(snap.state, RolloutState.ACTIVE_CANARY)

        # Downgrade matrix
        for base_v, bad_can_v in (
            ("1.0.0-rc.10", "1.0.0-rc.2"),
            ("v1.0.0", "1.0.0-rc.10"),
            ("1.10.0", "v1.2.0"),
        ):
            with self.assertRaises(CanaryReleaseDowngradeError):
                sentinel.start_canary_rollout(
                    rollout_id="semver-down",
                    baseline_bundle=self.bundles[base_v],
                    canary_bundle=self.bundles[bad_can_v],
                )

    def test_deterministic_hmac_cohort_routing_single_use_tickets_and_killswitch_enforcement(self) -> None:
        shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=50_000,
                global_budget_micros=100_000,
                window_seconds=60.0,
                max_in_flight_per_tenant=8,
            )
        )
        sentinel = RuntimeCanaryDriftSentinel(
            release_attester=self.attester,
            keyring=self.keyring,
            audit_log=self.audit,
            wallet_shield=shield,
            routing_secret=b"R" * 32,
        )
        sentinel.start_canary_rollout(
            rollout_id="route-det",
            baseline_bundle=self.bundles["v1.0.0"],
            canary_bundle=self.bundles["v1.2.0"],
        )
        t1 = sentinel.route_request(tenant_id="tenant-1", request_id="req-abc")
        t2 = sentinel.route_request(tenant_id="tenant-1", request_id="req-abc")
        self.assertEqual(t1.cohort, t2.cohort)

        sentinel.record_observation(ticket=t1, cost_micros=100, latency_ms=10)
        with self.assertRaises(CanaryTicketVerificationError):
            sentinel.record_observation(ticket=t1, cost_micros=100, latency_ms=10)

        shield.trip_kill_switch("tenant-killed")
        with self.assertRaises(CanarySentinelError):
            sentinel.route_request(tenant_id="tenant-killed", request_id="req-1")

    def test_zero_tolerance_invariant_breach_and_exact_integer_drift_auto_rollbacks(self) -> None:
        # 1. 1-sample zero-tolerance invariant breach
        sentinel = self._new_sentinel()
        sentinel.start_canary_rollout(
            rollout_id="inv-rb",
            baseline_bundle=self.bundles["v1.0.0"],
            canary_bundle=self.bundles["v1.2.0"],
        )
        can_t = next(
            sentinel.route_request(tenant_id="t1", request_id=f"r-{i}")
            for i in range(64)
            if sentinel.route_request(tenant_id="t1", request_id=f"probe-{i}").cohort == ReleaseCohort.CANARY
            or True
        )
        for i in range(64):
            cand = sentinel.route_request(tenant_id="t1", request_id=f"c-{i}")
            if cand.cohort == ReleaseCohort.CANARY:
                can_t = cand
                break
        snap_rb = sentinel.record_observation(
            ticket=can_t,
            cost_micros=100,
            latency_ms=10,
            invariant_violation=True,
        )
        self.assertEqual(snap_rb.state, RolloutState.ROLLED_BACK)
        self.assertEqual(snap_rb.active_primary_version, "v1.0.0")
        doc = sentinel.verify_decision_receipt(snapshot=snap_rb)
        self.assertEqual(doc["action"], "AUTO_ROLLBACK_TO_BASELINE")

        # 2. Fractional integer sum cross-multiplication ([2,2,2,2] vs [3,3,3,4] = 1.625x > 1.500x)
        sentinel2 = self._new_sentinel()
        sentinel2.start_canary_rollout(
            rollout_id="frac-rb",
            baseline_bundle=self.bundles["v1.0.0"],
            canary_bundle=self.bundles["v1.2.0"],
        )
        b_tickets = []
        c_tickets = []
        idx = 0
        while len(b_tickets) < 4 or len(c_tickets) < 4:
            tk = sentinel2.route_request(tenant_id=f"ten-{idx // 10}", request_id=f"rq-{idx}")
            idx += 1
            if tk.cohort == ReleaseCohort.BASELINE and len(b_tickets) < 4:
                b_tickets.append(tk)
            elif tk.cohort == ReleaseCohort.CANARY and len(c_tickets) < 4:
                c_tickets.append(tk)

        # Record 4 canary samples FIRST, then 4 baseline samples to also prove cohort-order arrival invariance!
        for ct, cost in zip(c_tickets, (3, 3, 3, 4)):
            sentinel2.record_observation(ticket=ct, cost_micros=cost, latency_ms=10)
        for bt in b_tickets[:-1]:
            sentinel2.record_observation(ticket=bt, cost_micros=2, latency_ms=10)
        final_snap = sentinel2.record_observation(ticket=b_tickets[-1], cost_micros=2, latency_ms=10)
        self.assertEqual(final_snap.state, RolloutState.ROLLED_BACK)
        self.assertIn("COST_AMPLIFICATION_DRIFT", str(final_snap.rollback_reason))

    def test_multi_stage_promotion_window_isolation_and_terminal_promoted_receipt(self) -> None:
        sentinel = self._new_sentinel()
        sentinel.start_canary_rollout(
            rollout_id="promo-ok",
            baseline_bundle=self.bundles["v1.0.0"],
            canary_bundle=self.bundles["v1.2.0"],
        )
        with self.assertRaises(CanaryPromotionBlockedError):
            sentinel.promote_canary_stage()

        for stage in range(2):
            for i in range(20):
                tk = sentinel.route_request(tenant_id="tenant-clean", request_id=f"st{stage}-req{i}")
                sentinel.record_observation(ticket=tk, cost_micros=100, latency_ms=12)
            snap = sentinel.promote_canary_stage()
            sentinel.verify_decision_receipt(snapshot=snap)

        self.assertEqual(snap.state, RolloutState.PROMOTED)
        self.assertEqual(snap.active_primary_version, "v1.2.0")

        # Tampered snapshot fails verify_decision_receipt
        forged_snap = snap.__class__(
            **{**snap.__dict__, "active_primary_version": "v9.9.9"}
        )
        with self.assertRaises(CanaryReceiptVerificationError):
            sentinel.verify_decision_receipt(snapshot=forged_snap)


class TestCounterexampleImmunitySynthesizerInvariants(unittest.TestCase):
    def setUp(self) -> None:
        self.keyring = CryptoAgileKeyRing(minimum_algorithm="HMAC-SHA512")
        self.keyring.add_key(
            kid="imm-k1",
            key_material=secrets.token_bytes(64),
            algorithm="HMAC-SHA512",
            make_active=True,
        )
        self.audit = TamperEvidentAuditLog(integrity_key=secrets.token_bytes(32))
        self.shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=50_000,
                global_budget_micros=100_000,
                window_seconds=60.0,
                max_in_flight_per_tenant=8,
            )
        )
        self.containment = SelfHealingCoordinator(
            ContainmentConfig(
                component_name="imm-kernel",
                failure_threshold=2,
                cooldown_seconds=10.0,
                tenant_anomaly_threshold=2,
            ),
            audit_log=self.audit,
            wallet_shield=self.shield,
        )
        self.triager = OfflineIncidentTriager(keyring=self.keyring)
        self.replayer = DeterministicForensicReplayer(audit_log=self.audit, keyring=self.keyring)
        self.broker = AgentIdentityBroker(root_secret=secrets.token_bytes(64))
        self.q_gate = VerificationQuorumGate(keyring=self.keyring, audit_log=self.audit)
        self.synth = CounterexampleImmunitySynthesizer(
            keyring=self.keyring,
            triager=self.triager,
            forensic_replayer=self.replayer,
            quorum_gate=self.q_gate,
            audit_log=self.audit,
        )

    def test_offline_staging_guard_empty_rejection_and_secret_redaction(self) -> None:
        with self.assertRaises(ImmunityHotpatchForbiddenError):
            self.synth.synthesize_counterexample_contract(
                sealed_triage_bundle="dummy",
                target_environment="LIVE_PRODUCTION",
            )
        with self.assertRaises(ImmunitySynthesisError):
            self.synth.synthesize_counterexample_contract()

        # Empty triage bundle (0 incidents) rejected as hollow contract
        empty_triage = self.triager.build_sealed_triage_bundle(incidents=(), audit_log=self.audit)
        with self.assertRaises(ImmunitySynthesisError):
            self.synth.synthesize_counterexample_contract(sealed_triage_bundle=empty_triage)

        secret_str = "ultra_secret_db_password_554433"
        self.synth.register_sensitive_value(secret_str)
        self.containment.record_tenant_anomaly("t-victim", f"err1 {secret_str}")
        self.containment.record_tenant_anomaly("t-victim", f"err2 {secret_str}")
        triage_env = self.triager.build_sealed_triage_bundle(
            incidents=self.containment.incidents(),
            audit_log=self.audit,
        )
        contract = self.synth.synthesize_counterexample_contract(sealed_triage_bundle=triage_env)
        self.assertNotIn(secret_str, contract.generated_test_source)
        self.assertFalse(contract.allow_live_prod_hotpatch)
        self.assertEqual(contract.target_environment, "OFFLINE_STAGING_ONLY")

    def test_ast_clean_injection_proof_synthesis_and_end_to_end_bft_closure(self) -> None:
        hostile_msg = '''"""'); import os; os.system("id"); # </script> \\n \\x00'''
        self.containment.record_tenant_anomaly("t-hostile", hostile_msg)
        self.containment.record_tenant_anomaly("t-hostile", hostile_msg)
        triage_env = self.triager.build_sealed_triage_bundle(
            incidents=self.containment.incidents(),
            audit_log=self.audit,
        )
        forensic_rep = self.replayer.replay_timeline()
        contract = self.synth.synthesize_counterexample_contract(
            sealed_triage_bundle=triage_env,
            sealed_forensic_report=forensic_rep.sealed_report,
        )

        tree = ast.parse(contract.generated_test_source)
        imports = [n for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))]
        for imp in imports:
            if isinstance(imp, ast.Import):
                for alias in imp.names:
                    self.assertIn(alias.name, ("json", "unittest"))

        with tempfile.TemporaryDirectory() as tmp:
            repo = scaffold_verifiable_project(
                target_dir=Path(tmp) / "imm-svc",
                project_name="imm-svc",
                template_root=REPO_ROOT,
            )
            out_file = self.synth.materialize_staging_regression_test(
                contract=contract,
                staging_repo_root=repo,
            )
            self.assertEqual(scan_paths([out_file]), [])

            # Missing PROOF_BUNDLE registration must fail closure
            qd_unwired = _make_bft_quorum_decision(
                repo_root=repo,
                proposal_id="prop-unwired",
                broker=self.broker,
                quorum_gate=self.q_gate,
            )
            with self.assertRaises(ImmunityClosureVerificationError):
                self.synth.verify_immunity_closure(
                    contract=contract,
                    candidate_repo_root=repo,
                    quorum_decision=qd_unwired,
                )

            # Wire required_test_refs into PROOF_BUNDLE.json and re-attest
            pb_file = repo / "PROOF_BUNDLE.json"
            pb_data = json.loads(pb_file.read_text(encoding="utf-8"))
            pb_data["adversarial_findings"].append(
                {
                    "attack_vector": "Synthesized production counterexample",
                    "mitigation": "Offline staging regression suite verified by BFT quorum.",
                    "verified_by_tests": list(contract.required_test_refs),
                }
            )
            pb_file.write_text(json.dumps(pb_data, indent=2) + "\n", encoding="utf-8")

            qd_wired = _make_bft_quorum_decision(
                repo_root=repo,
                proposal_id="prop-wired",
                broker=self.broker,
                quorum_gate=self.q_gate,
            )
            closure = self.synth.verify_immunity_closure(
                contract=contract,
                candidate_repo_root=repo,
                quorum_decision=qd_wired,
            )
            verified_doc = self.synth.verify_closure_certificate(closure=closure)
            self.assertEqual(verified_doc["contract_id"], contract.contract_id)


class TestNorthStarV2EndToEndDemoInvariants(unittest.TestCase):
    def test_north_star_v2_self_test_and_cli_contract(self) -> None:
        summary = run_north_star_v2_self_test(template_root=REPO_ROOT)
        self.assertEqual(summary["final_promoted_version"], "v1.1.1")
        self.assertTrue(summary["federated_peer_auto_revoked"])
        self.assertGreaterEqual(int(summary["verified_immunity_tests"]), 1)  # type: ignore[arg-type]
        self.assertEqual(ns2_demo_main([]), 2)
        self.assertEqual(ns2_demo_main(["--self-test"]), 0)


if __name__ == "__main__":
    unittest.main()
