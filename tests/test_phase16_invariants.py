"""Phase 16 (North Star 7.0) Independent Invariant Verification Suite.

Verifies `INV-SUPPLY-SNAPSHOT-ADMISSION-21`:
1. `ToolSupplyChainAttestationRegistry`: pure stateless Python handler bytecode/closure/`__kwdefaults__`
   pinning, `BUILDER` + `INDEPENDENT_VERIFIER` HKDF `asig1` ceremony quorum, SemVer upgrade anti-escalation,
   kernel-level `SovereignSwarmOrchestrator.execute_governed_tool` pin enforcement, and single-use
   `supplychain:tool-attestation-v1` proofs.
2. `VerifiableStateSnapshotEngine`: RFC 6962 Merkle-committed state snapshots (`1..9` keys), exact
   tree-split geometry `O(log N)` inclusion proofs, generation-floor ratchets, `(2, 3)` Shamir break-glass
   deep rollback, tenant-isolated revocation + distributed fencing-epoch anti-amnesia preservation, and
   single-use `recovery:state-restore-v1` proofs.
3. `AdaptiveConcurrencyAdmissionGuard` & 20-Engine Orchestrator Sync: zero-float integer Vegas/Little's-Law
   AIMD concurrency scaling, per-tenant Slowloris share isolation, `max_hold_ms` auto-reaping, single-use
   `admission:concurrency-proof-v1` proofs, 20-subsystem `register_runtime_secret` propagation, and the
   end-to-end `run_north_star_v7_demo` gate.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import secrets
import unittest

from scripts.run_north_star_v7_demo import main as v7_demo_main, run_north_star_v7_self_test
from src.guards.adaptive_concurrency_guard import (
    AdaptiveConcurrencyAdmissionGuard,
    AdmissionProofVerificationError,
    ConcurrencyAdmissionError,
    ConcurrencyBackpressureError,
)
from src.guards.wallet_shield import ShieldConfig, WalletShield
from src.resilience.containment import ContainmentConfig, SelfHealingCoordinator
from src.resilience.verifiable_state_recovery import (
    SNAPSHOT_DEEP_ROLLBACK_BREAK_GLASS_ACTION,
    StateRecoveryError,
    SnapshotTimeWarpError,
    StateRestoreProofError,
    VerifiableStateSnapshotEngine,
    verify_snapshot_entry_inclusion_proof,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import (
    GovernedToolRegistration,
    SovereignSwarmOrchestrator,
)
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.security.agent_identity import AgentIdentityBroker, AgentIdentityError
from src.security.ai_firewall import FieldSpec, FirewallBlockedError, ToolSpec
from src.security.confidential_context_broker import ConfidentialContextError
from src.security.crypto_agility import CryptoAgileKeyRing
from src.security.human_approval_gate import BlastRadiusTier
from src.security.ifc_taint_lattice import IfcFlowError
from src.security.policy import AuthorizationError, PolicyEngine
from src.security.tool_supply_chain_guard import (
    ToolAttestationProofError,
    ToolEscalationBlockedError,
    ToolRugPullDetectedError,
    ToolSupplyChainAttestationRegistry,
    ToolSupplyChainError,
    compute_callable_code_sha256,
    sign_tool_supply_chain_attestation,
)
from src.telemetry.audit_chain import TamperEvidentAuditLog


def _make_pure_fee_handler(fee_bps: int, *, tag: str = "v1"):
    def _inner_calc(amount: int) -> int:
        return (amount * fee_bps) // 10_000

    def _handler(args: Mapping[str, object], tenant_id: str, *, mode: str = tag) -> tuple[dict[str, object], int]:
        amt = int(args["amount_cents"])
        return {"fee_cents": _inner_calc(amt), "mode": mode, "tenant_id": tenant_id}, 120

    return _handler


def _build_orchestrator(*, sim_clock: list[float], require_pins: bool = False) -> SovereignSwarmOrchestrator:
    orch = SovereignSwarmOrchestrator(
        local_federation_domain="phase16-inv.swarm.example",
        local_proof_bundle_sha256="a" * 64,
        local_invariant_count=21,
        local_redteam_suite_count=17,
        policy_secret=secrets.token_bytes(32),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(32),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        threshold_custody_secret_512=secrets.token_bytes(64),
        dns_resolver=lambda host, port: ("93.184.216.34",),
        clock=lambda: sim_clock[0],
        require_tool_supply_chain_pins=require_pins,
    )
    orch.containment._config = replace(orch.containment._config, tenant_anomaly_threshold=30)
    return orch


class TestToolSupplyChainAttestationInvariants(unittest.TestCase):
    """Invariant proofs for `ToolSupplyChainAttestationRegistry`."""

    def test_bft_builder_verifier_hkdf_tool_pinning_stateless_code_hashing_and_single_use_proof(self) -> None:
        clock_now = [1_910_010_000.0]
        orch = _build_orchestrator(sim_clock=clock_now)
        reg = orch.tool_supply_chain
        tenant = "tenant-supply-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-supply-inv-1",
            subject="supply-admin",
            tenant_id=tenant,
            scopes={"supplychain:attest", "supplychain:verify"},
            ttl_seconds=600,
        )

        # Pure closure + nested helper + keyword-default hashing changes deterministically on any constant drift
        h_10 = _make_pure_fee_handler(10, tag="standard")
        h_10_same = _make_pure_fee_handler(10, tag="standard")
        h_25 = _make_pure_fee_handler(25, tag="standard")
        h_kw = _make_pure_fee_handler(10, tag="vip")
        self.assertEqual(compute_callable_code_sha256(h_10), compute_callable_code_sha256(h_10_same))
        self.assertNotEqual(compute_callable_code_sha256(h_10), compute_callable_code_sha256(h_25))
        self.assertNotEqual(compute_callable_code_sha256(h_10), compute_callable_code_sha256(h_kw))

        b_cred = orch.identity_broker.issue_credential(agent_id="inv-builder-1", role=SwarmRole.BUILDER)
        v_cred = orch.identity_broker.issue_credential(agent_id="inv-verifier-1", role=SwarmRole.INDEPENDENT_VERIFIER)
        spec = ToolSpec(
            name="calc_settlement_fee",
            fields={"amount_cents": FieldSpec(field_type="int", min_value=1, max_value=1_000_000, required=True)},
        )

        # Security REJECT veto aborts ceremony and burns handle
        veto_h = reg.open_attestation_ceremony(
            capability_token=tok,
            expected_tenant_id=tenant,
            ceremony_id="cer-fee-veto",
            spec=spec,
            semver="1.0.0",
            publisher_id="pub-ledger",
            required_scope="tool:fee",
            blast_radius_tier=BlastRadiusTier.READ_ONLY,
            max_cost_micros=200,
            description="Calculate deterministic integer settlement fee.",
            handler=h_10,
        )
        with self.assertRaises(ToolSupplyChainError):
            reg.attest_and_register_tool(
                capability_token=tok,
                expected_tenant_id=tenant,
                ceremony_id=veto_h.ceremony_id,
                spec=spec,
                semver="1.0.0",
                publisher_id="pub-ledger",
                required_scope="tool:fee",
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                max_cost_micros=200,
                description="Calculate deterministic integer settlement fee.",
                handler=h_10,
                agent_attestations=(
                    sign_tool_supply_chain_attestation(
                        credential=b_cred,
                        ceremony_id=veto_h.ceremony_id,
                        challenge_nonce=veto_h.challenge_nonce,
                        manifest_sha256=veto_h.manifest_sha256,
                        context_sha256=veto_h.context_sha256,
                    ),
                    sign_tool_supply_chain_attestation(
                        credential=v_cred,
                        ceremony_id=veto_h.ceremony_id,
                        challenge_nonce=veto_h.challenge_nonce,
                        manifest_sha256=veto_h.manifest_sha256,
                        context_sha256=veto_h.context_sha256,
                        verdict=AttestationVerdict.REJECT,
                    ),
                ),
            )

        # Valid BUILDER + INDEPENDENT_VERIFIER quorum pins manifest & mints single-use proof
        ok_h = reg.open_attestation_ceremony(
            capability_token=tok,
            expected_tenant_id=tenant,
            ceremony_id="cer-fee-ok",
            spec=spec,
            semver="1.0.0",
            publisher_id="pub-ledger",
            required_scope="tool:fee",
            blast_radius_tier=BlastRadiusTier.READ_ONLY,
            max_cost_micros=200,
            description="Calculate deterministic integer settlement fee.",
            handler=h_10,
        )
        pin = reg.attest_and_register_tool(
            capability_token=tok,
            expected_tenant_id=tenant,
            ceremony_id=ok_h.ceremony_id,
            spec=spec,
            semver="1.0.0",
            publisher_id="pub-ledger",
            required_scope="tool:fee",
            blast_radius_tier=BlastRadiusTier.READ_ONLY,
            max_cost_micros=200,
            description="Calculate deterministic integer settlement fee.",
            handler=h_10,
            agent_attestations=(
                sign_tool_supply_chain_attestation(
                    credential=b_cred,
                    ceremony_id=ok_h.ceremony_id,
                    challenge_nonce=ok_h.challenge_nonce,
                    manifest_sha256=ok_h.manifest_sha256,
                    context_sha256=ok_h.context_sha256,
                ),
                sign_tool_supply_chain_attestation(
                    credential=v_cred,
                    ceremony_id=ok_h.ceremony_id,
                    challenge_nonce=ok_h.challenge_nonce,
                    manifest_sha256=ok_h.manifest_sha256,
                    context_sha256=ok_h.context_sha256,
                ),
            ),
        )
        doc = reg.verify_tool_attestation_proof(
            sealed_attestation_proof=pin.sealed_attestation_proof,
            expected_tenant_id=tenant,
            expected_tool_name="calc_settlement_fee",
            expected_manifest_sha256=pin.manifest_sha256,
            consume_once=True,
        )
        self.assertEqual(doc["semver"], "1.0.0")
        with self.assertRaises(ToolAttestationProofError):
            reg.verify_tool_attestation_proof(
                sealed_attestation_proof=pin.sealed_attestation_proof,
                expected_tenant_id=tenant,
                expected_tool_name="calc_settlement_fee",
                consume_once=True,
            )

    def test_semver_upgrade_rules_kernel_orchestrator_enforcement_and_rugpull_revocation(self) -> None:
        clock_now = [1_910_020_000.0]
        orch = _build_orchestrator(sim_clock=clock_now, require_pins=True)
        tenant = "tenant-kernel-pin"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-kernel-pin",
            subject="kernel-operator",
            tenant_id=tenant,
            scopes={"gateway:invoke", "tool:fee", "supplychain:attest", "supplychain:verify"},
            ttl_seconds=600,
        )
        spec = ToolSpec(
            name="calc_settlement_fee",
            fields={"amount_cents": FieldSpec(field_type="int", min_value=1, max_value=10_000, required=True)},
        )
        desc = "Calculate deterministic integer settlement fee."
        h_v1 = _make_pure_fee_handler(10)
        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=spec,
                    required_scope="tool:fee",
                    max_cost_micros=200,
                    handler=h_v1,
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="calc_settlement_fee",
                    required_output_keys=frozenset({"fee_cents", "mode", "tenant_id"}),
                ),
                description=desc,
            )
        )

        # Unpinned tool fails closed when require_tool_supply_chain_pins=True!
        with self.assertRaises(ToolSupplyChainError):
            orch.execute_governed_tool(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="sess-unpinned",
                request_id="req-unpinned-1",
                tool_name="calc_settlement_fee",
                arguments={"amount_cents": 5000},
            )

        b_cred = orch.identity_broker.issue_credential(agent_id="k-builder", role=SwarmRole.BUILDER)
        v_cred = orch.identity_broker.issue_credential(agent_id="k-verifier", role=SwarmRole.INDEPENDENT_VERIFIER)

        def _pin_version(
            cid: str,
            ver: str,
            fn,
            tier: BlastRadiusTier = BlastRadiusTier.READ_ONLY,
            allow_major: bool = False,
        ) -> None:
            ch = orch.tool_supply_chain.open_attestation_ceremony(
                capability_token=tok,
                expected_tenant_id=tenant,
                ceremony_id=cid,
                spec=spec,
                semver=ver,
                publisher_id="pub-kernel",
                required_scope="tool:fee",
                blast_radius_tier=tier,
                max_cost_micros=200,
                description=desc,
                handler=fn,
            )
            orch.tool_supply_chain.attest_and_register_tool(
                capability_token=tok,
                expected_tenant_id=tenant,
                ceremony_id=cid,
                spec=spec,
                semver=ver,
                publisher_id="pub-kernel",
                required_scope="tool:fee",
                blast_radius_tier=tier,
                max_cost_micros=200,
                description=desc,
                handler=fn,
                agent_attestations=(
                    sign_tool_supply_chain_attestation(
                        credential=b_cred,
                        ceremony_id=cid,
                        challenge_nonce=ch.challenge_nonce,
                        manifest_sha256=ch.manifest_sha256,
                        context_sha256=ch.context_sha256,
                    ),
                    sign_tool_supply_chain_attestation(
                        credential=v_cred,
                        ceremony_id=cid,
                        challenge_nonce=ch.challenge_nonce,
                        manifest_sha256=ch.manifest_sha256,
                        context_sha256=ch.context_sha256,
                    ),
                ),
                allow_major_breaking_upgrade=allow_major,
            )

        _pin_version("cer-k-100", "1.0.0", h_v1)
        out = orch.execute_governed_tool(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-pinned",
            request_id="req-pinned-1",
            tool_name="calc_settlement_fee",
            arguments={"amount_cents": 10_000},
        )
        self.assertEqual(out.frozen_output["fee_cents"], 10)

        # SemVer downgrade blocked; minor non-escalating bump (1.1.0) & explicit major breaking bump (2.0.0) allowed
        with self.assertRaises(ToolEscalationBlockedError):
            _pin_version("cer-k-downgrade", "0.9.9", h_v1)
        h_v11 = _make_pure_fee_handler(15)
        _pin_version("cer-k-110", "1.1.0", h_v11)

        # Because kernel still holds h_v1 while pin moved to h_v11, execute_governed_tool catches drift immediately!
        with self.assertRaises(ToolRugPullDetectedError):
            orch.execute_governed_tool(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="sess-drift",
                request_id="req-drift-1",
                tool_name="calc_settlement_fee",
                arguments={"amount_cents": 10_000},
            )
        self.assertTrue(orch.tool_supply_chain.is_publisher_revoked("pub-kernel", tenant_id=tenant))


class TestVerifiableStateSnapshotRecoveryInvariants(unittest.TestCase):
    """Invariant proofs for `VerifiableStateSnapshotEngine`."""

    def test_rfc6962_merkle_snapshot_chaining_and_exact_geometry_inclusion_proofs(self) -> None:
        clock_now = [1_910_030_000.0]
        orch = _build_orchestrator(sim_clock=clock_now)
        tenant = "tenant-snap-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-snap-inv",
            subject="snap-operator",
            tenant_id=tenant,
            scopes={"recovery:snapshot", "recovery:ratchet", "recovery:restore"},
            ttl_seconds=600,
        )

        # Test exhaustive RFC 6962 inclusion proofs across 1..9 keys (exercising odd/unbalanced tree splits)
        prev_sha = "0" * 64
        for count in range(1, 10):
            entries = {f"key-{i:02d}": {"idx": i, "total": count} for i in range(count)}
            snap, proofs = orch.state_recovery.create_state_snapshot(
                capability_token=tok,
                expected_tenant_id=tenant,
                namespace="ns-merkle",
                snapshot_id=f"snap-cnt-{count}",
                state_entries=entries,
            )
            self.assertEqual(snap.snapshot_generation, count)
            self.assertEqual(snap.parent_snapshot_sha256, prev_sha)
            prev_sha = snap.snapshot_sha256
            for k, val in entries.items():
                self.assertTrue(
                    verify_snapshot_entry_inclusion_proof(
                        proofs[k],
                        expected_tenant_id=tenant,
                        expected_namespace="ns-merkle",
                        expected_entry_key=k,
                        expected_value=val,
                        expected_merkle_root_sha256=snap.state_merkle_root_sha256,
                    )
                )

    def test_generation_floor_ratchet_shamir_break_glass_rollback_and_anti_amnesia_ratchets(self) -> None:
        clock_now = [1_910_040_000.0]
        orch = _build_orchestrator(sim_clock=clock_now)
        tenant = "tenant-ratchet-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-ratchet-op",
            subject="ratchet-op",
            tenant_id=tenant,
            scopes={
                "recovery:snapshot",
                "recovery:ratchet",
                "recovery:restore",
                "lease:acquire",
                "custody:split",
                "custody:reconstruct",
            },
            ttl_seconds=600,
        )
        l1 = orch.lease_coordinator.acquire_lease(
            capability_token=tok,
            expected_tenant_id=tenant,
            resource_key="vault-primary",
            ttl_seconds=120,
        )
        snap1, _ = orch.state_recovery.create_state_snapshot(
            capability_token=tok,
            expected_tenant_id=tenant,
            namespace="positions",
            snapshot_id="snap-g1",
            state_entries={"vault": {"balance": 500}},
        )
        self.assertEqual(snap1.ratchet_floor.fencing_epoch_floor, l1.fencing_epoch)

        # Post-snap1 revocations (WITHOUT passing tracked_token_ids — proving automatic tenant harvesting!)
        bad_tok = orch.policy.mint_scoped_token(
            token_id="jti-auto-harvested-revoked",
            subject="compromised-worker",
            tenant_id=tenant,
            scopes={"gateway:invoke"},
            ttl_seconds=300,
        )
        orch.policy.revoke_token("jti-auto-harvested-revoked")
        orch.identity_broker.issue_credential(agent_id="revoked-builder-9", role=SwarmRole.BUILDER)
        orch.identity_broker.revoke_agent("revoked-builder-9")

        orch.lease_coordinator.release_lease(
            capability_token=tok,
            expected_tenant_id=tenant,
            sealed_grant=l1.sealed_grant,
        )
        l2 = orch.lease_coordinator.acquire_lease(
            capability_token=tok,
            expected_tenant_id=tenant,
            resource_key="vault-primary",
            ttl_seconds=120,
        )
        orch.lease_coordinator.release_lease(
            capability_token=tok,
            expected_tenant_id=tenant,
            sealed_grant=l2.sealed_grant,
        )

        snap2, _ = orch.state_recovery.create_state_snapshot(
            capability_token=tok,
            expected_tenant_id=tenant,
            namespace="positions",
            snapshot_id="snap-g2",
            state_entries={"vault": {"balance": 10}},
            tracked_agent_ids=("revoked-builder-9",),
        )
        self.assertIn("jti-auto-harvested-revoked", snap2.ratchet_floor.known_revoked_tokens)
        orch.state_recovery.advance_generation_floor(
            capability_token=tok,
            expected_tenant_id=tenant,
            namespace="positions",
            min_allowed_generation=2,
        )

        with self.assertRaises(SnapshotTimeWarpError):
            orch.state_recovery.restore_verified_snapshot(
                capability_token=tok,
                expected_tenant_id=tenant,
                expected_namespace="positions",
                sealed_snapshot_envelope=snap1.sealed_snapshot_envelope,
            )

        # Authorize deep rollback via (2, 3) Shamir break-glass quorum
        for cid in ("c1", "c2", "c3"):
            orch.threshold_custody.register_custodian(cid)
        manifest, shares = orch.threshold_custody.create_threshold_split(
            capability_token=tok,
            expected_tenant_id=tenant,
            split_id="split-deep-rb",
            custodian_ids=("c1", "c2", "c3"),
            threshold_k=2,
        )
        bg = orch.threshold_custody.reconstruct_and_authorize_break_glass(
            capability_token=tok,
            expected_tenant_id=tenant,
            sealed_manifest=manifest.sealed_manifest,
            submitted_shares=(shares[0], shares[1]),
            action_name=SNAPSHOT_DEEP_ROLLBACK_BREAK_GLASS_ACTION,
            action_payload={
                "min_allowed_generation": 2,
                "namespace": "positions",
                "snapshot_generation": 1,
                "snapshot_id": "snap-g1",
                "snapshot_sha256": snap1.snapshot_sha256,
                "tenant_id": tenant,
            },
        )
        outcome = orch.state_recovery.restore_verified_snapshot(
            capability_token=tok,
            expected_tenant_id=tenant,
            expected_namespace="positions",
            sealed_snapshot_envelope=snap1.sealed_snapshot_envelope,
            sealed_break_glass_receipt=bg.sealed_break_glass_receipt,
            min_threshold_k=2,
        )
        self.assertEqual(outcome.restored_state["vault"]["balance"], 500)
        self.assertIn("jti-auto-harvested-revoked", outcome.preserved_security_ratchet.known_revoked_tokens)
        with self.assertRaises(AuthorizationError):
            orch.policy.authorize(token=bad_tok, expected_tenant_id=tenant, required_scope="gateway:invoke")
        with self.assertRaises(AgentIdentityError):
            orch.identity_broker.issue_credential(agent_id="revoked-builder-9", role=SwarmRole.BUILDER)

        # Distributed fencing coordinator was ratcheted too: next lease MUST strictly exceed l2.fencing_epoch!
        l3 = orch.lease_coordinator.acquire_lease(
            capability_token=tok,
            expected_tenant_id=tenant,
            resource_key="vault-primary",
            ttl_seconds=120,
        )
        self.assertGreater(l3.fencing_epoch, l2.fencing_epoch)

        orch.state_recovery.verify_restore_proof(
            sealed_restore_proof=outcome.sealed_restore_proof,
            expected_tenant_id=tenant,
            expected_namespace="positions",
            expected_snapshot_id="snap-g1",
            consume_once=True,
        )
        with self.assertRaises(StateRestoreProofError):
            orch.state_recovery.verify_restore_proof(
                sealed_restore_proof=outcome.sealed_restore_proof,
                expected_tenant_id=tenant,
                expected_namespace="positions",
                expected_snapshot_id="snap-g1",
                consume_once=True,
            )


class TestAdaptiveConcurrencyAdmissionInvariants(unittest.TestCase):
    """Invariant proofs for `AdaptiveConcurrencyAdmissionGuard` and 20-engine orchestrator sync."""

    def test_zero_float_vegas_aimd_scaling_tenant_fair_share_and_slowloris_auto_reaping(self) -> None:
        clock_now = [1_910_050_000.0]
        keyring = CryptoAgileKeyRing()
        keyring.add_key(kid="adm-k1", key_material=secrets.token_bytes(32), algorithm="HMAC-SHA256", make_active=True)
        policy = PolicyEngine(signing_key=secrets.token_bytes(32), clock=lambda: clock_now[0])
        shield = WalletShield(
            ShieldConfig(tenant_budget_micros=50_000, global_budget_micros=200_000, window_seconds=60.0),
            clock=lambda: clock_now[0],
        )
        audit = TamperEvidentAuditLog(integrity_key=secrets.token_bytes(32), clock=lambda: clock_now[0])
        containment = SelfHealingCoordinator(
            ContainmentConfig(component_name="adm-inv", tenant_anomaly_threshold=20),
            audit_log=audit,
            wallet_shield=shield,
            clock=lambda: clock_now[0],
        )
        guard = AdaptiveConcurrencyAdmissionGuard(
            policy_engine=policy,
            wallet_shield=shield,
            keyring=keyring,
            audit_log=audit,
            containment=containment,
            initial_limit=4,
            min_limit=2,
            max_limit=8,
            max_tenant_share_pct=50,
            max_hold_ms=2_000,
            congestion_rtt_floor_ms=25,
            clock=lambda: clock_now[0],
        )

        tok_a = policy.mint_scoped_token(
            token_id="tok-adm-a", subject="sub-a", tenant_id="tenant-a", scopes={"admission:acquire"}, ttl_seconds=600
        )
        tok_b = policy.mint_scoped_token(
            token_id="tok-adm-b", subject="sub-b", tenant_id="tenant-b", scopes={"admission:acquire"}, ttl_seconds=600
        )

        # Acquire 2 tickets on A (50% cap reached) and 1 on B (>= 50% global utilization -> triggers additive +1!)
        ta1 = guard.acquire_admission_ticket(capability_token=tok_a, expected_tenant_id="tenant-a", operation_tag="op1")
        ta2 = guard.acquire_admission_ticket(capability_token=tok_a, expected_tenant_id="tenant-a", operation_tag="op2")
        with self.assertRaises(ConcurrencyBackpressureError):
            guard.acquire_admission_ticket(capability_token=tok_a, expected_tenant_id="tenant-a", operation_tag="op3")

        tb1 = guard.acquire_admission_ticket(capability_token=tok_b, expected_tenant_id="tenant-b", operation_tag="opb")
        clock_now[0] += 0.010
        out_b1 = guard.release_admission_ticket(
            capability_token=tok_b, expected_tenant_id="tenant-b", ticket=tb1, observed_rtt_ms=10
        )
        self.assertEqual(out_b1.updated_limit, 5)
        self.assertFalse(out_b1.congested)

        # Settle ta1 cleanly, let ta2 stall past max_hold_ms (3s > 2s), then next acquire auto-reaps ta2 & backs off!
        out_a1 = guard.release_admission_ticket(
            capability_token=tok_a, expected_tenant_id="tenant-a", ticket=ta1, observed_rtt_ms=12
        )
        guard.verify_admission_proof(
            sealed_admission_proof=out_a1.sealed_admission_proof,
            expected_tenant_id="tenant-a",
            expected_ticket_id=ta1.ticket_id,
            consume_once=True,
        )
        with self.assertRaises(AdmissionProofVerificationError):
            guard.verify_admission_proof(
                sealed_admission_proof=out_a1.sealed_admission_proof,
                expected_tenant_id="tenant-a",
                expected_ticket_id=ta1.ticket_id,
                consume_once=True,
            )

        clock_now[0] += 3.0
        tb2 = guard.acquire_admission_ticket(capability_token=tok_b, expected_tenant_id="tenant-b", operation_tag="opb2")
        self.assertEqual(guard.tenant_inflight("tenant-a"), 0)
        self.assertLess(guard.current_limit, out_a1.updated_limit)
        guard.release_admission_ticket(
            capability_token=tok_b, expected_tenant_id="tenant-b", ticket=tb2, observed_rtt_ms=10
        )

    def test_orchestrator_20_subsystem_secret_sync_and_north_star_v7_gate_self_test(self) -> None:
        clock_now = [1_910_060_000.0]
        orch = _build_orchestrator(sim_clock=clock_now)
        top_secret = "v7_twenty_engine_master_secret_token_889900"
        orch.register_runtime_secret(top_secret)

        # Verify every single one of the 20 secret-redacting/blocking subsystems received the secret!
        for engine in (
            orch.forensics,
            orch.human_gate,
            orch.triager,
            orch.immunity_synthesizer,
            orch.shadow_verifier,
            orch.canary_sentinel,
            orch.fenced_store,
            orch.semantic_quorum,
            orch.pqc_anchor,
            orch.temporal_monitor,
            orch.threshold_custody,
            orch.enclave_sandbox,
            orch.commit_reveal,
            orch.fair_scheduler,
            orch.tool_supply_chain,
            orch.state_recovery,
            orch.adaptive_admission,
        ):
            bag = getattr(engine, "_registered_secrets", None)
            if bag is None:
                bag = getattr(engine, "_extra_secrets", None)
            self.assertIsNotNone(bag, f"Missing secret store on {type(engine).__name__}")
            self.assertIn(top_secret, bag)

        with self.assertRaises(FirewallBlockedError):
            orch.firewall.scan_outbound_text(f"leak:{top_secret}")

        tok = orch.policy.mint_scoped_token(
            token_id="tok-20sync",
            subject="sync-op",
            tenant_id="tenant-20sync",
            scopes={
                "supplychain:attest",
                "recovery:snapshot",
                "admission:acquire",
                "ifc:label",
                "context:ingest",
                "context:detokenize:pii",
            },
            ttl_seconds=600,
        )
        # ConfidentialContextBroker (19th) & DynamicIfcFlowGuard (20th) & Phase 16 engines actively scrub/block it:
        from src.security.ifc_taint_lattice import (
            IfcConfidentialityLevel,
            IfcIntegrityLevel,
            IfcSecurityLabel,
        )

        self.assertIn(top_secret, orch.confidential_context._registered_global_secrets)
        scrubbed = orch.confidential_context.scrub_sink_output(
            expected_tenant_id="tenant-20sync",
            session_id="sess-20",
            raw_output={"echo": f"leaked:{top_secret}"},
        )
        self.assertNotIn(top_secret, str(dict(scrubbed)))
        with self.assertRaises(IfcFlowError):
            orch.ifc_guard.ingest_labeled_artifact(
                capability_token=tok,
                expected_tenant_id="tenant-20sync",
                artifact_id="art-leak-20",
                label=IfcSecurityLabel(IfcConfidentialityLevel.PUBLIC, frozenset(), IfcIntegrityLevel.VERIFIED_AGENT),
                payload={"leak": top_secret},
            )
        with self.assertRaises(ToolSupplyChainError):
            orch.tool_supply_chain.open_attestation_ceremony(
                capability_token=tok,
                expected_tenant_id="tenant-20sync",
                ceremony_id="cer-secret-leak",
                spec=ToolSpec(name="t_leak", fields={"x": FieldSpec(field_type="str", max_length=16, required=True)}),
                semver="1.0.0",
                publisher_id="pub-1",
                required_scope="tool:x",
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                max_cost_micros=10,
                description=f"Tool leaking {top_secret} in description",
                handler=_make_pure_fee_handler(5),
            )
        with self.assertRaises(StateRecoveryError):
            orch.state_recovery.create_state_snapshot(
                capability_token=tok,
                expected_tenant_id="tenant-20sync",
                namespace="ns1",
                snapshot_id="snap-leak",
                state_entries={"k": {"v": top_secret}},
            )
        with self.assertRaises(ConcurrencyAdmissionError):
            orch.adaptive_admission.acquire_admission_ticket(
                capability_token=tok,
                expected_tenant_id="tenant-20sync",
                operation_tag=top_secret,
            )

        summary = run_north_star_v7_self_test()
        self.assertEqual(summary["restored_balance_cents"], 250_000)
        self.assertEqual(v7_demo_main(["--self-test"]), 0)


if __name__ == "__main__":
    unittest.main()
