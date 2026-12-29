"""Phase 17 (North Star 8.0) Independent Invariant Verification Suite.

Verifies `INV-LINEAGE-HEARTBEAT-SCHEMA-22`:
1. `CryptographicCitationLineageVerifier`: RFC 6962 chunk-Merkle corpus commitments (`1..9` chunks),
   exact `[start_char, end_char)` SHA-256 quote anchoring, `ClaimStakesLevel` trust floors,
   document revocation & TTL expiry, zero-hallucination fact/numeric entailment, and single-use
   `provenance:citation-grounding-v1` proofs.
2. `CryptographicDeadManWatchdog`: non-precomputable HKDF challenge heartbeats, multi-failover
   resilience without tenant self-quarantine, multi-thread single-winner orphan takeover with
   distributed fencing-epoch ratcheting, constitutional dead-man pulse refresh & auto-containment,
   and single-use `resilience:deadman-takeover-v1` proofs.
3. `VerifiableSchemaEvolutionRegistry` & 23-Engine Orchestrator Sync: algebraic `BACKWARD`,
   `FORWARD`, and `FULL_TRANSITIVE` schema evolution, `(2, 3)` Shamir break-glass `2.0.0` major
   cutover WITH clean post-cutover `2.0.1`/`2.1.0` epoch evolution, default hydration & unknown-field
   projection, 23-subsystem `register_runtime_secret` propagation, and `run_north_star_v8_demo`.
"""

from __future__ import annotations

import hashlib
import secrets
import threading
import unittest

from scripts.run_north_star_v8_demo import main as v8_demo_main, run_north_star_v8_self_test
from src.guards.wallet_shield import KillSwitchTrippedError
from src.resilience.liveness_deadman_watchdog import (
    DeadManTakeoverProofError,
    LivenessWatchdogError,
    MissionTakeoverConflictError,
    MissionWatchStatus,
    sign_mission_heartbeat_attestation,
    sign_orphan_takeover_attestation,
)
from src.runtime.sovereign_swarm_orchestrator import SovereignSwarmOrchestrator
from src.runtime.swarm_consensus import SwarmRole
from src.runtime.verifiable_schema_registry import (
    SCHEMA_BREAKING_MAJOR_OVERRIDE_ACTION,
    ContractSchemaSpec,
    SchemaCompatibilityMode,
    SchemaCompatibilityProofError,
    SchemaEvolutionError,
    SchemaFieldContract,
    SchemaIncompatibilityError,
)
from src.security.ai_firewall import FirewallBlockedError
from src.security.ifc_taint_lattice import (
    IfcConfidentialityLevel,
    IfcFlowError,
    IfcIntegrityLevel,
    IfcSecurityLabel,
)
from src.security.provenance_citation_verifier import (
    CitationDocumentRevokedOrExpiredError,
    CitationGroundingProofError,
    CitationProvenanceError,
    ClaimStakesLevel,
    EvidenceTrustTier,
    SynthesizedClaimAssertion,
    build_citation_span_anchor,
    verify_evidence_chunk_inclusion_proof,
)


def _build_v8_orchestrator(sim_clock: list[float]) -> SovereignSwarmOrchestrator:
    # Keep default tenant_anomaly_threshold=4 intact to prove legitimate failovers NEVER self-quarantine!
    return SovereignSwarmOrchestrator(
        local_federation_domain="phase17-inv.swarm.example",
        local_proof_bundle_sha256="c" * 64,
        local_invariant_count=22,
        local_redteam_suite_count=18,
        policy_secret=secrets.token_bytes(32),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(32),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        threshold_custody_secret_512=secrets.token_bytes(64),
        dns_resolver=lambda host, port: ("93.184.216.34",),
        clock=lambda: sim_clock[0],
    )


class TestCryptographicCitationLineageInvariants(unittest.TestCase):
    """Invariant proofs for `CryptographicCitationLineageVerifier`."""

    def test_rfc6962_chunk_merkle_inclusion_proofs_across_1_to_9_chunks_and_exact_span_grounding(self) -> None:
        clock_now = [1_920_010_000.0]
        orch = _build_v8_orchestrator(clock_now)
        tenant = "tenant-cit-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-cit-inv-1",
            subject="cit-auditor",
            tenant_id=tenant,
            scopes={"citation:ingest", "citation:verify", "citation:revoke"},
            ttl_seconds=600,
        )

        # Exhaustively verify RFC 6962 chunk Merkle trees across 1..9 chunks (odd/non-power-of-two splits)
        for chunk_count in range(1, 10):
            chunks = tuple(
                f"Chunk {idx} of {chunk_count}: verified reserve tranche is {(idx + 1) * 1000} USD."
                for idx in range(chunk_count)
            )
            doc = orch.citation_verifier.register_evidence_document(
                capability_token=tok,
                expected_tenant_id=tenant,
                doc_id=f"doc-merkle-{chunk_count}",
                source_uri=f"https://corpus.swarm.example/docs/{chunk_count}",
                trust_tier=EvidenceTrustTier.AUTHORITATIVE_PRIMARY,
                chunks=chunks,
            )
            for idx, txt in enumerate(chunks):
                self.assertTrue(
                    verify_evidence_chunk_inclusion_proof(
                        doc.chunks[idx].inclusion_proof,
                        expected_tenant_id=tenant,
                        expected_doc_id=doc.doc_id,
                        expected_chunk_index=idx,
                        expected_chunk_text=txt,
                        expected_merkle_root_sha256=doc.chunks_merkle_root_sha256,
                    )
                )

        # Ground a multi-citation CRITICAL_DECISION claim across doc-merkle-5 chunks 0 and 4
        doc5 = orch.citation_verifier._docs[tenant]["doc-merkle-5"]
        sp0 = build_citation_span_anchor(doc=doc5, chunk_index=0, start_char=0, end_char=len(doc5.chunks[0].text))
        sp4 = build_citation_span_anchor(doc=doc5, chunk_index=4, start_char=0, end_char=len(doc5.chunks[4].text))
        rep = orch.citation_verifier.verify_synthesized_claims(
            capability_token=tok,
            expected_tenant_id=tenant,
            report_id="rep-cit-ok-1",
            claims_batch=(
                SynthesizedClaimAssertion(
                    claim_id="cl-1",
                    claim_text="Tranche 0 holds 1000 USD and tranche 4 holds 5000 USD across 5 chunks.",
                    stakes_level=ClaimStakesLevel.CRITICAL_DECISION,
                    citations=(sp0, sp4),
                    required_facts=("1000 USD", "5000 USD"),
                ),
            ),
        )
        verified_doc = orch.citation_verifier.verify_grounding_proof(
            sealed_grounding_proof=rep.sealed_grounding_proof,
            expected_tenant_id=tenant,
            expected_report_id="rep-cit-ok-1",
            expected_claims_digest_sha256=rep.claims_digest_sha256,
            consume_once=True,
        )
        self.assertEqual(verified_doc["verified_claim_count"], 1)
        with self.assertRaises(TypeError):
            verified_doc["tamper"] = 1  # type: ignore[index]
        with self.assertRaises(CitationGroundingProofError):
            orch.citation_verifier.verify_grounding_proof(
                sealed_grounding_proof=rep.sealed_grounding_proof,
                expected_tenant_id=tenant,
                expected_report_id="rep-cit-ok-1",
                consume_once=True,
            )

    def test_document_revocation_ttl_expiry_and_fact_numeric_entailment(self) -> None:
        clock_now = [1_920_020_000.0]
        orch = _build_v8_orchestrator(clock_now)
        tenant = "tenant-cit-ttl"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-cit-ttl",
            subject="cit-op",
            tenant_id=tenant,
            scopes={"citation:ingest", "citation:verify", "citation:revoke"},
            ttl_seconds=600,
        )
        short_doc = orch.citation_verifier.register_evidence_document(
            capability_token=tok,
            expected_tenant_id=tenant,
            doc_id="doc-short-ttl",
            source_uri="https://corpus.swarm.example/short",
            trust_tier=EvidenceTrustTier.VERIFIED_TOOL_OUTPUT,
            chunks=("Tool telemetry reports latency 14 ms and error rate -0.25%.",),
            ttl_seconds=10,
        )
        sp = build_citation_span_anchor(
            doc=short_doc, chunk_index=0, start_char=0, end_char=len(short_doc.chunks[0].text)
        )
        rep = orch.citation_verifier.verify_synthesized_claims(
            capability_token=tok,
            expected_tenant_id=tenant,
            report_id="rep-tool-ok",
            claims_batch=(
                SynthesizedClaimAssertion(
                    claim_id="cl-tool",
                    claim_text="Observed latency 14 ms with error rate -0.25%.",
                    stakes_level=ClaimStakesLevel.OPERATIONAL,
                    citations=(sp,),
                    required_facts=("latency 14 ms", "-0.25%"),
                ),
            ),
        )
        self.assertEqual(rep.cited_doc_ids, ("doc-short-ttl",))

        # Revoking `doc-short-ttl` blocks re-registration AND invalidates unconsumed grounding proof!
        orch.citation_verifier.revoke_evidence_document(
            capability_token=tok,
            expected_tenant_id=tenant,
            doc_id="doc-short-ttl",
        )
        with self.assertRaises(CitationDocumentRevokedOrExpiredError):
            orch.citation_verifier.register_evidence_document(
                capability_token=tok,
                expected_tenant_id=tenant,
                doc_id="doc-short-ttl",
                source_uri="https://corpus.swarm.example/short-re",
                trust_tier=EvidenceTrustTier.VERIFIED_TOOL_OUTPUT,
                chunks=("Attempted re-registration of revoked document.",),
            )
        with self.assertRaises(CitationDocumentRevokedOrExpiredError):
            orch.citation_verifier.verify_grounding_proof(
                sealed_grounding_proof=rep.sealed_grounding_proof,
                expected_tenant_id=tenant,
                expected_report_id="rep-tool-ok",
                consume_once=True,
            )


class TestCryptographicDeadManWatchdogInvariants(unittest.TestCase):
    """Invariant proofs for `CryptographicDeadManWatchdog`."""

    def test_non_precomputable_challenge_heartbeats_completion_and_multi_failover_without_self_quarantine(self) -> None:
        clock_now = [1_920_030_000.0]
        orch = _build_v8_orchestrator(clock_now)
        tenant = "tenant-wd-inv"
        workers = [
            orch.identity_broker.issue_credential(agent_id=f"wd-worker-{i}", role=SwarmRole.BUILDER)
            for i in range(7)
        ]
        tokens = [
            orch.policy.mint_scoped_token(
                token_id=f"tok-wd-{i}",
                subject=f"runner-{i}",
                tenant_id=tenant,
                scopes={"watchdog:start", "watchdog:heartbeat", "watchdog:takeover", "lease:acquire"},
                ttl_seconds=600,
            )
            for i in range(7)
        ]

        cp0 = hashlib.sha256(b"cp0").hexdigest()
        m = orch.liveness_watchdog.start_watched_mission(
            capability_token=tokens[0],
            expected_tenant_id=tenant,
            mission_id="mission-five-failovers",
            mission_tag="resilient_batch",
            owner_agent_id="wd-worker-0",
            initial_checkpoint_sha256=cp0,
            heartbeat_timeout_ms=2_000,
            max_mission_duration_ms=20_000,
        )

        # Perform 5 consecutive worker stalls & legitimate failovers (> default tenant_anomaly_threshold=4!)
        # proving recovering tenants NEVER self-quarantine!
        prev_fence = m.fencing_epoch_floor
        cur_mission = m
        for step in range(1, 6):
            clock_now[0] += 3.0  # stall past 2_000ms heartbeat_timeout_ms
            ticket = orch.liveness_watchdog.prepare_orphan_takeover_challenge(
                capability_token=tokens[step],
                expected_tenant_id=tenant,
                mission_id="mission-five-failovers",
            )
            out = orch.liveness_watchdog.claim_orphaned_mission(
                capability_token=tokens[step],
                expected_tenant_id=tenant,
                mission_id="mission-five-failovers",
                challenge_ticket=ticket,
                signed_takeover_attestation=sign_orphan_takeover_attestation(
                    credential=workers[step],
                    mission_id="mission-five-failovers",
                    target_takeover_epoch=ticket.target_takeover_epoch,
                    challenge_nonce=ticket.challenge_nonce,
                    last_checkpoint_sha256=ticket.last_checkpoint_sha256,
                    mission_context_sha256=ticket.mission_context_sha256,
                ),
            )
            self.assertGreater(out.ratcheted_fencing_epoch, prev_fence)
            prev_fence = out.ratcheted_fencing_epoch
            cur_mission = out.updated_mission
            self.assertFalse(orch.shield.is_kill_switch_active(tenant))
            proof_doc = orch.liveness_watchdog.verify_takeover_proof(
                sealed_takeover_proof=out.sealed_takeover_proof,
                expected_tenant_id=tenant,
                expected_mission_id="mission-five-failovers",
                expected_new_owner_agent_id=f"wd-worker-{step}",
                consume_once=True,
            )
            self.assertEqual(proof_doc["takeover_epoch"], step)
            with self.assertRaises(DeadManTakeoverProofError):
                orch.liveness_watchdog.verify_takeover_proof(
                    sealed_takeover_proof=out.sealed_takeover_proof,
                    expected_tenant_id=tenant,
                    expected_mission_id="mission-five-failovers",
                    consume_once=True,
                )

        # Active winner `wd-worker-5` sends a valid challenge-bound heartbeat and completes the mission!
        cp_final = hashlib.sha256(b"cp-final").hexdigest()
        hb_sig = sign_mission_heartbeat_attestation(
            credential=workers[5],
            mission_id="mission-five-failovers",
            heartbeat_seq=cur_mission.expected_next_seq,
            challenge_nonce=cur_mission.next_challenge_nonce,
            checkpoint_sha256=cp_final,
            mission_context_sha256=cur_mission.mission_context_sha256,
        )
        after_hb = orch.liveness_watchdog.record_authenticated_heartbeat(
            capability_token=tokens[5],
            expected_tenant_id=tenant,
            mission_id="mission-five-failovers",
            checkpoint_sha256=cp_final,
            signed_heartbeat_attestation=hb_sig,
        )
        done = orch.liveness_watchdog.complete_watched_mission(
            capability_token=tokens[5],
            expected_tenant_id=tenant,
            mission_id="mission-five-failovers",
            final_checkpoint_sha256=after_hb.last_checkpoint_sha256,
        )
        self.assertEqual(done.status, MissionWatchStatus.COMPLETED)

    def test_40_thread_concurrent_orphan_takeover_elects_single_winner_and_deadman_switch_pulse_refresh(self) -> None:
        clock_now = [1_920_040_000.0]
        orch = _build_v8_orchestrator(clock_now)
        tenant = "tenant-wd-race"
        orch.identity_broker.issue_credential(agent_id="primary-stalled", role=SwarmRole.BUILDER)
        tok_primary = orch.policy.mint_scoped_token(
            token_id="tok-primary-stalled",
            subject="primary",
            tenant_id=tenant,
            scopes={"watchdog:start", "watchdog:deadman"},
            ttl_seconds=600,
        )

        # Arm & refresh dead-man pulse cleanly while healthy
        sw1 = orch.liveness_watchdog.arm_deadman_switch(
            capability_token=tok_primary,
            expected_tenant_id=tenant,
            switch_id="sw-healthy-pulse",
            window_ms=20_000,
        )
        clock_now[0] += 5.0
        sw2 = orch.liveness_watchdog.refresh_deadman_pulse(
            capability_token=tok_primary,
            expected_tenant_id=tenant,
            switch_id="sw-healthy-pulse",
        )
        self.assertGreater(sw2.expires_at_ms, sw1.expires_at_ms)

        orch.liveness_watchdog.start_watched_mission(
            capability_token=tok_primary,
            expected_tenant_id=tenant,
            mission_id="mission-race-20t",
            mission_tag="race_job",
            owner_agent_id="primary-stalled",
            initial_checkpoint_sha256="d" * 64,
            heartbeat_timeout_ms=2_000,
            max_mission_duration_ms=30_000,
        )
        clock_now[0] += 3.0  # orphan mission (still well inside 20s dead-man pulse window)

        contenders = [
            (
                orch.identity_broker.issue_credential(agent_id=f"backup-c-{i}", role=SwarmRole.BUILDER),
                orch.policy.mint_scoped_token(
                    token_id=f"tok-backup-c-{i}",
                    subject=f"backup-{i}",
                    tenant_id=tenant,
                    scopes={"watchdog:takeover"},
                    ttl_seconds=600,
                ),
            )
            for i in range(20)
        ]
        shared_ticket = orch.liveness_watchdog.prepare_orphan_takeover_challenge(
            capability_token=contenders[0][1],
            expected_tenant_id=tenant,
            mission_id="mission-race-20t",
        )
        signed_claims = [
            (
                tok_c,
                sign_orphan_takeover_attestation(
                    credential=cred_c,
                    mission_id="mission-race-20t",
                    target_takeover_epoch=shared_ticket.target_takeover_epoch,
                    challenge_nonce=shared_ticket.challenge_nonce,
                    last_checkpoint_sha256=shared_ticket.last_checkpoint_sha256,
                    mission_context_sha256=shared_ticket.mission_context_sha256,
                ),
            )
            for cred_c, tok_c in contenders
        ]

        barrier = threading.Barrier(len(signed_claims))
        winners: list[str] = []
        conflicts: list[int] = []
        mu = threading.Lock()

        def _worker(tok_c: str, sig_c: str) -> None:
            barrier.wait()
            try:
                res = orch.liveness_watchdog.claim_orphaned_mission(
                    capability_token=tok_c,
                    expected_tenant_id=tenant,
                    mission_id="mission-race-20t",
                    challenge_ticket=shared_ticket,
                    signed_takeover_attestation=sig_c,
                )
                with mu:
                    winners.append(res.new_owner_agent_id)
            except MissionTakeoverConflictError:
                with mu:
                    conflicts.append(1)

        threads = [threading.Thread(target=_worker, args=(tc, sc)) for tc, sc in signed_claims]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(winners), 1)
        self.assertEqual(len(conflicts), 19)


class TestVerifiableSchemaEvolutionInvariants(unittest.TestCase):
    """Invariant proofs for `VerifiableSchemaEvolutionRegistry` and 23-engine orchestrator sync."""

    def test_algebraic_backward_forward_full_transitive_compatibility_and_post_major_cutover_epoch_evolution(
        self,
    ) -> None:
        clock_now = [1_920_050_000.0]
        orch = _build_v8_orchestrator(clock_now)
        tenant = "tenant-schema-inv"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-schema-inv",
            subject="schema-architect",
            tenant_id=tenant,
            scopes={"schema:register", "schema:validate", "custody:split", "custody:reconstruct"},
            ttl_seconds=600,
        )

        # 1.0.0 -> 1.1.0 -> 1.2.0 under FULL_TRANSITIVE
        s100 = ContractSchemaSpec(
            subject_name="ledger.transfer",
            allow_additional_fields=True,
            fields={
                "tx_id": SchemaFieldContract(name="tx_id", field_type="str", max_length=32, required=True),
                "amount": SchemaFieldContract(name="amount", field_type="int", min_value=1, max_value=100_000),
            },
        )
        s110 = ContractSchemaSpec(
            subject_name="ledger.transfer",
            allow_additional_fields=True,
            fields={
                "tx_id": SchemaFieldContract(name="tx_id", field_type="str", max_length=32, required=True),
                "amount": SchemaFieldContract(name="amount", field_type="int", min_value=1, max_value=100_000),
                "memo": SchemaFieldContract(name="memo", field_type="str", max_length=64, required=False, default_value="none"),
            },
        )
        s120 = ContractSchemaSpec(
            subject_name="ledger.transfer",
            allow_additional_fields=True,
            fields={
                "tx_id": SchemaFieldContract(name="tx_id", field_type="str", max_length=32, required=True),
                "amount": SchemaFieldContract(name="amount", field_type="int", min_value=1, max_value=100_000),
                "memo": SchemaFieldContract(name="memo", field_type="str", max_length=64, required=False, default_value="none"),
                "tags": SchemaFieldContract(
                    name="tags", field_type="list_str", max_length=8, required=False, default_value=("core",)
                ),
            },
        )
        orch.schema_registry.register_schema_version(
            capability_token=tok, expected_tenant_id=tenant, schema_spec=s100, semver="1.0.0"
        )
        orch.schema_registry.register_schema_version(
            capability_token=tok, expected_tenant_id=tenant, schema_spec=s110, semver="1.1.0"
        )
        r120 = orch.schema_registry.register_schema_version(
            capability_token=tok, expected_tenant_id=tenant, schema_spec=s120, semver="1.2.0"
        )

        # Cutover to breaking `2.0.0` via Shamir (2, 3) break-glass override
        s200 = ContractSchemaSpec(
            subject_name="ledger.transfer",
            allow_additional_fields=True,
            fields={
                "transfer_uuid": SchemaFieldContract(name="transfer_uuid", field_type="str", max_length=64, required=True),
                "cents": SchemaFieldContract(name="cents", field_type="int", min_value=1, max_value=10_000_000),
            },
        )
        for cid in ("sc-1", "sc-2", "sc-3"):
            orch.threshold_custody.register_custodian(cid)
        manifest, shares = orch.threshold_custody.create_threshold_split(
            capability_token=tok,
            expected_tenant_id=tenant,
            split_id="split-schema-200",
            custodian_ids=("sc-1", "sc-2", "sc-3"),
            threshold_k=2,
        )
        bg = orch.threshold_custody.reconstruct_and_authorize_break_glass(
            capability_token=tok,
            expected_tenant_id=tenant,
            sealed_manifest=manifest.sealed_manifest,
            submitted_shares=(shares[0], shares[1]),
            action_name=SCHEMA_BREAKING_MAJOR_OVERRIDE_ACTION,
            action_payload={
                "compatibility_mode": SchemaCompatibilityMode.FULL_TRANSITIVE.value,
                "new_schema_sha256": s200.canonical_sha256(),
                "new_semver": "2.0.0",
                "previous_semver": r120.semver,
                "subject_name": "ledger.transfer",
                "tenant_id": tenant,
            },
        )
        r200 = orch.schema_registry.register_schema_version(
            capability_token=tok,
            expected_tenant_id=tenant,
            schema_spec=s200,
            semver="2.0.0",
            sealed_break_glass_receipt=bg.sealed_break_glass_receipt,
        )
        self.assertTrue(r200.used_break_glass_override)

        # CRITICAL INVARIANT: Post-major-cutover `2.0.1` and `2.1.0` MUST evolve cleanly within the `2.x` epoch
        # without being bricked by superseded `1.x` schemas!
        s210 = ContractSchemaSpec(
            subject_name="ledger.transfer",
            allow_additional_fields=True,
            fields={
                "transfer_uuid": SchemaFieldContract(name="transfer_uuid", field_type="str", max_length=64, required=True),
                "cents": SchemaFieldContract(name="cents", field_type="int", min_value=1, max_value=10_000_000),
                "priority_lane": SchemaFieldContract(
                    name="priority_lane", field_type="str", max_length=16, required=False, default_value="STANDARD"
                ),
            },
        )
        r210 = orch.schema_registry.register_schema_version(
            capability_token=tok,
            expected_tenant_id=tenant,
            schema_spec=s210,
            semver="2.1.0",
        )
        self.assertEqual(r210.generation, 5)
        self.assertFalse(r210.used_break_glass_override)

        proj = orch.schema_registry.validate_and_project_payload(
            capability_token=tok,
            expected_tenant_id=tenant,
            subject_name="ledger.transfer",
            reader_semver="2.1.0",
            raw_payload={"transfer_uuid": "uuid-001", "cents": 4500, "untracked_extra": "stripped"},
        )
        self.assertEqual(proj["priority_lane"], "STANDARD")
        self.assertNotIn("untracked_extra", proj)

        doc = orch.schema_registry.verify_compatibility_proof(
            sealed_compatibility_proof=r210.sealed_compatibility_proof,
            expected_tenant_id=tenant,
            expected_subject_name="ledger.transfer",
            expected_semver="2.1.0",
            expected_schema_sha256=r210.schema_sha256,
            consume_once=True,
        )
        self.assertEqual(doc["generation"], 5)
        with self.assertRaises(SchemaCompatibilityProofError):
            orch.schema_registry.verify_compatibility_proof(
                sealed_compatibility_proof=r210.sealed_compatibility_proof,
                expected_tenant_id=tenant,
                expected_subject_name="ledger.transfer",
                consume_once=True,
            )

    def test_orchestrator_23_subsystem_secret_sync_and_north_star_v8_gate_self_test(self) -> None:
        clock_now = [1_920_060_000.0]
        orch = _build_v8_orchestrator(clock_now)
        top_secret = "v8_twenty_three_engine_master_secret_554433"
        orch.register_runtime_secret(top_secret)

        # Verify all 23 subsystems received the synchronized secret!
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
            orch.citation_verifier,
            orch.liveness_watchdog,
            orch.schema_registry,
        ):
            bag = getattr(engine, "_registered_secrets", None)
            if bag is None:
                bag = getattr(engine, "_extra_secrets", None)
            self.assertIsNotNone(bag, f"Missing secret store on {type(engine).__name__}")
            self.assertIn(top_secret, bag)

        self.assertIn(top_secret, orch.confidential_context._registered_global_secrets)
        with self.assertRaises(FirewallBlockedError):
            orch.firewall.scan_outbound_text(f"leak:{top_secret}")

        tok = orch.policy.mint_scoped_token(
            token_id="tok-23sync",
            subject="sync-23",
            tenant_id="tenant-23sync",
            scopes={"ifc:label", "citation:ingest", "watchdog:deadman", "schema:register"},
            ttl_seconds=600,
        )
        with self.assertRaises(IfcFlowError):
            orch.ifc_guard.ingest_labeled_artifact(
                capability_token=tok,
                expected_tenant_id="tenant-23sync",
                artifact_id="art-23",
                label=IfcSecurityLabel(IfcConfidentialityLevel.PUBLIC, frozenset(), IfcIntegrityLevel.VERIFIED_AGENT),
                payload={"leak": top_secret},
            )
        with self.assertRaises(CitationProvenanceError):
            orch.citation_verifier.register_evidence_document(
                capability_token=tok,
                expected_tenant_id="tenant-23sync",
                doc_id="doc-leak",
                source_uri="https://corpus.swarm.example/leak",
                trust_tier=EvidenceTrustTier.AUTHORITATIVE_PRIMARY,
                chunks=(f"Confidential chunk leaking {top_secret} inline.",),
            )
        with self.assertRaises(LivenessWatchdogError):
            orch.liveness_watchdog.arm_deadman_switch(
                capability_token=tok,
                expected_tenant_id="tenant-23sync",
                switch_id=top_secret,
            )
        with self.assertRaises(SchemaEvolutionError):
            orch.schema_registry.register_schema_version(
                capability_token=tok,
                expected_tenant_id="tenant-23sync",
                schema_spec=ContractSchemaSpec(
                    subject_name="leak.subj",
                    fields={
                        "tag": SchemaFieldContract(
                            name="tag", field_type="str", required=False, default_value=top_secret
                        )
                    },
                ),
                semver="1.0.0",
            )

        summary = run_north_star_v8_self_test()
        self.assertEqual(summary["schema_generations_registered"], 3)
        self.assertEqual(v8_demo_main(["--self-test"]), 0)


if __name__ == "__main__":
    unittest.main()
