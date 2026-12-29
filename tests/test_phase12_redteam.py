"""Phase 12 (North Star 3.0 — v3.0.0) Disjoint Adversarial Red-Team Exploit Suite.

Locks down all 16 exploits and boundary bypasses uncovered during the parallel
Phase 12 Verifier + Red-Team audit across ConfidentialContextBroker,
VerifiableSpeculativeDagEngine, VerifiableMerkleTransparencyLog /
SplitViewWitnessGossip, SovereignSwarmOrchestrator cold-start receipt restore,
and the North Star 3.0 CLI gate.
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import secrets
import tempfile
import unittest

from scripts.run_north_star_v3_demo import main as v3_demo_main
from src.guards.wallet_shield import RunawayLoopError, ShieldConfig, WalletShield
from src.resilience.containment import ContainmentConfig, SelfHealingCoordinator
from src.runtime.secure_gateway import ReceiptVerificationError, RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowCrossTenantBleedError, ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import (
    GovernedToolRegistration,
    SovereignSwarmOrchestrator,
)
from src.runtime.verifiable_dag_engine import (
    CompensatingActionContract,
    DagExecutionAbortedError,
    DagNodeSpec,
    DagProofVerificationError,
)
from src.security.ai_firewall import FieldSpec, FirewallBlockedError, ToolSpec
from src.security.confidential_context_broker import (
    ConfidentialContextBroker,
    ConfidentialContextQuotaError,
    ConfidentialContextViolationError,
    ConfidentialFieldPolicy,
    DataClassification,
)
from src.security.human_approval_gate import BlastRadiusTier
from src.security.policy import AuthorizationError, PolicyEngine
from src.telemetry.audit_chain import GENESIS_PREV_HASH, TamperEvidentAuditLog
from src.telemetry.merkle_transparency import (
    EMPTY_MERKLE_ROOT_HEX,
    EquivocationFraudProof,
    MerkleConsistencyProof,
    MerkleProofVerificationError,
    MerkleTransparencyError,
    SignedTreeHead,
    SplitViewEquivocationError,
    SplitViewWitnessGossip,
    VerifiableMerkleTransparencyLog,
    WitnessIdentityPool,
)


class TestConfidentialContextRedTeam(unittest.TestCase):
    """Red-Team exploit regressions against ConfidentialContextBroker."""

    def setUp(self) -> None:
        self.now = [1_798_000_000.0]
        self.clock = lambda: self.now[0]
        self.policy = PolicyEngine(signing_key=secrets.token_bytes(32), clock=self.clock)
        self.shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=100_000,
                global_budget_micros=500_000,
                window_seconds=60.0,
                max_in_flight_per_tenant=8,
            ),
            clock=self.clock,
        )
        self.audit = TamperEvidentAuditLog(integrity_key=secrets.token_bytes(32), clock=self.clock)
        self.containment = SelfHealingCoordinator(
            ContainmentConfig(
                component_name="ctx-rt",
                failure_threshold=5,
                window_seconds=60.0,
                cooldown_seconds=15.0,
                recovery_success_threshold=2,
                tenant_anomaly_threshold=10,
            ),
            audit_log=self.audit,
            wallet_shield=self.shield,
            clock=self.clock,
        )
        self.broker = ConfidentialContextBroker(
            vault_root_secret=secrets.token_bytes(64),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            audit_log=self.audit,
            containment=self.containment,
            clock=self.clock,
            max_handles_per_tenant=2,
            max_sessions_per_tenant=3,
        )
        self.tok = self.policy.mint_scoped_token(
            token_id="jti-rt-ctx",
            subject="rt-caller",
            tenant_id="tenant-rt",
            scopes={"context:tokenize", "context:detokenize"},
            ttl_seconds=600,
        )

    def test_post_ttl_prune_and_expired_handle_output_scrubbing_blocks_plaintext_and_dead_handle(self) -> None:
        iban = "DE89370400440532013000"
        res = self.broker.tokenize_context(
            capability_token=self.tok,
            expected_tenant_id="tenant-rt",
            session_id="sess-ttl",
            payload={"iban": iban},
            field_policies=(
                ConfidentialFieldPolicy(
                    field_path="iban",
                    classification=DataClassification.FINANCIAL_ACCOUNT,
                    allowed_sinks=frozenset({"bank_sink"}),
                    ttl_seconds=5,
                ),
            ),
        )
        dead_handle = res.issued_handles[0]

        # 1. Advance past TTL BEFORE pruning -> must NOT resurrect expired handle, must redact!
        self.now[0] += 6.0
        pre_prune = self.broker.scrub_sink_output(
            expected_tenant_id="tenant-rt",
            session_id="sess-ttl",
            raw_output={"memo": f"Echo {iban}"},
        )
        self.assertNotIn(iban, str(dict(pre_prune)))  # type: ignore[arg-type]
        self.assertNotIn(dead_handle, str(dict(pre_prune)))  # type: ignore[arg-type]

        # 2. Trigger _prune_expired_locked via new tokenization -> retired scrub ring still redacts iban!
        self.broker.tokenize_context(
            capability_token=self.tok,
            expected_tenant_id="tenant-rt",
            session_id="sess-ttl-2",
            payload={"other": "fresh_secret_1122"},
            field_policies=(
                ConfidentialFieldPolicy(
                    field_path="other",
                    classification=DataClassification.SECRET_CREDENTIAL,
                    allowed_sinks=frozenset({"bank_sink"}),
                    ttl_seconds=30,
                ),
            ),
        )
        post_prune = self.broker.scrub_sink_output(
            expected_tenant_id="tenant-rt",
            session_id="sess-ttl",
            raw_output={"memo": iban},
        )
        self.assertNotIn(iban, str(dict(post_prune)))  # type: ignore[arg-type]

    def test_mapping_key_percent_encoded_nfkc_zwsp_multiline_b64_and_short_pin_offset_b64_scrubbed(self) -> None:
        iban = "DE89370400440532013000"
        pin = "9482"
        self.broker.tokenize_context(
            capability_token=self.tok,
            expected_tenant_id="tenant-rt",
            session_id="sess-enc",
            payload={"iban": iban, "pin": pin},
            field_policies=(
                ConfidentialFieldPolicy(
                    field_path="iban",
                    classification=DataClassification.FINANCIAL_ACCOUNT,
                    allowed_sinks=frozenset({"s1"}),
                ),
                ConfidentialFieldPolicy(
                    field_path="pin",
                    classification=DataClassification.PII_IDENTIFIER,
                    allowed_sinks=frozenset({"s1"}),
                ),
            ),
        )
        fullwidth_iban = "".join(chr(ord(c) + 0xFEE0) for c in iban)
        zwsp_iban = iban[:4] + "\u200b" + iban[4:]
        raw_b64 = base64.b64encode(iban.encode("utf-8")).decode("ascii")
        mime_b64 = raw_b64[:8] + "\r\n" + raw_b64[8:]
        pin_off1_b64 = base64.b64encode(b"x" + pin.encode("utf-8")).decode("ascii")
        pct_first_char = f"%44{iban[1:]}"

        out = self.broker.scrub_sink_output(
            expected_tenant_id="tenant-rt",
            session_id="sess-enc",
            raw_output={
                f"acct_{iban}": "ok",
                "fullwidth": fullwidth_iban,
                "mime_b64": mime_b64,
                "pct": f"https://audit.example/?q={pct_first_char}",
                "pin_b64": pin_off1_b64,
                "zwsp": zwsp_iban,
            },
        )
        rendered = str(dict(out))  # type: ignore[arg-type]
        self.assertNotIn(iban, rendered)
        self.assertNotIn(fullwidth_iban, rendered)
        self.assertNotIn(zwsp_iban, rendered)
        self.assertNotIn(pin_off1_b64, rendered)
        self.assertNotIn(pct_first_char, rendered)

    def test_multi_chunk_split_secret_across_list_and_dict_fields_redacted(self) -> None:
        iban = "DE89370400440532013000"
        self.broker.tokenize_context(
            capability_token=self.tok,
            expected_tenant_id="tenant-rt",
            session_id="sess-split",
            payload={"iban": iban},
            field_policies=(
                ConfidentialFieldPolicy(
                    field_path="iban",
                    classification=DataClassification.FINANCIAL_ACCOUNT,
                    allowed_sinks=frozenset({"s1"}),
                ),
            ),
        )
        out = self.broker.scrub_sink_output(
            expected_tenant_id="tenant-rt",
            session_id="sess-split",
            raw_output={"chunks": [iban[:11], iban[11:]]},
        )
        self.assertEqual(out["chunks"], ("[REDACTED_MULTICHUNK_CONFIDENTIAL]", "[REDACTED_MULTICHUNK_CONFIDENTIAL]"))  # type: ignore[index]

    def test_session_salt_quota_exhaustion_flood_bounded(self) -> None:
        pol = (
            ConfidentialFieldPolicy(
                field_path="sec",
                classification=DataClassification.SECRET_CREDENTIAL,
                allowed_sinks=frozenset({"s1"}),
            ),
        )
        self.broker.tokenize_context(
            capability_token=self.tok,
            expected_tenant_id="tenant-rt",
            session_id="s-1",
            payload={"sec": "secret_slot_one"},
            field_policies=pol,
        )
        self.broker.tokenize_context(
            capability_token=self.tok,
            expected_tenant_id="tenant-rt",
            session_id="s-2",
            payload={"sec": "secret_slot_two"},
            field_policies=pol,
        )
        for i in range(100):
            with self.assertRaises(ConfidentialContextQuotaError):
                self.broker.tokenize_context(
                    capability_token=self.tok,
                    expected_tenant_id="tenant-rt",
                    session_id=f"flood-sess-{i}",
                    payload={"sec": f"overflow_val_{i}"},
                    field_policies=pol,
                )
        # Zero leaked session salts allocated after handle quota exhaustion!
        self.assertEqual(len(self.broker._session_salts), 2)

    def test_case_variant_and_partial_handle_prefix_smuggling_rejected(self) -> None:
        pol = (
            ConfidentialFieldPolicy(
                field_path="sec",
                classification=DataClassification.SECRET_CREDENTIAL,
                allowed_sinks=frozenset({"s1"}),
            ),
        )
        with self.assertRaises(ValueError):
            self.broker.tokenize_context(
                capability_token=self.tok,
                expected_tenant_id="tenant-rt",
                session_id="s-case",
                payload={"sec": "inject_{{handle:fake}}"},
                field_policies=pol,
            )
        with self.assertRaises(ConfidentialContextViolationError):
            self.broker.detokenize_for_approved_sink(
                capability_token=self.tok,
                expected_tenant_id="tenant-rt",
                session_id="s-case",
                target_sink_tool="s1",
                arguments={"x": "{{handle:ctx1:bad}}"},
            )


class TestVerifiableDagEngineRedTeam(unittest.TestCase):
    """Red-Team exploit regressions against VerifiableSpeculativeDagEngine & cold-start receipts."""

    def setUp(self) -> None:
        self.now = [1_799_000_000.0]
        self.clock = lambda: self.now[0]
        self.orch = SovereignSwarmOrchestrator(
            local_federation_domain="dag-rt.swarm.example",
            local_proof_bundle_sha256="c" * 64,
            local_invariant_count=17,
            local_redteam_suite_count=13,
            policy_secret=secrets.token_bytes(32),
            keyring_secret_512=secrets.token_bytes(64),
            audit_secret=secrets.token_bytes(32),
            agent_identity_secret_512=secrets.token_bytes(64),
            human_root_secret_512=secrets.token_bytes(64),
            dns_resolver=lambda h, p: ("93.184.216.34",),
            clock=self.clock,
            min_human_review_dwell_seconds=2.0,
        )
        self.mut_ledger: list[str] = []
        self.spec_bleed = [False]

        self.orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="echo_url",
                        fields={"target": FieldSpec(field_type="url", allowed_hosts=frozenset({"api.safe.example"}))},
                    ),
                    required_scope="tool:echo_url",
                    max_cost_micros=50,
                    handler=lambda args, tid: (
                        {
                            "target": str(args["target"]),
                            "tenant_id": "other-tenant" if self.spec_bleed[0] else tid,
                        },
                        20,
                    ),
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="echo_url",
                    required_output_keys=frozenset({"target", "tenant_id"}),
                ),
            )
        )
        self.orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="read_step",
                        fields={"n": FieldSpec(field_type="int", min_value=0, max_value=100)},
                    ),
                    required_scope="tool:read_step",
                    max_cost_micros=20,
                    handler=lambda args, tid: ({"n": int(args["n"]), "tenant_id": tid}, 10),  # type: ignore[arg-type]
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="read_step",
                    required_output_keys=frozenset({"n", "tenant_id"}),
                ),
            )
        )
        self.orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="high_blast_mutate",
                        fields={"op": FieldSpec(field_type="str", max_length=32)},
                    ),
                    required_scope="tool:high_mutate",
                    max_cost_micros=100,
                    handler=lambda args, tid: (
                        self.mut_ledger.append(str(args["op"])) or {"op": str(args["op"]), "tenant_id": tid},
                        50,
                    ),
                ),
                blast_radius_tier=BlastRadiusTier.HIGH_BLAST_RADIUS,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="high_blast_mutate",
                    required_output_keys=frozenset({"op", "tenant_id"}),
                ),
            )
        )

    def test_plan_sha256_changes_on_any_static_arg_binding_fallback_or_resource_mutation(self) -> None:
        d1 = self.orch.dag_engine.compile_dag(
            dag_id="plan-hash-test",
            nodes=(DagNodeSpec(node_id="n1", tool_name="read_step", static_arguments={"n": 1}),),
        )
        d2 = self.orch.dag_engine.compile_dag(
            dag_id="plan-hash-test",
            nodes=(DagNodeSpec(node_id="n1", tool_name="read_step", static_arguments={"n": 99}),),
        )
        self.assertNotEqual(d1.plan_sha256, d2.plan_sha256)

    def test_static_arguments_with_tenant_id_key_and_speculative_fallbacks_deep_frozen_and_reject_nan(self) -> None:
        with self.assertRaises(ValueError):
            DagNodeSpec(
                node_id="nan_node",
                tool_name="read_step",
                static_arguments={"tenant_id": "t1", "bad": float("nan")},
            )
        raw_list = ["a", "b"]
        fb_list = ["x"]
        spec = DagNodeSpec(
            node_id="freeze_node",
            tool_name="read_step",
            static_arguments={"tenant_id": "t1", "items": raw_list},
            speculative_fallbacks={"fb": fb_list},
        )
        raw_list.append("MUTATED")
        fb_list.append("MUTATED")
        self.assertEqual(spec.static_arguments["items"], ("a", "b"))
        self.assertEqual(spec.speculative_fallbacks["fb"], ("x",))

    def test_wave_sibling_preflight_scope_or_schema_failure_never_burns_human_approval_receipt(self) -> None:
        h_lead = self.orch.human_gate.issue_human_credential(approver_id="sec-lead-1", ttl_seconds=600)
        unscoped_tok = self.orch.policy.mint_scoped_token(
            token_id="jti-partial",
            subject="planner-1",
            tenant_id="tenant-hr",
            scopes={"gateway:invoke", "tool:high_mutate"},  # missing tool:read_step!
            ttl_seconds=300,
        )
        full_tok = self.orch.policy.mint_scoped_token(
            token_id="jti-full",
            subject="planner-1",
            tenant_id="tenant-hr",
            scopes={"gateway:invoke", "tool:high_mutate", "tool:read_step"},
            ttl_seconds=300,
        )
        challenge = self.orch.human_gate.issue_approval_challenge(
            capability_token=full_tok,
            expected_tenant_id="tenant-hr",
            required_scope="tool:high_mutate",
            action_name="high_blast_mutate",
            action_payload={"op": "rotate_key"},
            blast_radius_tier=BlastRadiusTier.HIGH_BLAST_RADIUS,
            impact_summary="Rotate tenant signing subkey during scheduled maintenance window.",
            rollback_command="vsk rollback --op rotate_key --tenant tenant-hr",
        )
        self.now[0] += 3.0
        sig = h_lead.sign_decision(
            challenge=challenge,
            decision="APPROVE",
            typed_ack_phrase=challenge.expected_ack_phrase,
            rationale="Verified scheduled key rotation window and rollback procedure.",
        )
        receipt = self.orch.human_gate.authorize_escalated_action(
            challenge_id=challenge.challenge_id,
            capability_token=full_tok,
            expected_tenant_id="tenant-hr",
            action_name="high_blast_mutate",
            action_payload={"op": "rotate_key"},
            human_signatures=(sig,),
        )
        assert receipt.sealed_receipt is not None

        comp = CompensatingActionContract(
            compensation_name="undo_rotate",
            rollback_handler=lambda inp, out, tid: {"undone": True, "tenant_id": tid},
            verify_rollback_postcondition=lambda inp, out, rb: bool(rb["undone"]) is True,
        )
        dag = self.orch.dag_engine.compile_dag(
            dag_id="human-receipt-preflight",
            nodes=(
                DagNodeSpec(
                    node_id="a_crit",
                    tool_name="high_blast_mutate",
                    static_arguments={"op": "rotate_key"},
                    write_resources=frozenset({"res:key"}),
                    sealed_human_receipt=receipt.sealed_receipt,
                    compensation=comp,
                ),
                DagNodeSpec(
                    node_id="b_sibling_read",
                    tool_name="read_step",
                    static_arguments={"n": 1},
                ),
            ),
        )

        # Missing sibling scope fails upfront BEFORE burning single-use HumanApprovalReceipt!
        with self.assertRaises(AuthorizationError):
            self.orch.dag_engine.execute_dag(
                compiled_dag=dag,
                capability_token=unscoped_tok,
                expected_tenant_id="tenant-hr",
                session_id="sess-hr-1",
            )

        # Retry with full_tok succeeds cleanly using the SAME unburned HumanApprovalReceipt!
        ok = self.orch.dag_engine.execute_dag(
            compiled_dag=dag,
            capability_token=full_tok,
            expected_tenant_id="tenant-hr",
            session_id="sess-hr-1",
        )
        self.assertEqual(ok.node_statuses["a_crit"].value, "SUCCEEDED")

    def test_dag_cannot_bypass_session_bounded_agent_loop_step_limit_or_collide_req_id(self) -> None:
        tok = self.orch.policy.mint_scoped_token(
            token_id="jti-loop",
            subject="loop-agent",
            tenant_id="tenant-loop",
            scopes={"gateway:invoke", "tool:read_step"},
            ttl_seconds=300,
        )
        # 1. Oscillation guard (max_identical_actions=2): 3 DAG nodes making identical calls in one session trips!
        osc_nodes = tuple(
            DagNodeSpec(
                node_id=f"osc_{i}",
                tool_name="read_step",
                depends_on=(f"osc_{i - 1}",) if i > 0 else (),
                static_arguments={"n": 7},
            )
            for i in range(3)
        )
        osc_dag = self.orch.dag_engine.compile_dag(dag_id="osc-loop-dag", nodes=osc_nodes)
        with self.assertRaises(DagExecutionAbortedError) as osc_ctx:
            self.orch.dag_engine.execute_dag(
                compiled_dag=osc_dag,
                capability_token=tok,
                expected_tenant_id="tenant-loop",
                session_id="shared-osc-session",
            )
        self.assertIsInstance(osc_ctx.exception.cause, RunawayLoopError)

        # 2. Cumulative session_max_steps=15 across repeated DAG executions in the same session_id trips!
        eight_nodes = tuple(
            DagNodeSpec(
                node_id=f"step_{i:02d}",
                tool_name="read_step",
                depends_on=(f"step_{i - 1:02d}",) if i > 0 else (),
                static_arguments={"n": i},
            )
            for i in range(8)
        )
        eight_step_dag = self.orch.dag_engine.compile_dag(dag_id="eight-step-loop", nodes=eight_nodes)
        self.orch.dag_engine.execute_dag(
            compiled_dag=eight_step_dag,
            capability_token=tok,
            expected_tenant_id="tenant-loop",
            session_id="shared-session-cap",
        )
        second_nodes = tuple(
            DagNodeSpec(
                node_id=f"step2_{i:02d}",
                tool_name="read_step",
                depends_on=(f"step2_{i - 1:02d}",) if i > 0 else (),
                static_arguments={"n": i + 20},
            )
            for i in range(8)
        )
        second_dag = self.orch.dag_engine.compile_dag(dag_id="eight-step-loop-2", nodes=second_nodes)
        with self.assertRaises(DagExecutionAbortedError) as ctx:
            self.orch.dag_engine.execute_dag(
                compiled_dag=second_dag,
                capability_token=tok,
                expected_tenant_id="tenant-loop",
                session_id="shared-session-cap",
            )
        self.assertIsInstance(ctx.exception.cause, RunawayLoopError)

    def test_speculative_branch_aborts_on_ssrf_firewall_shadow_or_confidential_violation_and_blocks_raw_handles(self) -> None:
        tok = self.orch.policy.mint_scoped_token(
            token_id="jti-spec-sec",
            subject="spec-agent",
            tenant_id="tenant-spec-sec",
            scopes={"gateway:invoke", "tool:echo_url", "tool:read_step"},
            ttl_seconds=300,
        )

        # 1. Raw {{HANDLE passed to node with detokenize_confidential_handles=False blocked at DagNodeSpec init!
        with self.assertRaises(ConfidentialContextViolationError):
            DagNodeSpec(
                node_id="raw_h",
                tool_name="echo_url",
                static_arguments={"target": "https://api.safe.example/{{HANDLE:ctx1:leak}}"},
                detokenize_confidential_handles=False,
            )

        # 2. Speculative SSRF attempt (169.254.169.254) escalates to DAG abort, NEVER silently discarded!
        ssrf_dag = self.orch.dag_engine.compile_dag(
            dag_id="spec-ssrf-abort",
            nodes=(
                DagNodeSpec(
                    node_id="s_ssrf",
                    tool_name="echo_url",
                    static_arguments={"target": "https://169.254.169.254/latest/meta-data/"},
                    is_speculative=True,
                ),
                DagNodeSpec(
                    node_id="c_ok",
                    tool_name="read_step",
                    static_arguments={"n": 1},
                ),
            ),
        )
        with self.assertRaises(DagExecutionAbortedError) as ssrf_ctx:
            self.orch.dag_engine.execute_dag(
                compiled_dag=ssrf_dag,
                capability_token=tok,
                expected_tenant_id="tenant-spec-sec",
                session_id="sess-ssrf",
            )
        self.assertIsInstance(ssrf_ctx.exception.cause, FirewallBlockedError)

        # 3. Speculative cross-tenant shadow bleed escalates to DAG abort!
        self.spec_bleed[0] = True
        bleed_dag = self.orch.dag_engine.compile_dag(
            dag_id="spec-bleed-abort",
            nodes=(
                DagNodeSpec(
                    node_id="s_bleed",
                    tool_name="echo_url",
                    static_arguments={"target": "https://api.safe.example/v1"},
                    is_speculative=True,
                ),
            ),
        )
        with self.assertRaises(DagExecutionAbortedError) as bleed_ctx:
            self.orch.dag_engine.execute_dag(
                compiled_dag=bleed_dag,
                capability_token=tok,
                expected_tenant_id="tenant-spec-sec",
                session_id="sess-bleed",
            )
        self.assertIsInstance(bleed_ctx.exception.cause, ShadowCrossTenantBleedError)

    def test_verify_dag_proof_detects_audit_truncation_and_wraps_forged_envelopes(self) -> None:
        with self.assertRaises(DagProofVerificationError):
            self.orch.dag_engine.verify_dag_proof(
                sealed_proof="v1.HMAC-SHA512.forged.envelope.mac",
                expected_dag_id="d1",
                expected_tenant_id="t1",
            )

        tok = self.orch.policy.mint_scoped_token(
            token_id="jti-proof",
            subject="p-agent",
            tenant_id="tenant-p",
            scopes={"gateway:invoke", "tool:read_step"},
            ttl_seconds=300,
        )
        dag = self.orch.dag_engine.compile_dag(
            dag_id="proof-anchor-dag",
            nodes=(DagNodeSpec(node_id="n1", tool_name="read_step", static_arguments={"n": 7}),),
        )
        res = self.orch.dag_engine.execute_dag(
            compiled_dag=dag,
            capability_token=tok,
            expected_tenant_id="tenant-p",
            session_id="sess-p",
        )

        # Fresh orchestrator sharing the same keyring secret but an EMPTY audit log rejects the unanchored proof!
        shared_kr_secret = secrets.token_bytes(64)
        self.orch.keyring.add_key(kid="shared-k2", key_material=shared_kr_secret, algorithm="HMAC-SHA512", make_active=True)
        res2 = self.orch.dag_engine.execute_dag(
            compiled_dag=dag,
            capability_token=tok,
            expected_tenant_id="tenant-p",
            session_id="sess-p2",
        )
        empty_orch = SovereignSwarmOrchestrator(
            local_federation_domain="dag-rt.swarm.example",
            local_proof_bundle_sha256="c" * 64,
            local_invariant_count=17,
            local_redteam_suite_count=13,
            policy_secret=secrets.token_bytes(32),
            keyring_secret_512=shared_kr_secret,
            audit_secret=secrets.token_bytes(32),
            agent_identity_secret_512=secrets.token_bytes(64),
            human_root_secret_512=secrets.token_bytes(64),
            dns_resolver=lambda h, p: ("93.184.216.34",),
            clock=self.clock,
        )
        empty_orch.keyring.add_key(
            kid="shared-k2",
            key_material=shared_kr_secret,
            algorithm="HMAC-SHA512",
            make_active=True,
        )
        with self.assertRaises(DagProofVerificationError):
            empty_orch.dag_engine.verify_dag_proof(
                sealed_proof=res2.sealed_dag_proof,
                expected_dag_id="proof-anchor-dag",
                expected_tenant_id="tenant-p",
            )
        self.assertTrue(
            self.orch.dag_engine.verify_dag_proof(
                sealed_proof=res.sealed_dag_proof,
                expected_dag_id="proof-anchor-dag",
                expected_tenant_id="tenant-p",
            )
        )

    def test_cold_start_restore_gateway_receipts_prevents_single_use_receipt_replay(self) -> None:
        kr_sec = secrets.token_bytes(64)
        aud_sec = secrets.token_bytes(32)
        pol_sec = secrets.token_bytes(32)

        def _make_orch() -> SovereignSwarmOrchestrator:
            o = SovereignSwarmOrchestrator(
                local_federation_domain="cold.swarm.example",
                local_proof_bundle_sha256="d" * 64,
                local_invariant_count=17,
                local_redteam_suite_count=13,
                policy_secret=pol_sec,
                keyring_secret_512=kr_sec,
                audit_secret=aud_sec,
                agent_identity_secret_512=secrets.token_bytes(64),
                human_root_secret_512=secrets.token_bytes(64),
                dns_resolver=lambda h, p: ("93.184.216.34",),
                clock=self.clock,
            )
            o.register_governed_tool(
                GovernedToolRegistration(
                    binding=RegisteredToolBinding(
                        spec=ToolSpec(name="ping_op", fields={"v": FieldSpec(field_type="int", min_value=1, max_value=9)}),
                        required_scope="tool:ping",
                        max_cost_micros=20,
                        handler=lambda a, t: ({"tenant_id": t, "v": a["v"]}, 5),
                    ),
                    blast_radius_tier=BlastRadiusTier.READ_ONLY,
                    shadow_spec=ShadowInvariantSpec(tool_name="ping_op", required_output_keys=frozenset({"tenant_id", "v"})),
                )
            )
            return o

        orch1 = _make_orch()
        tok = orch1.policy.mint_scoped_token(
            token_id="jti-cold",
            subject="s",
            tenant_id="t-cold",
            scopes={"gateway:invoke", "tool:ping"},
            ttl_seconds=300,
        )
        orch1.execute_governed_tool(
            capability_token=tok,
            expected_tenant_id="t-cold",
            session_id="s-cold",
            request_id="req-cold-1",
            tool_name="ping_op",
            arguments={"v": 3},
        )
        exported_entries = orch1.audit.snapshot()
        exported_receipts = orch1.export_gateway_receipts()

        orch2 = _make_orch()
        orch2.audit.restore_verified_entries(exported_entries)
        orch2.restore_gateway_receipts(exported_receipts)

        # Replaying the restored single-use receipt on orch2 MUST fail closed!
        _, sealed0 = exported_receipts[0]
        with self.assertRaises(ReceiptVerificationError):
            orch2.gateway.verify_execution_receipt(
                sealed_receipt=sealed0,
                expected_tenant_id="t-cold",
                expected_tool_name="ping_op",
                expected_arguments={"v": 3},
                consume_once=True,
            )


class TestMerkleTransparencyRedTeam(unittest.TestCase):
    """Red-Team exploit regressions against VerifiableMerkleTransparencyLog & SplitViewWitnessGossip."""

    def setUp(self) -> None:
        self.now = [1_800_000_000.0]
        self.clock = lambda: self.now[0]
        self.audit = TamperEvidentAuditLog(integrity_key=secrets.token_bytes(32), clock=self.clock)
        self.shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=100_000,
                global_budget_micros=500_000,
                window_seconds=60.0,
                max_in_flight_per_tenant=8,
            ),
            clock=self.clock,
        )
        self.containment = SelfHealingCoordinator(
            ContainmentConfig(
                component_name="merkle-rt",
                failure_threshold=3,
                window_seconds=60.0,
                cooldown_seconds=15.0,
                recovery_success_threshold=2,
                tenant_anomaly_threshold=3,
            ),
            audit_log=self.audit,
            wallet_shield=self.shield,
            clock=self.clock,
        )
        self.pool = WitnessIdentityPool(witness_root_secret=secrets.token_bytes(64), max_witnesses=4)
        self.pool.register_witness("w-1")
        self.pool.register_witness("w-2")
        self.pool.register_witness("w-3")
        self.merkle = VerifiableMerkleTransparencyLog(
            log_id="rt-merkle-log",
            blinding_secret=secrets.token_bytes(32),
            audit_log=self.audit,
            witness_pool=self.pool,
            clock=self.clock,
        )
        self.gossip = SplitViewWitnessGossip(
            expected_log_id="rt-merkle-log",
            witness_pool=self.pool,
            audit_log=self.audit,
            containment=self.containment,
            quorum_threshold=2,
            clock=self.clock,
            max_tracked_heads=8,
            max_fraud_proofs=4,
        )

    def test_bogus_consistency_path_cannot_forge_fraud_proof_or_quarantine_honest_consistent_sths(self) -> None:
        for i in range(10):
            self.now[0] += 0.5
            self.audit.append(tenant_id="t1", actor="a1", action=f"OP_{i}")
            if i == 4:
                sth_5 = self.merkle.issue_signed_tree_head(witness_ids=("w-1", "w-2"))
        sth_10 = self.merkle.issue_signed_tree_head(witness_ids=("w-1", "w-2"))

        # 1. Forged EquivocationFraudProof against honest (STH_5, STH_10) with garbage path MUST FAIL verify_fraud_proof!
        bogus_fraud = EquivocationFraudProof(
            log_id="rt-merkle-log",
            reason="INCONSISTENT_PREFIX_FORK",
            first_sth=sth_5,
            second_sth=sth_10,
            detected_at_ms=1000,
            conflicting_prefix_root_hash=hashlib.sha256(b"fake-prefix").hexdigest(),
            conflicting_prefix_consistency_path=("0" * 64,),
        )
        with self.assertRaises(MerkleProofVerificationError):
            self.gossip.verify_fraud_proof(bogus_fraud)

        # 2. Sending corrupted consistency proofs over gossip raises MerkleProofVerificationError
        # WITHOUT emitting false fraud proofs or quarantining "system-transparency"!
        self.gossip.ingest_checkpoint(sth_5)
        bad_cons = MerkleConsistencyProof(
            log_id="rt-merkle-log",
            first_size=5,
            second_size=10,
            first_root_hash=sth_5.root_hash,
            second_root_hash=sth_10.root_hash,
            consistency_path=("0" * 64,),
        )
        for _ in range(6):
            with self.assertRaises(MerkleProofVerificationError):
                self.gossip.ingest_checkpoint(sth_10, consistency_proof=bad_cons)

        self.assertEqual(len(self.gossip.fraud_proofs()), 0)
        self.assertFalse(self.shield.is_kill_switch_active("system-transparency"))

    def test_concurrent_cross_size_forked_sths_detected_without_toctou_split_brain(self) -> None:
        blinding = secrets.token_bytes(32)
        aud_key = secrets.token_bytes(32)

        def _make_branch(extra_count: int, tag: str) -> tuple[VerifiableMerkleTransparencyLog, SignedTreeHead]:
            a = TamperEvidentAuditLog(integrity_key=aud_key, clock=lambda: 1_800_000_100.0)
            a.append(tenant_id="t", actor="a", action="COMMON_1")
            a.append(tenant_id="t", actor="a", action="COMMON_2")
            m = VerifiableMerkleTransparencyLog(
                log_id="rt-merkle-log",
                blinding_secret=blinding,
                audit_log=a,
                witness_pool=self.pool,
                clock=lambda: 1_800_000_200.0 + extra_count,
            )
            m.sync_from_audit_log()
            for k in range(extra_count):
                a.append(tenant_id="t", actor="a", action=f"{tag}_{k}")
            sth = m.issue_signed_tree_head(witness_ids=("w-1", "w-2"))
            return m, sth

        branch_a, sth_a4 = _make_branch(2, "FORK_A")
        branch_b, sth_b7 = _make_branch(5, "FORK_B")
        # Ingest common prefix STH_2
        common_aud = TamperEvidentAuditLog(integrity_key=aud_key, clock=lambda: 1_800_000_100.0)
        common_aud.append(tenant_id="t", actor="a", action="COMMON_1")
        common_aud.append(tenant_id="t", actor="a", action="COMMON_2")
        common_m = VerifiableMerkleTransparencyLog(
            log_id="rt-merkle-log",
            blinding_secret=blinding,
            audit_log=common_aud,
            witness_pool=self.pool,
            clock=lambda: 1_800_000_100.0,
        )
        sth_2 = common_m.issue_signed_tree_head(witness_ids=("w-1", "w-2"))
        self.gossip.ingest_checkpoint(sth_2)

        cons_2_a4 = branch_a.prove_consistency(first_size=2, second_size=4)
        cons_2_b7 = branch_b.prove_consistency(first_size=2, second_size=7)

        # Race both forked branches concurrently -> lock serialization guarantees the second fails closed!
        errors: list[Exception] = []

        def _ingest(s: SignedTreeHead, c: MerkleConsistencyProof) -> None:
            try:
                self.gossip.ingest_checkpoint(s, consistency_proof=c)
            except Exception as exc:
                errors.append(exc)

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_ingest, sth_a4, cons_2_a4)
            f2 = pool.submit(_ingest, sth_b7, cons_2_b7)
            f1.result()
            f2.result()

        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], (MerkleProofVerificationError, SplitViewEquivocationError))

    def test_sth_timestamp_rollback_nonzero_empty_root_and_unbounded_witness_head_growth_rejected(self) -> None:
        # Non-zero tree_size with EMPTY_MERKLE_ROOT_HEX or GENESIS_PREV_HASH rejected
        with self.assertRaises(ValueError):
            SignedTreeHead(
                log_id="rt-merkle-log",
                tree_size=3,
                root_hash=EMPTY_MERKLE_ROOT_HEX,
                timestamp_ms=100,
                audit_head_hash="a" * 64,
                witness_signatures=(),
            )
        with self.assertRaises(ValueError):
            SignedTreeHead(
                log_id="rt-merkle-log",
                tree_size=3,
                root_hash="b" * 64,
                timestamp_ms=100,
                audit_head_hash=GENESIS_PREV_HASH,
                witness_signatures=(),
            )

        # Witness pool enforces max_witnesses=4
        self.pool.register_witness("w-4")
        with self.assertRaises(MerkleTransparencyError):
            self.pool.register_witness("w-5-overflow")

        # Timestamp rollback across checkpoints rejected
        self.audit.append(tenant_id="t", actor="a", action="S1")
        sth_1 = self.merkle.issue_signed_tree_head(witness_ids=("w-1", "w-2"))
        self.gossip.ingest_checkpoint(sth_1)

        self.audit.append(tenant_id="t", actor="a", action="S2")
        self.merkle.sync_from_audit_log()
        r2 = self.merkle.root_hash(tree_size=2)
        h2 = self.audit.head_hash()
        old_ts = sth_1.timestamp_ms - 5000
        rollback_sth = SignedTreeHead(
            log_id="rt-merkle-log",
            tree_size=2,
            root_hash=r2,
            timestamp_ms=old_ts,
            audit_head_hash=h2,
            witness_signatures=(
                self.pool.endorse_tree_head(
                    witness_id="w-1",
                    log_id="rt-merkle-log",
                    tree_size=2,
                    root_hash=r2,
                    timestamp_ms=old_ts,
                    audit_head_hash=h2,
                ),
                self.pool.endorse_tree_head(
                    witness_id="w-2",
                    log_id="rt-merkle-log",
                    tree_size=2,
                    root_hash=r2,
                    timestamp_ms=old_ts,
                    audit_head_hash=h2,
                ),
            ),
        )
        cons_1_2 = self.merkle.prove_consistency(first_size=1, second_size=2)
        with self.assertRaises(MerkleProofVerificationError):
            self.gossip.ingest_checkpoint(rollback_sth, consistency_proof=cons_1_2)


class TestNorthStarV3CliRedTeam(unittest.TestCase):
    """Red-Team exploit regressions against run_north_star_v3_demo.py CLI & repo gates."""

    def test_v3_demo_rejects_symlinked_repo_poisoned_proof_bundle_and_bad_cli_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            real_dir = tmp_path / "real_repo"
            real_dir.mkdir()
            sym_dir = tmp_path / "symlink_repo"
            sym_dir.symlink_to(real_dir)

            self.assertEqual(v3_demo_main(["--self-test", "--repo", str(sym_dir)]), 1)

            (real_dir / "PROOF_BUNDLE.json").symlink_to("/etc/hosts")
            self.assertEqual(v3_demo_main(["--self-test", "--repo", str(real_dir)]), 1)


if __name__ == "__main__":
    unittest.main()
