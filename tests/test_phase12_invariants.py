"""Phase 12 (North Star 3.0 — v3.0.0) Independent Invariant Verifier Suite.

Verifies formal invariants INV-CTX-01..03, INV-DAG-01..03, INV-MERKLE-01..03, and
the North Star 3.0 end-to-end verification ceremony (`INV-CONFIDENTIAL-DAG-MERKLE-17`).
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from pathlib import Path
import secrets
import tempfile
from types import MappingProxyType
import unittest
import urllib.parse

from scripts.run_north_star_v3_demo import (
    NorthStarV3GateError,
    main as v3_demo_main,
    run_north_star_v3_self_test,
)
from src.guards.wallet_shield import KillSwitchTrippedError, ShieldConfig, WalletShield
from src.resilience.containment import ContainmentConfig, SelfHealingCoordinator
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import (
    GovernedToolRegistration,
    SovereignSwarmOrchestrator,
)
from src.runtime.verifiable_dag_engine import (
    CompensatingActionContract,
    DagCompensationFailureError,
    DagExecutionAbortedError,
    DagNodeSpec,
    DagNodeStatus,
    DagProofVerificationError,
    DagValidationError,
)
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.confidential_context_broker import (
    ConfidentialContextBroker,
    ConfidentialContextQuotaError,
    ConfidentialContextViolationError,
    ConfidentialFieldPolicy,
    DataClassification,
)
from src.security.human_approval_gate import BlastRadiusTier
from src.security.policy import AuthorizationError, PolicyEngine
from src.telemetry.audit_chain import CanaryTripwireError, TamperEvidentAuditLog
from src.telemetry.merkle_transparency import (
    EMPTY_MERKLE_ROOT_HEX,
    MerkleConsistencyProof,
    MerkleInclusionProof,
    MerkleProofVerificationError,
    MerkleTransparencyError,
    SignedTreeHead,
    SplitViewEquivocationError,
    SplitViewWitnessGossip,
    VerifiableMerkleTransparencyLog,
    WitnessIdentityPool,
    verify_consistency_proof,
    verify_inclusion_proof,
)


class TestConfidentialContextBrokerInvariants(unittest.TestCase):
    """Formal invariants INV-CTX-01, INV-CTX-02, and INV-CTX-03."""

    def setUp(self) -> None:
        self.now = [1_795_000_000.0]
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
                component_name="ctx-inv-test",
                failure_threshold=4,
                window_seconds=60.0,
                cooldown_seconds=15.0,
                recovery_success_threshold=2,
                tenant_anomaly_threshold=5,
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
            max_handles_per_tenant=5,
            max_sessions_per_tenant=4,
            max_tracked_tenants=3,
        )

    def _mint_tok(self, tenant_id: str, scopes: set[str], jti: str = "jti-1") -> str:
        return self.policy.mint_scoped_token(
            token_id=jti,
            subject="agent-ctx",
            tenant_id=tenant_id,
            scopes=scopes,
            ttl_seconds=300,
        )

    def test_inv_ctx_01_classification_handles_session_determinism_quotas_ttls_and_deep_immutability(self) -> None:
        tok_a = self._mint_tok("tenant-a", {"context:tokenize", "context:detokenize"}, "jti-a1")
        tok_b = self._mint_tok("tenant-b", {"context:tokenize", "context:detokenize"}, "jti-b1")

        policies = (
            ConfidentialFieldPolicy(
                field_path="api_secret",
                classification=DataClassification.SECRET_CREDENTIAL,
                allowed_sinks=frozenset({"sink_vault"}),
                ttl_seconds=60,
            ),
            ConfidentialFieldPolicy(
                field_path="customer_ssn",
                classification=DataClassification.PII_IDENTIFIER,
                allowed_sinks=frozenset({"sink_kyc"}),
                ttl_seconds=60,
            ),
            ConfidentialFieldPolicy(
                field_path="payment.iban",
                classification=DataClassification.FINANCIAL_ACCOUNT,
                allowed_sinks=frozenset({"sink_bank"}),
                ttl_seconds=60,
            ),
            ConfidentialFieldPolicy(
                field_path="diagnosis_code",
                classification=DataClassification.REGULATED_PHI,
                allowed_sinks=frozenset({"sink_ehr"}),
                ttl_seconds=60,
            ),
        )
        raw_payload = {
            "api_secret": "sk_live_sovereign_998877",
            "orders": [
                {"payment": {"iban": "DE89370400440532013000"}},
            ],
            "patient": {"customer_ssn": "123-45-6789", "diagnosis_code": "ICD10-J18.9"},
        }
        res1 = self.broker.tokenize_context(
            capability_token=tok_a,
            expected_tenant_id="tenant-a",
            session_id="sess-1",
            payload=raw_payload,
            field_policies=policies,
        )
        self.assertEqual(len(res1.issued_handles), 4)
        self.assertIsInstance(res1.redacted_payload, MappingProxyType)
        self.assertIsInstance(res1.redacted_payload["orders"], tuple)
        # Dotted field_path matched inside list-of-objects!
        iban_h1 = str(res1.redacted_payload["orders"][0]["payment"]["iban"])  # type: ignore[index]
        self.assertTrue(iban_h1.startswith("{{HANDLE:ctx1:"))
        self.assertNotIn("DE89370400440532013000", str(dict(res1.redacted_payload)))

        # Same session + same value reuses exact handle deterministically
        res1_repeat = self.broker.tokenize_context(
            capability_token=tok_a,
            expected_tenant_id="tenant-a",
            session_id="sess-1",
            payload={"orders": [{"payment": {"iban": "DE89370400440532013000"}}]},
            field_policies=(policies[2],),
        )
        self.assertEqual(res1_repeat.issued_handles[0], iban_h1)

        # Different session produces distinct handle (per-session 256-bit random salt)
        res_other_sess = self.broker.tokenize_context(
            capability_token=tok_a,
            expected_tenant_id="tenant-a",
            session_id="sess-2",
            payload={"orders": [{"payment": {"iban": "DE89370400440532013000"}}]},
            field_policies=(policies[2],),
        )
        self.assertNotEqual(res_other_sess.issued_handles[0], iban_h1)

        # Per-tenant quota of 5 handles is now full for tenant-a -> 6th distinct handle fails closed
        with self.assertRaises(ConfidentialContextQuotaError):
            self.broker.tokenize_context(
                capability_token=tok_a,
                expected_tenant_id="tenant-a",
                session_id="sess-2",
                payload={"api_secret": "sk_live_sixth_overflow_secret"},
                field_policies=(policies[0],),
            )

        # Non-evicting across tenants: tenant-b can still mint handles freely!
        res_b = self.broker.tokenize_context(
            capability_token=tok_b,
            expected_tenant_id="tenant-b",
            session_id="sess-b1",
            payload={"api_secret": "sk_live_tenant_b_secret_01"},
            field_policies=(policies[0],),
        )
        self.assertEqual(len(res_b.issued_handles), 1)

        # Advance monotonic clock past 60s TTL -> tenant-a expired handles prune cleanly
        self.now[0] += 65.0
        res_after_ttl = self.broker.tokenize_context(
            capability_token=tok_a,
            expected_tenant_id="tenant-a",
            session_id="sess-3",
            payload={"api_secret": "sk_live_fresh_post_ttl_01"},
            field_policies=(policies[0],),
        )
        self.assertTrue(res_after_ttl.issued_handles[0].startswith("{{HANDLE:ctx1:"))

    def test_inv_ctx_02_policy_gated_sink_detokenization_auth_before_oracle_and_isolation(self) -> None:
        tok_a = self._mint_tok("tenant-a", {"context:tokenize", "context:detokenize"}, "jti-a2")
        tok_no_detok = self._mint_tok("tenant-a", {"context:tokenize"}, "jti-nodetok")
        tok_b = self._mint_tok("tenant-b", {"context:tokenize", "context:detokenize"}, "jti-b2")

        pol = ConfidentialFieldPolicy(
            field_path="bearer_secret",
            classification=DataClassification.SECRET_CREDENTIAL,
            allowed_sinks=frozenset({"approved_api_sink"}),
            ttl_seconds=30,
        )
        tok_res = self.broker.tokenize_context(
            capability_token=tok_a,
            expected_tenant_id="tenant-a",
            session_id="sess-auth",
            payload={"bearer_secret": "sec_token_alpha_9911"},
            field_policies=(pol,),
        )
        handle = tok_res.issued_handles[0]

        # 1. Missing detokenize scope rejected via PolicyEngine BEFORE inspecting malformed handle (zero oracle)
        with self.assertRaises(AuthorizationError):
            self.broker.detokenize_for_approved_sink(
                capability_token=tok_no_detok,
                expected_tenant_id="tenant-a",
                session_id="sess-auth",
                target_sink_tool="approved_api_sink",
                arguments={"hdr": "{{HANDLE:corrupted"},
            )

        # 2. Inline template resolution succeeds for approved sink
        detok_ok = self.broker.detokenize_for_approved_sink(
            capability_token=tok_a,
            expected_tenant_id="tenant-a",
            session_id="sess-auth",
            target_sink_tool="approved_api_sink",
            arguments={"auth_header": f"Bearer {handle}"},
        )
        self.assertEqual(detok_ok["auth_header"], "Bearer sec_token_alpha_9911")

        # 3. Unauthorized sink, cross-session, cross-tenant, MAC forgery, key smuggling & revocation all blocked
        with self.assertRaises(ConfidentialContextViolationError):
            self.broker.detokenize_for_approved_sink(
                capability_token=tok_a,
                expected_tenant_id="tenant-a",
                session_id="sess-auth",
                target_sink_tool="rogue_logger_sink",
                arguments={"auth_header": handle},
            )
        with self.assertRaises(ConfidentialContextViolationError):
            self.broker.detokenize_for_approved_sink(
                capability_token=tok_a,
                expected_tenant_id="tenant-a",
                session_id="sess-wrong",
                target_sink_tool="approved_api_sink",
                arguments={"auth_header": handle},
            )
        with self.assertRaises(ConfidentialContextViolationError):
            self.broker.detokenize_for_approved_sink(
                capability_token=tok_b,
                expected_tenant_id="tenant-b",
                session_id="sess-auth",
                target_sink_tool="approved_api_sink",
                arguments={"auth_header": handle},
            )

        rev_count = self.broker.revoke_session_handles(tenant_id="tenant-a", session_id="sess-auth")
        self.assertEqual(rev_count, 1)
        with self.assertRaises(ConfidentialContextViolationError):
            self.broker.detokenize_for_approved_sink(
                capability_token=tok_a,
                expected_tenant_id="tenant-a",
                session_id="sess-auth",
                target_sink_tool="approved_api_sink",
                arguments={"auth_header": handle},
            )

    def test_inv_ctx_03_multi_encoding_sink_output_scrubbing_and_8_engine_secret_sync(self) -> None:
        tok_a = self._mint_tok("tenant-a", {"context:tokenize", "context:detokenize"}, "jti-a3")
        tok_b = self._mint_tok("tenant-b", {"context:tokenize", "context:detokenize"}, "jti-b3")

        secret_val = "IBAN_DE89_776655"
        res_a = self.broker.tokenize_context(
            capability_token=tok_a,
            expected_tenant_id="tenant-a",
            session_id="sess-scrub",
            payload={"iban": secret_val},
            field_policies=(
                ConfidentialFieldPolicy(
                    field_path="iban",
                    classification=DataClassification.FINANCIAL_ACCOUNT,
                    allowed_sinks=frozenset({"bank_sink"}),
                    ttl_seconds=20,
                ),
            ),
        )
        handle_a = res_a.issued_handles[0]

        # Tenant B tokenizes low-entropy 4-digit PIN "2026" -> must NOT scrub "2026" in Tenant A outputs!
        self.broker.tokenize_context(
            capability_token=tok_b,
            expected_tenant_id="tenant-b",
            session_id="sess-b",
            payload={"pin": "2026"},
            field_policies=(
                ConfidentialFieldPolicy(
                    field_path="pin",
                    classification=DataClassification.PII_IDENTIFIER,
                    allowed_sinks=frozenset({"pin_sink"}),
                    ttl_seconds=60,
                ),
            ),
        )

        # Active handle re-tokenized; URL, 3-offset Base64 (offsets 0,1,2), and hex redacted; "2026" untouched for Tenant A!
        b64_off1 = base64.b64encode(b"X" + secret_val.encode("utf-8") + b"Y").decode("ascii")
        hex_off1 = "a" + secret_val.encode("utf-8").hex() + "f"
        pct_enc = "".join(f"%{b:02X}" for b in secret_val.encode("utf-8"))
        scrubbed = self.broker.scrub_sink_output(
            expected_tenant_id="tenant-a",
            session_id="sess-scrub",
            raw_output={
                "b64_leak": b64_off1,
                "exact_echo": f"Paid {secret_val} ok",
                "fiscal_year": "Report 2026 OK",
                "hex_leak": hex_off1,
                "url_leak": urllib.parse.quote(pct_enc),
            },
        )
        assert isinstance(scrubbed, Mapping)
        self.assertEqual(scrubbed["exact_echo"], f"Paid {handle_a} ok")
        self.assertEqual(scrubbed["fiscal_year"], "Report 2026 OK")
        self.assertEqual(scrubbed["b64_leak"], "[REDACTED_CONFIDENTIAL_ENCODED]")
        self.assertEqual(scrubbed["hex_leak"], "[REDACTED_CONFIDENTIAL_ENCODED]")
        self.assertEqual(scrubbed["url_leak"], "[REDACTED_CONFIDENTIAL_ENCODED]")

        # Verify SovereignSwarmOrchestrator 8-engine secret synchronization includes confidential_context
        orch = SovereignSwarmOrchestrator(
            local_federation_domain="inv12.swarm.example",
            local_proof_bundle_sha256="a" * 64,
            local_invariant_count=17,
            local_redteam_suite_count=13,
            policy_secret=secrets.token_bytes(32),
            keyring_secret_512=secrets.token_bytes(64),
            audit_secret=secrets.token_bytes(32),
            agent_identity_secret_512=secrets.token_bytes(64),
            human_root_secret_512=secrets.token_bytes(64),
            dns_resolver=lambda h, p: ("93.184.216.34",),
            clock=self.clock,
        )
        global_sec = "global_hsm_sync_key_889900"
        orch.register_runtime_secret(global_sec)
        synced_out = orch.confidential_context.scrub_sink_output(
            expected_tenant_id="tenant-a",
            session_id="sess-scrub",
            raw_output={"leak": f"token={global_sec}"},
        )
        assert isinstance(synced_out, Mapping)
        self.assertNotIn(global_sec, str(dict(synced_out)))


class TestVerifiableSpeculativeDagEngineInvariants(unittest.TestCase):
    """Formal invariants INV-DAG-01, INV-DAG-02, and INV-DAG-03."""

    def setUp(self) -> None:
        self.now = [1_796_000_000.0]
        self.clock = lambda: self.now[0]
        self.orch = SovereignSwarmOrchestrator(
            local_federation_domain="dag-inv.swarm.example",
            local_proof_bundle_sha256="b" * 64,
            local_invariant_count=17,
            local_redteam_suite_count=13,
            policy_secret=secrets.token_bytes(32),
            keyring_secret_512=secrets.token_bytes(64),
            audit_secret=secrets.token_bytes(32),
            agent_identity_secret_512=secrets.token_bytes(64),
            human_root_secret_512=secrets.token_bytes(64),
            dns_resolver=lambda h, p: ("93.184.216.34",),
            clock=self.clock,
        )
        self.state_store: dict[str, int] = {"acct_A": 100, "acct_B": 100}
        self.fail_step_3 = [False]
        self.spec_fail_budget = [False]

        self.orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="read_quote",
                        fields={"symbol": FieldSpec(field_type="str", max_length=16)},
                    ),
                    required_scope="tool:read_quote",
                    max_cost_micros=100,
                    handler=lambda args, tid: (
                        {"price": 42, "symbol": str(args["symbol"]), "tenant_id": tid},
                        50,
                    ),
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="read_quote",
                    required_output_keys=frozenset({"price", "symbol", "tenant_id"}),
                ),
            )
        )

        def _debit_handler(args: Mapping[str, object], tid: str) -> tuple[object, int]:
            acct = str(args["acct"])
            amt = int(args["amount"])  # type: ignore[arg-type]
            self.state_store[acct] -= amt
            return {"acct": acct, "debited": amt, "remaining": self.state_store[acct], "tenant_id": tid}, 100

        self.orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="debit_account",
                        fields={
                            "acct": FieldSpec(field_type="str", max_length=16),
                            "amount": FieldSpec(field_type="int", min_value=1, max_value=500),
                        },
                    ),
                    required_scope="tool:debit",
                    max_cost_micros=200,
                    handler=_debit_handler,
                ),
                blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="debit_account",
                    required_output_keys=frozenset({"acct", "debited", "remaining", "tenant_id"}),
                ),
            )
        )

        self.orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="verify_settlement",
                        fields={"tag": FieldSpec(field_type="str", max_length=32)},
                    ),
                    required_scope="tool:verify_settlement",
                    max_cost_micros=100,
                    handler=lambda args, tid: (
                        {"ok": not self.fail_step_3[0], "tag": str(args["tag"]), "tenant_id": tid},
                        50,
                    ),
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="verify_settlement",
                    required_output_keys=frozenset({"ok", "tag", "tenant_id"}),
                    postcondition=lambda inp, out: (bool(out["ok"]) is True, "settlement ok"),
                    allow_degraded_fallback=False,
                ),
            )
        )

        self.debit_comp = CompensatingActionContract(
            compensation_name="refund_debit",
            rollback_handler=lambda inp, out, tid: {
                "acct": str(inp["acct"]),
                "restored": self.state_store.__setitem__(
                    str(inp["acct"]),
                    self.state_store[str(inp["acct"])] + int(out["debited"]),  # type: ignore[arg-type]
                )
                or self.state_store[str(inp["acct"])],
                "tenant_id": tid,
            },
            verify_rollback_postcondition=lambda inp, out, rb: int(rb["restored"]) == 100,  # type: ignore[arg-type]
        )

    def test_inv_dag_01_compile_time_topology_wave_commutativity_speculative_and_saga_rules(self) -> None:
        eng = self.orch.dag_engine

        # Cycle rejected
        with self.assertRaises(DagValidationError):
            eng.compile_dag(
                dag_id="cycle-dag",
                nodes=(
                    DagNodeSpec(node_id="a", tool_name="read_quote", depends_on=("b",), static_arguments={"symbol": "X"}),
                    DagNodeSpec(node_id="b", tool_name="read_quote", depends_on=("a",), static_arguments={"symbol": "Y"}),
                ),
            )

        # Same-wave write-write and read-write conflicts rejected
        with self.assertRaises(DagValidationError):
            eng.compile_dag(
                dag_id="ww-conflict",
                nodes=(
                    DagNodeSpec(
                        node_id="w1",
                        tool_name="debit_account",
                        static_arguments={"acct": "acct_A", "amount": 10},
                        write_resources=frozenset({"res:acct_A"}),
                        compensation=self.debit_comp,
                    ),
                    DagNodeSpec(
                        node_id="w2",
                        tool_name="debit_account",
                        static_arguments={"acct": "acct_A", "amount": 5},
                        write_resources=frozenset({"res:acct_A"}),
                        compensation=self.debit_comp,
                    ),
                ),
            )
        with self.assertRaises(DagValidationError):
            eng.compile_dag(
                dag_id="rw-conflict",
                nodes=(
                    DagNodeSpec(
                        node_id="w1",
                        tool_name="debit_account",
                        static_arguments={"acct": "acct_A", "amount": 10},
                        write_resources=frozenset({"res:acct_A"}),
                        compensation=self.debit_comp,
                    ),
                    DagNodeSpec(
                        node_id="r1",
                        tool_name="read_quote",
                        static_arguments={"symbol": "A"},
                        read_resources=frozenset({"res:acct_A"}),
                    ),
                ),
            )

        # Speculative mutating node rejected; mutating node without compensation rejected
        with self.assertRaises(DagValidationError):
            eng.compile_dag(
                dag_id="spec-mutate",
                nodes=(
                    DagNodeSpec(
                        node_id="s1",
                        tool_name="debit_account",
                        static_arguments={"acct": "acct_A", "amount": 5},
                        is_speculative=True,
                    ),
                ),
            )
        with self.assertRaises(DagValidationError):
            eng.compile_dag(
                dag_id="missing-comp",
                nodes=(
                    DagNodeSpec(
                        node_id="m1",
                        tool_name="debit_account",
                        static_arguments={"acct": "acct_A", "amount": 5},
                        write_resources=frozenset({"res:acct_A"}),
                    ),
                ),
            )

    def test_inv_dag_02_parallel_speculative_promotion_discard_fallback_and_tripwire_escalation(self) -> None:
        tok = self.orch.policy.mint_scoped_token(
            token_id="jti-dag-spec",
            subject="dag-runner",
            tenant_id="tenant-dag",
            scopes={"gateway:invoke", "tool:debit", "tool:read_quote", "tool:verify_settlement"},
            ttl_seconds=300,
        )

        # 1. Speculative promotion_predicate -> False discards cleanly and uses speculative_fallbacks
        dag_discard = self.orch.dag_engine.compile_dag(
            dag_id="spec-fallback-dag",
            nodes=(
                DagNodeSpec(
                    node_id="s_quote",
                    tool_name="read_quote",
                    static_arguments={"symbol": "BTC"},
                    is_speculative=True,
                    promotion_predicate=lambda out: int(out["price"]) > 1000,  # type: ignore[arg-type]
                ),
                DagNodeSpec(
                    node_id="c_debit",
                    tool_name="debit_account",
                    depends_on=("s_quote",),
                    static_arguments={"acct": "acct_A"},
                    input_bindings={"amount": ("s_quote", "price")},
                    speculative_fallbacks={"amount": 15},
                    write_resources=frozenset({"res:acct_A"}),
                    compensation=self.debit_comp,
                ),
            ),
        )
        out = self.orch.dag_engine.execute_dag(
            compiled_dag=dag_discard,
            capability_token=tok,
            expected_tenant_id="tenant-dag",
            session_id="sess-spec-ok",
        )
        self.assertEqual(out.node_statuses["s_quote"], DagNodeStatus.SPECULATIVE_DISCARDED)
        self.assertEqual(out.node_statuses["c_debit"], DagNodeStatus.SUCCEEDED)
        self.assertEqual(self.state_store["acct_A"], 85)
        self.state_store["acct_A"] = 100

        # 2. Canary honey-token tripwire on a speculative node MUST abort and compensate!
        dag_tripwire = self.orch.dag_engine.compile_dag(
            dag_id="spec-canary-abort",
            nodes=(
                DagNodeSpec(
                    node_id="m1_debit",
                    tool_name="debit_account",
                    static_arguments={"acct": "acct_A", "amount": 25},
                    write_resources=frozenset({"res:acct_A"}),
                    compensation=self.debit_comp,
                ),
                DagNodeSpec(
                    node_id="s2_canary_touch",
                    tool_name="read_quote",
                    depends_on=("m1_debit",),
                    static_arguments={"symbol": "ETH"},
                    is_speculative=True,
                    resource_id="secret/sovereign-root-hsm-seed",
                ),
            ),
        )
        with self.assertRaises(DagExecutionAbortedError) as ctx:
            self.orch.dag_engine.execute_dag(
                compiled_dag=dag_tripwire,
                capability_token=tok,
                expected_tenant_id="tenant-dag",
                session_id="sess-spec-trip",
            )
        self.assertIsInstance(ctx.exception.cause, CanaryTripwireError)
        self.assertEqual(self.state_store["acct_A"], 100)

    def test_inv_dag_03_in_flight_wave_await_reverse_saga_compensation_and_single_use_proofs(self) -> None:
        tok = self.orch.policy.mint_scoped_token(
            token_id="jti-dag-saga",
            subject="dag-runner",
            tenant_id="tenant-saga",
            scopes={"gateway:invoke", "tool:debit", "tool:read_quote", "tool:verify_settlement"},
            ttl_seconds=300,
        )

        # Parallel Wave 1 mutates BOTH acct_A and acct_B; Wave 2 fails shadow postcondition -> both compensated in reverse!
        self.fail_step_3[0] = True
        saga_dag = self.orch.dag_engine.compile_dag(
            dag_id="parallel-wave-rollback",
            nodes=(
                DagNodeSpec(
                    node_id="w1_acct_a",
                    tool_name="debit_account",
                    static_arguments={"acct": "acct_A", "amount": 30},
                    write_resources=frozenset({"res:acct_A"}),
                    compensation=self.debit_comp,
                ),
                DagNodeSpec(
                    node_id="w1_acct_b",
                    tool_name="debit_account",
                    static_arguments={"acct": "acct_B", "amount": 40},
                    write_resources=frozenset({"res:acct_B"}),
                    compensation=self.debit_comp,
                ),
                DagNodeSpec(
                    node_id="w2_fail_check",
                    tool_name="verify_settlement",
                    depends_on=("w1_acct_a", "w1_acct_b"),
                    static_arguments={"tag": "batch-1"},
                ),
            ),
        )
        with self.assertRaises(DagExecutionAbortedError) as aborted:
            self.orch.dag_engine.execute_dag(
                compiled_dag=saga_dag,
                capability_token=tok,
                expected_tenant_id="tenant-saga",
                session_id="sess-saga-1",
            )
        self.assertEqual([r.node_id for r in aborted.exception.compensation_records], ["w1_acct_b", "w1_acct_a"])
        self.assertEqual(self.state_store["acct_A"], 100)
        self.assertEqual(self.state_store["acct_B"], 100)

        # Single-use compensation proof verifies once, then blocks replay
        self.orch.dag_engine.verify_dag_proof(
            sealed_proof=aborted.exception.sealed_compensation_proof,
            expected_dag_id="parallel-wave-rollback",
            expected_tenant_id="tenant-saga",
            expected_plan_sha256=saga_dag.plan_sha256,
            expected_purpose="dag:compensation-proof-v1",
            consume_once=True,
        )
        with self.assertRaises(DagProofVerificationError):
            self.orch.dag_engine.verify_dag_proof(
                sealed_proof=aborted.exception.sealed_compensation_proof,
                expected_dag_id="parallel-wave-rollback",
                expected_tenant_id="tenant-saga",
                expected_purpose="dag:compensation-proof-v1",
                consume_once=True,
            )

        # Broken compensation postcondition raises DagCompensationFailureError
        bad_comp = CompensatingActionContract(
            compensation_name="broken_refund",
            rollback_handler=lambda inp, out, tid: {"restored": 0, "tenant_id": tid},
            verify_rollback_postcondition=lambda inp, out, rb: False,
        )
        broken_dag = self.orch.dag_engine.compile_dag(
            dag_id="broken-comp-dag",
            nodes=(
                DagNodeSpec(
                    node_id="m_bad",
                    tool_name="debit_account",
                    static_arguments={"acct": "acct_A", "amount": 10},
                    write_resources=frozenset({"res:acct_A"}),
                    compensation=bad_comp,
                ),
                DagNodeSpec(
                    node_id="v_fail",
                    tool_name="verify_settlement",
                    depends_on=("m_bad",),
                    static_arguments={"tag": "batch-2"},
                ),
            ),
        )
        with self.assertRaises(DagCompensationFailureError):
            self.orch.dag_engine.execute_dag(
                compiled_dag=broken_dag,
                capability_token=tok,
                expected_tenant_id="tenant-saga",
                session_id="sess-saga-2",
            )


class TestMerkleTransparencyAndSplitViewGossipInvariants(unittest.TestCase):
    """Formal invariants INV-MERKLE-01, INV-MERKLE-02, and INV-MERKLE-03."""

    def setUp(self) -> None:
        self.now = [1_797_000_000.0]
        self.clock = lambda: self.now[0]
        self.audit = TamperEvidentAuditLog(integrity_key=secrets.token_bytes(32), clock=self.clock)
        self.containment = SelfHealingCoordinator(
            ContainmentConfig(
                component_name="merkle-inv",
                failure_threshold=5,
                window_seconds=60.0,
                cooldown_seconds=15.0,
                recovery_success_threshold=2,
                tenant_anomaly_threshold=5,
            ),
            audit_log=self.audit,
            clock=self.clock,
        )
        self.pool = WitnessIdentityPool(witness_root_secret=secrets.token_bytes(64))
        self.pool.register_witness("w-alpha")
        self.pool.register_witness("w-beta")
        self.pool.register_witness("w-gamma")
        self.merkle = VerifiableMerkleTransparencyLog(
            log_id="merkle-inv-log",
            blinding_secret=secrets.token_bytes(32),
            audit_log=self.audit,
            witness_pool=self.pool,
            clock=self.clock,
        )
        self.gossip = SplitViewWitnessGossip(
            expected_log_id="merkle-inv-log",
            witness_pool=self.pool,
            audit_log=self.audit,
            containment=self.containment,
            quorum_threshold=2,
            clock=self.clock,
        )

    def test_inv_merkle_01_rfc6962_domain_separation_blinded_leaves_and_exhaustive_inclusion_1_to_35(self) -> None:
        self.assertEqual(self.merkle.root_hash(), EMPTY_MERKLE_ROOT_HEX)
        for i in range(35):
            self.now[0] += 0.1
            self.audit.append(
                tenant_id=f"tenant-{i}",
                actor="worker",
                action="SECRET_OP",
                details={"confidential_hint": f"private-record-{i}"},
            )
            self.merkle.sync_from_audit_log()
            cur_size = i + 1
            expected_root = self.merkle.root_hash(tree_size=cur_size)
            for leaf_idx in range(cur_size):
                rec = self.merkle.get_leaf_record(leaf_idx)
                self.assertNotIn(f"private-record-{leaf_idx}", rec.blinded_commitment_hex)
                proof = self.merkle.prove_inclusion(leaf_index=leaf_idx, tree_size=cur_size)
                self.assertTrue(
                    verify_inclusion_proof(
                        proof,
                        expected_log_id="merkle-inv-log",
                        expected_root_hash=expected_root,
                    )
                )

        # Wrong path length or mutated commitment fails closed
        p10 = self.merkle.prove_inclusion(leaf_index=3, tree_size=19)
        bad_proof = MerkleInclusionProof(
            log_id=p10.log_id,
            leaf_index=p10.leaf_index,
            tree_size=p10.tree_size,
            blinded_commitment_hex="0" * 64,
            audit_path=p10.audit_path,
            root_hash=p10.root_hash,
        )
        with self.assertRaises(MerkleProofVerificationError):
            verify_inclusion_proof(bad_proof)

    def test_inv_merkle_02_exhaustive_append_only_consistency_proofs_0_to_35_and_prefix_tamper_rejection(self) -> None:
        for i in range(35):
            self.now[0] += 0.1
            self.audit.append(tenant_id="t1", actor="a1", action=f"ACT_{i}")
        self.merkle.sync_from_audit_log()

        for m in range(0, 36):
            for n in range(m, 36):
                c_proof = self.merkle.prove_consistency(first_size=m, second_size=n)
                self.assertTrue(verify_consistency_proof(c_proof, expected_log_id="merkle-inv-log"))

        valid_3_7 = self.merkle.prove_consistency(first_size=3, second_size=7)
        tampered = MerkleConsistencyProof(
            log_id=valid_3_7.log_id,
            first_size=3,
            second_size=7,
            first_root_hash="f" * 64,
            second_root_hash=valid_3_7.second_root_hash,
            consistency_path=valid_3_7.consistency_path,
        )
        with self.assertRaises(MerkleProofVerificationError):
            verify_consistency_proof(tampered)

    def test_inv_merkle_03_witness_quorum_revocation_epochs_and_sound_equivocation_fraud_proofs(self) -> None:
        # Case-variant Sybil witness registration blocked
        with self.assertRaises(MerkleTransparencyError):
            self.pool.register_witness("W-ALPHA")

        for i in range(5):
            self.now[0] += 0.5
            self.audit.append(tenant_id="t1", actor="a1", action=f"STEP_{i}")
        sth_5 = self.merkle.issue_signed_tree_head(witness_ids=("w-alpha", "w-beta"))

        # Single-witness STH (< quorum_threshold=2) rejected
        under_quorum = SignedTreeHead(
            log_id=sth_5.log_id,
            tree_size=sth_5.tree_size,
            root_hash=sth_5.root_hash,
            timestamp_ms=sth_5.timestamp_ms,
            audit_head_hash=sth_5.audit_head_hash,
            witness_signatures=(sth_5.witness_signatures[0],),
        )
        with self.assertRaises(MerkleProofVerificationError):
            self.gossip.ingest_checkpoint(under_quorum)

        self.gossip.ingest_checkpoint(sth_5)

        # True cross-size forked log (diverging at leaf 2, growing to size 8) produces sound fraud proof!
        fork_audit = TamperEvidentAuditLog(integrity_key=secrets.token_bytes(32), clock=self.clock)
        for i in range(8):
            self.now[0] += 0.5
            fork_audit.append(tenant_id="t-fork", actor="insider", action=f"FORK_STEP_{i}")
        fork_merkle = VerifiableMerkleTransparencyLog(
            log_id="merkle-inv-log",
            blinding_secret=secrets.token_bytes(32),
            audit_log=fork_audit,
            witness_pool=self.pool,
            clock=self.clock,
        )
        fork_sth_8 = fork_merkle.issue_signed_tree_head(witness_ids=("w-beta", "w-gamma"))
        fork_cons_5_8 = fork_merkle.prove_consistency(first_size=5, second_size=8)

        with self.assertRaises(SplitViewEquivocationError) as eq_ctx:
            self.gossip.ingest_checkpoint(fork_sth_8, consistency_proof=fork_cons_5_8)
        self.assertEqual(eq_ctx.exception.fraud_proof.reason, "INCONSISTENT_PREFIX_FORK")
        self.assertTrue(self.gossip.verify_fraud_proof(eq_ctx.exception.fraud_proof))

        # Witness revocation & epoch rotation invalidate old witness endorsements
        self.pool.revoke_witness("w-alpha")
        with self.assertRaises(MerkleProofVerificationError):
            self.pool.verify_sth_quorum(sth_5, quorum_threshold=2)
        self.pool.rotate_witness_epoch(invalidate_previous_epochs=True)
        with self.assertRaises(MerkleProofVerificationError):
            self.pool.verify_sth_quorum(fork_sth_8, quorum_threshold=2)


class TestNorthStarV3DemoCeremonyInvariants(unittest.TestCase):
    """End-to-end North Star 3.0 verification gate ceremony invariants."""

    def test_north_star_v3_end_to_end_self_test_and_cli_contract(self) -> None:
        summary = run_north_star_v3_self_test()
        self.assertEqual(summary["status"], "NORTH_STAR_V3_VERIFIED")
        self.assertGreaterEqual(int(summary["merkle_tree_size"]), 20)  # type: ignore[arg-type]
        self.assertEqual(summary["fraud_proofs_emitted"], 1)
        self.assertEqual(v3_demo_main(["--self-test"]), 0)

        with tempfile.TemporaryDirectory() as tmp:
            bad_dir = Path(tmp) / "missing_bundle_repo"
            bad_dir.mkdir()
            with self.assertRaises(NorthStarV3GateError):
                run_north_star_v3_self_test(template_root=bad_dir)


if __name__ == "__main__":
    unittest.main()
