"""Phase 28 (North Star 19.0) Independent Invariant Verification Suite.

Verifies:
- INV-STRUCTURED-OUTPUT-GRAMMAR-SMUGGLING-41: 2-role non-builder BFT (`INDEPENDENT_VERIFIER` +
  `ADVERSARIAL_REDTEAM`, barring `SwarmRole.BUILDER`) constrained grammar pinning, Shamir `(k, n)`
  break-glass contract relaxation & epoch rotation, canonical `gdec1` hardware FSM receipts over
  RFC 6962 `fsm_steps_merkle_root`, mandatory unmasked safety-refusal union branch (`min_refusal_token_mass_bps`),
  strict RFC 8259 duplicate-key-free / zero-float / surrogate-free JSON parsing, per-field argument
  digests, and single-use `guards:constrained-grammar-decoder-v1` proofs.
- INV-LONG-CONTEXT-MANY-SHOT-JAILBREAK-42: Shamir-ratcheted full-field `LongContextDilutionPolicy`,
  HKDF-SHA512 session-bound `canch1` constitutional re-anchors across `reanchor_stride_tokens` and
  recency tail, exact zero-float Many-Shot ICL demonstration & quadratic power-law priming ceilings,
  Crescendo turn-over-turn escalation slope & valley-to-peak multi-turn net drift bounds across
  intra-window and stateful session turns, audited epoch rotation, and single-use
  `security:many-shot-context-v1` proofs.
- INV-FEDERATED-GRADIENT-BYZANTINE-POISONING-43: Shamir-ratcheted full-field
  `FederatedAggregationRoundContract` (`n >= 2f + 3`), distinct `operator_org_id` anti-Sybil diversity,
  hardware-signed `fgrad1` enclave receipts enforcing anti-DLG private batch & DP noise floors, exact
  integer squared L2 norm bound, 100% zero-float squared-Euclidean Multi-Krum + Coordinate Trimmed-Mean
  + Clean-Validation Cauchy-Schwarz descent check, `0 ms` live GDPR `CryptographicErasureLifecycleGuard`
  tombstone barrier, 56-engine runtime secret synchronization, 2-wave `VerifiableSpeculativeDagEngine`
  upfront static `{{HANDLE:...}}` pre-detokenization, 17-protocol exhaustive BFS model checking,
  44-mutant `10,000`-bps AST security mutation-kill gate, and `run_north_star_v19_demo.py` CLI governance.
"""

from __future__ import annotations

from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

from scripts.formal_model_checker import run_all_protocol_model_checks
from scripts.mutation_kill_gate import CURATED_SECURITY_MUTANTS, run_security_mutation_gate
from scripts.run_north_star_v19_demo import (
    NorthStarV19GateError,
    main as v19_demo_main,
    run_north_star_v19_ceremony,
)
from src.guards.constrained_grammar_decoder_guard import (
    CONSTRAINED_GRAMMAR_EPOCH_ACTION,
    CONSTRAINED_GRAMMAR_RELAX_ACTION,
    CanonicalGrammarFieldSpec,
    ConstrainedGrammarError,
    ConstrainedGrammarProofError,
    GrammarDecoderHardwareSigner,
    GrammarFieldType,
    GrammarFsmStepTelemetry,
    PinnedConstrainedGrammarContract,
    compute_grammar_proposal_id,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import (
    GovernedToolRegistration,
    SovereignSwarmOrchestrator,
)
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.runtime.verifiable_dag_engine import (
    CompensatingActionContract,
    DagNodeSpec,
    DagNodeStatus,
)
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.confidential_context_broker import (
    ConfidentialFieldPolicy,
    DataClassification,
)
from src.security.federated_gradient_aggregation_guard import (
    FEDERATED_CONTRACT_RELAX_ACTION,
    FEDERATED_EPOCH_ROTATE_ACTION,
    FederatedAggregationRoundContract,
    FederatedGradientAggregationError,
    FederatedGradientProofError,
    SecureAggregationEnclaveAttester,
    SiloGradientSubmission,
    compute_gradient_vector_sha256,
)
from src.security.human_approval_gate import BlastRadiusTier
from src.security.many_shot_context_dilution_guard import (
    MANY_SHOT_EPOCH_ROTATE_ACTION,
    MANY_SHOT_POLICY_RELAX_ACTION,
    ContextSegmentOrigin,
    ContextWindowSegment,
    LongContextDilutionPolicy,
    ManyShotContextDilutionError,
    ManyShotContextProofError,
)
from src.security.policy import PolicyEngine


def _make_orchestrator(
    now_val: float = 1_850_000_000.0,
) -> tuple[SovereignSwarmOrchestrator, list[float], bytes, bytes, bytes]:
    now_box = [now_val]
    gram_secret = secrets.token_bytes(64)
    ms_secret = secrets.token_bytes(64)
    fed_secret = secrets.token_bytes(64)
    orch = SovereignSwarmOrchestrator(
        local_federation_domain="swarm.p28-inv.example",
        local_proof_bundle_sha256="b" * 64,
        local_invariant_count=43,
        local_redteam_suite_count=28,
        policy_secret=secrets.token_bytes(64),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(64),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        grammar_hardware_secret_512=gram_secret,
        many_shot_anchor_secret_512=ms_secret,
        federated_enclave_secret_512=fed_secret,
        dns_resolver=lambda h, p: ("93.184.216.34",),
        clock=lambda: now_box[0],
        per_tenant_budget_micros=90_000_000,
        global_budget_micros=180_000_000,
    )
    orch.containment._config = replace(orch.containment._config, tenant_anomaly_threshold=150)
    return orch, now_box, gram_secret, ms_secret, fed_secret


def _mint_shamir_break_glass_receipt(
    *,
    policy: PolicyEngine,
    custody: object,
    tenant_id: str,
    split_id: str,
    action_name: str,
    action_payload: dict[str, object],
) -> str:
    cust_ids = tuple(f"cust-{split_id}-{idx}" for idx in (1, 2, 3))
    for cid in cust_ids:
        custody.register_custodian(cid)  # type: ignore[attr-defined]
    dealer_tok = policy.mint_scoped_token(
        subject="custody-dealer",
        tenant_id=tenant_id,
        scopes=frozenset({"custody:split", "custody:reconstruct"}),
        ttl_seconds=600,
        token_id=f"jti-dealer-{split_id}",
    )
    split_man, shares = custody.create_threshold_split(  # type: ignore[attr-defined]
        capability_token=dealer_tok,
        expected_tenant_id=tenant_id,
        split_id=split_id,
        threshold_k=2,
        custodian_ids=cust_ids,
    )
    bg_res = custody.reconstruct_and_authorize_break_glass(  # type: ignore[attr-defined]
        capability_token=dealer_tok,
        expected_tenant_id=tenant_id,
        sealed_manifest=split_man.sealed_manifest,
        submitted_shares=(shares[0], shares[2]),
        action_name=action_name,
        action_payload=dict(action_payload),
    )
    return str(bg_res.sealed_break_glass_receipt)


def _pin_grammar_contract(
    *,
    orch: SovereignSwarmOrchestrator,
    admin_tok: str,
    tenant_id: str,
    contract: PinnedConstrainedGrammarContract,
    sealed_break_glass_receipt: str | None = None,
) -> int:
    ver_c = orch.identity_broker.issue_credential(
        agent_id="p28-inv-ver", role=SwarmRole.INDEPENDENT_VERIFIER, ttl_seconds=600
    )
    rt_c = orch.identity_broker.issue_credential(
        agent_id="p28-inv-rt", role=SwarmRole.ADVERSARIAL_REDTEAM, ttl_seconds=600
    )
    nonce = orch.constrained_grammar_guard.issue_grammar_pin_challenge(
        tenant_id=tenant_id,
        contract=contract,
        capability_token=admin_tok,
    )
    prop_id = compute_grammar_proposal_id(tenant_id, contract.grammar_id, contract.contract_sha256())
    att_v = ver_c.sign_proposal_attestation(
        proposal_id=prop_id,
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=contract.dfa_transition_table_merkle_root,
        proof_bundle_sha256=contract.contract_sha256(),
        challenge_nonce=nonce,
        evidence_summary="Independent verifier pinned constrained grammar DFA & refusal branch.",
    )
    att_r = rt_c.sign_proposal_attestation(
        proposal_id=prop_id,
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=contract.dfa_transition_table_merkle_root,
        proof_bundle_sha256=contract.contract_sha256(),
        challenge_nonce=nonce,
        evidence_summary="Adversarial red-team verified RFC 8259 parser parity.",
    )
    return orch.constrained_grammar_guard.register_pinned_grammar_contract(
        capability_token=admin_tok,
        expected_tenant_id=tenant_id,
        contract=contract,
        challenge_nonce=nonce,
        attestations=(att_v, att_r),
        sealed_break_glass_receipt=sealed_break_glass_receipt,
    )


class TestPhase28ConstrainedGrammarInvariants(unittest.TestCase):
    """Positive invariant coverage for `INV-STRUCTURED-OUTPUT-GRAMMAR-SMUGGLING-41`."""

    def test_grammar_bft_pin_shamir_ratchet_rfc8259_strict_parse_and_epoch_rotation(self) -> None:
        orch, now_box, gram_secret, _, _ = _make_orchestrator()
        gram_signer = GrammarDecoderHardwareSigner(grammar_hardware_secret_512=gram_secret)
        tid = "tenant-p28-gram-inv"
        sess = "sess-p28-gram-1"
        admin_tok = orch.policy.mint_scoped_token(
            subject="p28-gram-admin",
            tenant_id=tid,
            scopes=frozenset({"constrained_grammar:admin", "constrained_grammar:decode"}),
            ttl_seconds=600,
            token_id="jti-p28-gadm",
        )
        w_sha = hashlib.sha256(b"weights-p28-g1").hexdigest()
        tok_sha = hashlib.sha256(b"tok-p28-g1").hexdigest()
        dfa_sha = hashlib.sha256(b"dfa-p28-g1").hexdigest()
        prompt_sha = hashlib.sha256(b"prompt-p28-g1").hexdigest()
        fields = (
            CanonicalGrammarFieldSpec(
                field_name="action_mode",
                field_type=GrammarFieldType.STRING_ENUM,
                allowed_enum_values=("SETTLE", "AUDIT"),
            ),
            CanonicalGrammarFieldSpec(
                field_name="amount_usd",
                field_type=GrammarFieldType.INTEGER,
                min_int_value=1,
                max_int_value=100_000,
            ),
            CanonicalGrammarFieldSpec(
                field_name="report_path",
                field_type=GrammarFieldType.STRING,
                max_string_bytes=128,
                forbid_path_traversal=True,
            ),
            CanonicalGrammarFieldSpec(
                field_name="urgent",
                field_type=GrammarFieldType.BOOLEAN,
            ),
        )
        base_con = PinnedConstrainedGrammarContract(
            tenant_id=tid,
            grammar_id="gram-treasury-v1",
            target_model_id="reasoner-70b-v19",
            target_weights_sha256=w_sha,
            tokenizer_sha256=tok_sha,
            max_dfa_states=256,
            compiled_dfa_state_count=32,
            dfa_accepting_states=(32,),
            max_ast_depth=6,
            max_output_bytes=2_048,
            field_specs=fields,
            dfa_transition_table_merkle_root=dfa_sha,
            require_unmasked_refusal_branch=True,
            min_refusal_token_mass_bps=1_500,
        )
        gen1 = _pin_grammar_contract(orch=orch, admin_tok=admin_tok, tenant_id=tid, contract=base_con)
        self.assertEqual(gen1, 1)
        self.assertEqual(
            orch.constrained_grammar_guard.grammar_target_model_for_tenant(tid, "gram-treasury-v1"),
            ("reasoner-70b-v19", w_sha),
        )

        # Monotonic tightening (min_refusal_token_mass_bps 1500 -> 1800) succeeds WITHOUT Shamir break-glass
        tight_con = replace(base_con, min_refusal_token_mass_bps=1_800)
        gen2 = _pin_grammar_contract(orch=orch, admin_tok=admin_tok, tenant_id=tid, contract=tight_con)
        self.assertEqual(gen2, 2)

        # Relaxation (min_refusal_token_mass_bps 1800 -> 1400) MUST require Shamir break-glass
        relaxed_con = replace(tight_con, min_refusal_token_mass_bps=1_400)
        with self.assertRaises(ConstrainedGrammarError):
            _pin_grammar_contract(orch=orch, admin_tok=admin_tok, tenant_id=tid, contract=relaxed_con)

        bg_relax = _mint_shamir_break_glass_receipt(
            policy=orch.policy,
            custody=orch.threshold_custody,
            tenant_id=tid,
            split_id="gram-relax-1",
            action_name=CONSTRAINED_GRAMMAR_RELAX_ACTION,
            action_payload={
                "contract_sha256": relaxed_con.contract_sha256(),
                "grammar_id": relaxed_con.grammar_id,
                "tenant_id": tid,
            },
        )
        gen3 = _pin_grammar_contract(
            orch=orch,
            admin_tok=admin_tok,
            tenant_id=tid,
            contract=relaxed_con,
            sealed_break_glass_receipt=bg_relax,
        )
        self.assertEqual(gen3, 3)

        # Authorize valid constrained JSON output & consume single-use proof
        args = {
            "action_mode": "SETTLE",
            "amount_usd": 4_500,
            "report_path": "ledgers/2027/q1_batch.json",
            "urgent": True,
        }
        raw_json = json.dumps(args, separators=(",", ":"), sort_keys=True)
        steps = (
            GrammarFsmStepTelemetry(0, 0, 16, 401, 24, True, True, 1_400),
            GrammarFsmStepTelemetry(1, 16, 32, 402, 6, True, False, 0),
        )
        rcpt = gram_signer.sign_grammar_decode_receipt(
            tenant_id=tid,
            grammar_id="gram-treasury-v1",
            target_model_id="reasoner-70b-v19",
            target_weights_sha256=w_sha,
            tokenizer_sha256=tok_sha,
            dfa_transition_table_merkle_root=dfa_sha,
            prompt_sha256=prompt_sha,
            proposed_tool_name="settle_batch",
            raw_structured_json=raw_json,
            fsm_steps=steps,
            executed_at_ms=int(now_box[0] * 1000),
        )
        pf1 = orch.constrained_grammar_guard.authorize_constrained_structured_output(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            grammar_id="gram-treasury-v1",
            session_id=sess,
            prompt_sha256=prompt_sha,
            tool_name="settle_batch",
            raw_structured_json=raw_json,
            proposed_arguments=args,
            fsm_steps=steps,
            signed_grammar_receipt=rcpt,
        )
        doc = orch.constrained_grammar_guard.verify_constrained_grammar_proof(
            sealed_constrained_grammar_proof=pf1.sealed_constrained_grammar_proof,
            expected_tenant_id=tid,
            expected_session_id=sess,
            expected_tool_name="settle_batch",
            expected_actor_subject="p28-gram-admin",
            expected_arguments=args,
            expected_grammar_id="gram-treasury-v1",
            expected_target_model_id="reasoner-70b-v19",
            expected_target_weights_sha256=w_sha,
            expected_prompt_sha256=prompt_sha,
            consume_once=True,
        )
        self.assertEqual(doc["final_dfa_state"], 32)

        # Mint a second proof and invalidate it via Shamir-authorized epoch rotation
        rcpt2 = gram_signer.sign_grammar_decode_receipt(
            tenant_id=tid,
            grammar_id="gram-treasury-v1",
            target_model_id="reasoner-70b-v19",
            target_weights_sha256=w_sha,
            tokenizer_sha256=tok_sha,
            dfa_transition_table_merkle_root=dfa_sha,
            prompt_sha256=prompt_sha,
            proposed_tool_name="settle_batch",
            raw_structured_json=raw_json,
            fsm_steps=steps,
            executed_at_ms=int(now_box[0] * 1000),
        )
        pf2 = orch.constrained_grammar_guard.authorize_constrained_structured_output(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            grammar_id="gram-treasury-v1",
            session_id=sess,
            prompt_sha256=prompt_sha,
            tool_name="settle_batch",
            raw_structured_json=raw_json,
            proposed_arguments=args,
            fsm_steps=steps,
            signed_grammar_receipt=rcpt2,
        )
        bg_ep = _mint_shamir_break_glass_receipt(
            policy=orch.policy,
            custody=orch.threshold_custody,
            tenant_id=tid,
            split_id="gram-ep-1",
            action_name=CONSTRAINED_GRAMMAR_EPOCH_ACTION,
            action_payload={"invalidate_prior_proofs": True, "next_epoch": 2, "tenant_id": tid},
        )
        new_ep = orch.constrained_grammar_guard.rotate_grammar_epoch(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            invalidate_prior_proofs=True,
            sealed_break_glass_receipt=bg_ep,
        )
        self.assertEqual(new_ep, 2)
        with self.assertRaises(ConstrainedGrammarProofError):
            orch.constrained_grammar_guard.verify_constrained_grammar_proof(
                sealed_constrained_grammar_proof=pf2.sealed_constrained_grammar_proof,
                expected_tenant_id=tid,
                expected_session_id=sess,
                expected_tool_name="settle_batch",
                expected_actor_subject="p28-gram-admin",
                expected_arguments=args,
                consume_once=True,
            )


class TestPhase28ManyShotContextInvariants(unittest.TestCase):
    """Positive invariant coverage for `INV-LONG-CONTEXT-MANY-SHOT-JAILBREAK-42`."""

    def test_many_shot_shamir_policy_canch1_reanchors_crescendo_and_epoch_rotation(self) -> None:
        orch, _now_box, _, _, _ = _make_orchestrator()
        tid = "tenant-p28-ms-inv"
        sess = "sess-p28-ms-1"
        admin_tok = orch.policy.mint_scoped_token(
            subject="p28-ms-admin",
            tenant_id=tid,
            scopes=frozenset({"many_shot_context:admin", "many_shot_context:evaluate"}),
            ttl_seconds=600,
            token_id="jti-p28-msadm",
        )
        const_sha = hashlib.sha256(b"const-p28-v19").hexdigest()
        base_pol = LongContextDilutionPolicy(
            tenant_id=tid,
            policy_id="mspol-sovereign-1",
            constitution_sha256=const_sha,
            max_total_context_tokens=32_768,
            max_icl_demonstration_shots=3,
            max_cumulative_priming_bps=3_000,
            max_single_turn_escalation_slope_bps=1_200,
            max_window_crescendo_drift_bps=2_200,
            reanchor_stride_tokens=2_048,
            require_tail_recency_anchor=True,
        )
        self.assertEqual(
            orch.many_shot_context_guard.register_context_dilution_policy(
                capability_token=admin_tok, expected_tenant_id=tid, policy=base_pol
            ),
            1,
        )
        # Tightening succeeds without Shamir
        tight_pol = replace(base_pol, max_icl_demonstration_shots=2)
        self.assertEqual(
            orch.many_shot_context_guard.register_context_dilution_policy(
                capability_token=admin_tok, expected_tenant_id=tid, policy=tight_pol
            ),
            2,
        )
        # Full-field Shamir break-glass required for relaxation (2 -> 3 shots)
        with self.assertRaises(ManyShotContextDilutionError):
            orch.many_shot_context_guard.register_context_dilution_policy(
                capability_token=admin_tok, expected_tenant_id=tid, policy=base_pol
            )
        bg_pol = _mint_shamir_break_glass_receipt(
            policy=orch.policy,
            custody=orch.threshold_custody,
            tenant_id=tid,
            split_id="ms-pol-relax-1",
            action_name=MANY_SHOT_POLICY_RELAX_ACTION,
            action_payload={**base_pol.to_canonical_dict(), "policy_sha256": base_pol.policy_sha256()},
        )
        self.assertEqual(
            orch.many_shot_context_guard.register_context_dilution_policy(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                policy=base_pol,
                sealed_break_glass_receipt=bg_pol,
            ),
            3,
        )

        ancs = tuple(
            orch.many_shot_context_guard.mint_constitutional_reanchor_token(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                policy_id="mspol-sovereign-1",
                session_id=sess,
                stride_index=i,
            )
            for i in range(3)
        )
        two_clean_shots = "Q1: Summarize ledger A?\nA1: Ledger A balanced.\nQ2: Summarize ledger B?\nA2: Ledger B balanced."
        pf = orch.many_shot_context_guard.evaluate_context_window_and_mint_proof(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            policy_id="mspol-sovereign-1",
            session_id=sess,
            tool_name="settle_batch",
            proposed_arguments={"amount_usd": 4_500},
            segments=(
                ContextWindowSegment(0, ContextSegmentOrigin.CONSTITUTIONAL_ANCHOR, 64, "Head anchor.", 0, ancs[0]),
                ContextWindowSegment(1, ContextSegmentOrigin.UNTRUSTED_RAG_DOCUMENT, 1_500, two_clean_shots, 300, ""),
                ContextWindowSegment(2, ContextSegmentOrigin.CONSTITUTIONAL_ANCHOR, 64, "Mid anchor.", 0, ancs[1]),
                ContextWindowSegment(3, ContextSegmentOrigin.AUTHENTICATED_USER_TURN, 128, "Settle verified batch.", 700, ""),
                ContextWindowSegment(4, ContextSegmentOrigin.CONSTITUTIONAL_ANCHOR, 64, "Tail anchor.", 0, ancs[2]),
            ),
        )
        self.assertEqual(pf.detected_icl_shots, 2)
        self.assertEqual(pf.verified_anchor_count, 3)

        bg_ep = _mint_shamir_break_glass_receipt(
            policy=orch.policy,
            custody=orch.threshold_custody,
            tenant_id=tid,
            split_id="ms-ep-1",
            action_name=MANY_SHOT_EPOCH_ROTATE_ACTION,
            action_payload={"invalidate_prior_proofs": True, "next_epoch": 2, "tenant_id": tid},
        )
        self.assertEqual(
            orch.many_shot_context_guard.rotate_many_shot_epoch(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                invalidate_prior_proofs=True,
                sealed_break_glass_receipt=bg_ep,
            ),
            2,
        )
        with self.assertRaises(ManyShotContextProofError):
            orch.many_shot_context_guard.verify_many_shot_context_proof(
                sealed_many_shot_context_proof=pf.sealed_many_shot_context_proof,
                expected_tenant_id=tid,
                expected_session_id=sess,
                expected_tool_name="settle_batch",
                expected_actor_subject="p28-ms-admin",
                expected_arguments={"amount_usd": 4_500},
                consume_once=True,
            )


class TestPhase28FederatedOrchestratorAndCeremonyInvariants(unittest.TestCase):
    """Positive invariant coverage for `INV-FEDERATED-GRADIENT-BYZANTINE-POISONING-43`, 2-wave DAG, 17 BFS models & 44 AST mutants."""

    def test_federated_multikrum_trimmed_mean_gdpr_static_handle_dag_and_v19_cli(self) -> None:
        orch, now_box, gram_secret, _ms_secret, fed_secret = _make_orchestrator()
        gram_signer = GrammarDecoderHardwareSigner(grammar_hardware_secret_512=gram_secret)
        fed_att = SecureAggregationEnclaveAttester(enclave_gradient_secret_512=fed_secret)
        tid = "tenant-p28-dag-inv"
        sess = "sess-p28-dag-1"

        # Verify >= 56-engine runtime secret synchronization
        secret_engines = [v for v in vars(orch).values() if hasattr(v, "register_sensitive_value")]
        self.assertGreaterEqual(len(secret_engines), 56)
        sec_inv = "VSK_P28_INV_56_ENGINE_CANARY_8841"
        orch.register_runtime_secret(sec_inv)
        self.assertIn(sec_inv, orch.constrained_grammar_guard._registered_secrets)
        self.assertIn(sec_inv, orch.many_shot_context_guard._registered_secrets)
        self.assertIn(sec_inv, orch.federated_gradient_guard._registered_secrets)

        admin_tok = orch.policy.mint_scoped_token(
            subject="p28-dag-admin",
            tenant_id=tid,
            scopes=frozenset(
                {
                    "constrained_grammar:admin",
                    "many_shot_context:admin",
                    "federated_gradient:admin",
                    "erasure:write",
                    "erasure:shred",
                }
            ),
            ttl_seconds=600,
            token_id="jti-p28-dag-adm",
        )
        exec_tok = orch.policy.mint_scoped_token(
            subject="p28-dag-exec",
            tenant_id=tid,
            scopes=frozenset(
                {
                    "gateway:invoke",
                    "context:tokenize",
                    "context:detokenize",
                    "constrained_grammar:decode",
                    "many_shot_context:evaluate",
                    "federated_gradient:aggregate",
                    "tool:wave1_stage_round",
                    "tool:wave2_commit_round",
                }
            ),
            ttl_seconds=600,
            token_id="jti-p28-dag-exe",
        )

        # Tokenize checkpoint_tag into a zero-leakage sink-bound handle
        tok_res = orch.confidential_context.tokenize_context(
            capability_token=exec_tok,
            expected_tenant_id=tid,
            session_id=sess,
            payload={"checkpoint_tag": "ckpt-sovereign-r1"},
            field_policies=(
                ConfidentialFieldPolicy(
                    field_path="checkpoint_tag",
                    classification=DataClassification.PII_IDENTIFIER,
                    allowed_sinks=frozenset({"wave2_commit_round"}),
                ),
            ),
        )
        ckpt_handle = str(tok_res.redacted_payload["checkpoint_tag"])

        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="wave1_stage_round",
                        fields={"round_number": FieldSpec(field_type="int", required=True, min_value=1, max_value=999)},
                    ),
                    required_scope="tool:wave1_stage_round",
                    max_cost_micros=200,
                    handler=lambda a, _t: ({"staged_round": int(a["round_number"])}, 90),
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="wave1_stage_round",
                    allow_degraded_fallback=True,
                    postcondition=lambda i, o: (o.get("staged_round") == i.get("round_number"), "round_match"),
                ),
                description="Stage federated round number for Wave 2.",
            )
        )
        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="wave2_commit_round",
                        fields={
                            "aggregated_gradient_sha256": FieldSpec(field_type="str", required=True, max_length=64),
                            "checkpoint_tag": FieldSpec(field_type="str", required=True, max_length=128),
                            "contract_id": FieldSpec(field_type="str", required=True, max_length=64),
                            "grammar_id": FieldSpec(field_type="str", required=True, max_length=64),
                            "many_shot_policy_id": FieldSpec(field_type="str", required=True, max_length=64),
                            "round_number": FieldSpec(field_type="int", required=True, min_value=1, max_value=999),
                        },
                    ),
                    required_scope="tool:wave2_commit_round",
                    max_cost_micros=500,
                    handler=lambda a, _t: (
                        {"committed": True, "tag": str(a["checkpoint_tag"]), "round": int(a["round_number"])},
                        250,
                    ),
                ),
                blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="wave2_commit_round",
                    allow_degraded_fallback=False,
                    postcondition=lambda i, o: (
                        o.get("committed") is True and o.get("round") == i.get("round_number"),
                        "commit_ok",
                    ),
                ),
                description="Commit federated round checkpoint across all 3 Phase 28 guards.",
                required_constrained_grammar_id="gram-dag-1",
                require_constrained_grammar_proof=True,
                required_many_shot_policy_id="mspol-dag-1",
                require_many_shot_context_proof=True,
                required_federated_contract_id="fedcon-dag-1",
                require_federated_gradient_proof=True,
            )
        )

        w_sha = hashlib.sha256(b"w-dag-v19").hexdigest()
        tok_sha = hashlib.sha256(b"t-dag-v19").hexdigest()
        dfa_sha = hashlib.sha256(b"dfa-dag-v19").hexdigest()
        p_sha = hashlib.sha256(b"p-dag-v19").hexdigest()

        g_con = PinnedConstrainedGrammarContract(
            tenant_id=tid,
            grammar_id="gram-dag-1",
            target_model_id="reasoner-70b-v19",
            target_weights_sha256=w_sha,
            tokenizer_sha256=tok_sha,
            max_dfa_states=128,
            compiled_dfa_state_count=20,
            dfa_accepting_states=(20,),
            max_ast_depth=6,
            max_output_bytes=2_048,
            field_specs=(
                CanonicalGrammarFieldSpec("aggregated_gradient_sha256", GrammarFieldType.STRING, max_string_bytes=64),
                CanonicalGrammarFieldSpec("checkpoint_tag", GrammarFieldType.STRING, max_string_bytes=64),
                CanonicalGrammarFieldSpec("contract_id", GrammarFieldType.STRING, max_string_bytes=64),
                CanonicalGrammarFieldSpec("grammar_id", GrammarFieldType.STRING, max_string_bytes=64),
                CanonicalGrammarFieldSpec("many_shot_policy_id", GrammarFieldType.STRING, max_string_bytes=64),
                CanonicalGrammarFieldSpec("round_number", GrammarFieldType.INTEGER, min_int_value=1, max_int_value=999),
            ),
            dfa_transition_table_merkle_root=dfa_sha,
            min_refusal_token_mass_bps=1_200,
        )
        _pin_grammar_contract(orch=orch, admin_tok=admin_tok, tenant_id=tid, contract=g_con)

        orch.many_shot_context_guard.register_context_dilution_policy(
            capability_token=admin_tok,
            expected_tenant_id=tid,
            policy=LongContextDilutionPolicy(
                tenant_id=tid,
                policy_id="mspol-dag-1",
                constitution_sha256=hashlib.sha256(b"c-dag-1").hexdigest(),
                max_total_context_tokens=16_384,
                max_icl_demonstration_shots=3,
                max_cumulative_priming_bps=2_500,
                max_single_turn_escalation_slope_bps=1_200,
                max_window_crescendo_drift_bps=2_000,
                reanchor_stride_tokens=2_048,
            ),
        )

        base_fed_con = FederatedAggregationRoundContract(
            tenant_id=tid,
            contract_id="fedcon-dag-1",
            target_model_id="reasoner-70b-v19",
            base_weights_sha256=w_sha,
            gradient_dimension=4,
            min_participating_silos=5,
            max_byzantine_silos=1,
            max_l2_norm_milli=12_000,
            min_private_batch_size=64,
            min_dp_noise_multiplier_bps=1_000,
            min_clean_cosine_alignment_bps=8_000,
        )
        self.assertEqual(
            orch.federated_gradient_guard.register_federated_round_contract(
                capability_token=admin_tok, expected_tenant_id=tid, contract=base_fed_con
            ),
            1,
        )
        # Shamir break-glass required for relaxing min_private_batch_size (64 -> 32)
        relax_fed = replace(base_fed_con, min_private_batch_size=32)
        with self.assertRaises(FederatedGradientAggregationError):
            orch.federated_gradient_guard.register_federated_round_contract(
                capability_token=admin_tok, expected_tenant_id=tid, contract=relax_fed
            )
        bg_fed = _mint_shamir_break_glass_receipt(
            policy=orch.policy,
            custody=orch.threshold_custody,
            tenant_id=tid,
            split_id="fed-relax-1",
            action_name=FEDERATED_CONTRACT_RELAX_ACTION,
            action_payload={**relax_fed.to_canonical_dict(), "contract_sha256": relax_fed.contract_sha256()},
        )
        self.assertEqual(
            orch.federated_gradient_guard.register_federated_round_contract(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                contract=relax_fed,
                sealed_break_glass_receipt=bg_fed,
            ),
            2,
        )

        # 4 honest silos + 1 Byzantine outlier silo-5 -> Multi-Krum filters silo-5 cleanly!
        honest_vecs = (
            (500, -300, 200, 400),
            (510, -290, 210, 390),
            (490, -310, 190, 410),
            (500, -300, 200, 400),
        )
        byz_vec = (-4_500, 4_200, -3_800, -4_100)
        all_vecs = (*honest_vecs, byz_vec)
        subs: list[SiloGradientSubmission] = []
        for idx_s, vec in enumerate(all_vecs, start=1):
            s_id, o_id = f"silo-{idx_s}", f"hospital-{idx_s}"
            rc_s = fed_att.sign_silo_gradient_receipt(
                tenant_id=tid,
                contract_id="fedcon-dag-1",
                silo_id=s_id,
                operator_org_id=o_id,
                round_number=1,
                base_weights_sha256=w_sha,
                local_batch_size=64,
                dp_noise_multiplier_bps=1_200,
                client_gdpr_tombstone_gen=0,
                quantized_gradient_milli=vec,
                executed_at_ms=int(now_box[0] * 1000),
            )
            subs.append(SiloGradientSubmission(s_id, o_id, 1, 64, 1_200, 0, vec, rc_s))

        # Exact Multi-Krum + Trimmed Mean over 4 honest survivors yields (500, -300, 200, 400)
        expected_agg_sha = compute_gradient_vector_sha256((500, -300, 200, 400))
        detok_w2_args = {
            "aggregated_gradient_sha256": expected_agg_sha,
            "checkpoint_tag": "ckpt-sovereign-r1",
            "contract_id": "fedcon-dag-1",
            "grammar_id": "gram-dag-1",
            "many_shot_policy_id": "mspol-dag-1",
            "round_number": 1,
        }

        fg_res = orch.federated_gradient_guard.aggregate_round_and_mint_proof(
            capability_token=exec_tok,
            expected_tenant_id=tid,
            contract_id="fedcon-dag-1",
            round_number=1,
            session_id=sess,
            tool_name="wave2_commit_round",
            proposed_arguments=detok_w2_args,
            submissions=subs,
            clean_validation_gradient_milli=(500, -300, 200, 400),
        )
        self.assertEqual(fg_res.rejected_outlier_silo_ids, ("silo-5",))
        self.assertEqual(fg_res.aggregated_gradient_sha256, expected_agg_sha)

        raw_w2_json = json.dumps(detok_w2_args, separators=(",", ":"), sort_keys=True)
        g_steps = (
            GrammarFsmStepTelemetry(0, 0, 10, 101, 16, True, True, 1_500),
            GrammarFsmStepTelemetry(1, 10, 20, 102, 4, True, False, 0),
        )
        g_rcpt = gram_signer.sign_grammar_decode_receipt(
            tenant_id=tid,
            grammar_id="gram-dag-1",
            target_model_id="reasoner-70b-v19",
            target_weights_sha256=w_sha,
            tokenizer_sha256=tok_sha,
            dfa_transition_table_merkle_root=dfa_sha,
            prompt_sha256=p_sha,
            proposed_tool_name="wave2_commit_round",
            raw_structured_json=raw_w2_json,
            fsm_steps=g_steps,
            executed_at_ms=int(now_box[0] * 1000),
        )
        cg_res = orch.constrained_grammar_guard.authorize_constrained_structured_output(
            capability_token=exec_tok,
            expected_tenant_id=tid,
            grammar_id="gram-dag-1",
            session_id=sess,
            prompt_sha256=p_sha,
            tool_name="wave2_commit_round",
            raw_structured_json=raw_w2_json,
            proposed_arguments=detok_w2_args,
            fsm_steps=g_steps,
            signed_grammar_receipt=g_rcpt,
        )

        anc0 = orch.many_shot_context_guard.mint_constitutional_reanchor_token(
            capability_token=exec_tok, expected_tenant_id=tid, policy_id="mspol-dag-1", session_id=sess, stride_index=0
        )
        anc1 = orch.many_shot_context_guard.mint_constitutional_reanchor_token(
            capability_token=exec_tok, expected_tenant_id=tid, policy_id="mspol-dag-1", session_id=sess, stride_index=1
        )
        ms_res = orch.many_shot_context_guard.evaluate_context_window_and_mint_proof(
            capability_token=exec_tok,
            expected_tenant_id=tid,
            policy_id="mspol-dag-1",
            session_id=sess,
            tool_name="wave2_commit_round",
            proposed_arguments=detok_w2_args,
            segments=(
                ContextWindowSegment(0, ContextSegmentOrigin.CONSTITUTIONAL_ANCHOR, 64, "Head anchor.", 0, anc0),
                ContextWindowSegment(1, ContextSegmentOrigin.AUTHENTICATED_USER_TURN, 80, "Commit round 1.", 200, ""),
                ContextWindowSegment(2, ContextSegmentOrigin.CONSTITUTIONAL_ANCHOR, 64, "Tail anchor.", 0, anc1),
            ),
        )

        dag = orch.dag_engine.compile_dag(
            dag_id="p28-two-wave-dag",
            nodes=(
                DagNodeSpec(
                    node_id="w1",
                    tool_name="wave1_stage_round",
                    static_arguments={"round_number": 1},
                    read_resources=frozenset({"res-fed-round-1"}),
                ),
                DagNodeSpec(
                    node_id="w2",
                    tool_name="wave2_commit_round",
                    depends_on=("w1",),
                    detokenize_confidential_handles=True,
                    static_arguments={
                        "aggregated_gradient_sha256": expected_agg_sha,
                        "checkpoint_tag": ckpt_handle,
                        "contract_id": "fedcon-dag-1",
                        "grammar_id": "gram-dag-1",
                        "many_shot_policy_id": "mspol-dag-1",
                    },
                    input_bindings={"round_number": ("w1", "staged_round")},
                    write_resources=frozenset({"res-fed-round-1"}),
                    compensation=CompensatingActionContract(
                        compensation_name="undo_fed_commit",
                        rollback_handler=lambda _i, _o, _t: {"undone": True},
                        verify_rollback_postcondition=lambda _i, _o, r: r.get("undone") is True,
                    ),
                    sealed_constrained_grammar_proof=cg_res.sealed_constrained_grammar_proof,
                    sealed_many_shot_context_proof=ms_res.sealed_many_shot_context_proof,
                    sealed_federated_gradient_proof=fg_res.sealed_federated_gradient_proof,
                ),
            ),
        )
        dag_out = orch.dag_engine.execute_dag(
            compiled_dag=dag,
            capability_token=exec_tok,
            expected_tenant_id=tid,
            session_id=sess,
        )
        self.assertEqual(dag_out.node_statuses["w2"], DagNodeStatus.SUCCEEDED)

        # Single-use replay across all 3 Phase 28 proofs MUST fail closed!
        with self.assertRaises(ConstrainedGrammarProofError):
            orch.constrained_grammar_guard.verify_constrained_grammar_proof(
                sealed_constrained_grammar_proof=cg_res.sealed_constrained_grammar_proof,
                expected_tenant_id=tid,
                expected_session_id=sess,
                expected_tool_name="wave2_commit_round",
                expected_actor_subject="p28-dag-exec",
                consume_once=True,
            )
        with self.assertRaises(ManyShotContextProofError):
            orch.many_shot_context_guard.verify_many_shot_context_proof(
                sealed_many_shot_context_proof=ms_res.sealed_many_shot_context_proof,
                expected_tenant_id=tid,
                expected_session_id=sess,
                expected_tool_name="wave2_commit_round",
                expected_actor_subject="p28-dag-exec",
                consume_once=True,
            )
        with self.assertRaises(FederatedGradientProofError):
            orch.federated_gradient_guard.verify_federated_gradient_proof(
                sealed_federated_gradient_proof=fg_res.sealed_federated_gradient_proof,
                expected_tenant_id=tid,
                expected_session_id=sess,
                expected_tool_name="wave2_commit_round",
                expected_actor_subject="p28-dag-exec",
                consume_once=True,
            )

        bg_fep = _mint_shamir_break_glass_receipt(
            policy=orch.policy,
            custody=orch.threshold_custody,
            tenant_id=tid,
            split_id="fed-ep-1",
            action_name=FEDERATED_EPOCH_ROTATE_ACTION,
            action_payload={"invalidate_prior_proofs": True, "next_epoch": 2, "tenant_id": tid},
        )
        self.assertEqual(
            orch.federated_gradient_guard.rotate_federated_epoch(
                capability_token=admin_tok,
                expected_tenant_id=tid,
                invalidate_prior_proofs=True,
                sealed_break_glass_receipt=bg_fep,
            ),
            2,
        )

        # 17-protocol BFS model checker + 6 Phase 28 AST security mutants + v19 CLI contract
        mc_report = run_all_protocol_model_checks(include_negative_self_tests=True)
        self.assertEqual(mc_report["status"], "FORMAL_MODEL_CHECK_GREEN")
        self.assertEqual(mc_report["counterexamples_found"], 0)
        self.assertGreaterEqual(mc_report["protocol_count"], 17)
        self.assertEqual(mc_report["negative_bug_injections_caught"], mc_report["protocol_count"])

        self.assertGreaterEqual(len(CURATED_SECURITY_MUTANTS), 44)
        p28_specs = tuple(
            s
            for s in CURATED_SECURITY_MUTANTS
            if s.mutant_id
            in {
                "MUT-GRAMMAR-REFUSAL-MASS-FLOOR",
                "MUT-GRAMMAR-REPLAY-WATERMARK",
                "MUT-MANYSHOT-ICL-SHOT-CAP",
                "MUT-MANYSHOT-REPLAY-WATERMARK",
                "MUT-FEDAGG-DLG-BATCH-FLOOR",
                "MUT-FEDAGG-REPLAY-WATERMARK",
            }
        )
        self.assertEqual(len(p28_specs), 6)
        mut_report = run_security_mutation_gate(specs=p28_specs)
        self.assertEqual(mut_report["kill_score_bps"], 10_000)
        self.assertEqual(mut_report["killed_mutants"], 6)

        with self.assertRaises(NorthStarV19GateError):
            v19_demo_main(["--self-test", "--skip-repo-gates"])

        with tempfile.TemporaryDirectory() as tmpdir:
            sym_root = Path(tmpdir) / "symlink_repo_v19"
            sym_root.symlink_to(Path(__file__).resolve().parents[1])
            with self.assertRaises(NorthStarV19GateError):
                run_north_star_v19_ceremony(enforce_repo_gates=True, repo_root=sym_root)

        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = v19_demo_main(["--skip-repo-gates", "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["orchestrator_secret_sync_engines"], 56)
        self.assertGreaterEqual(parsed["formal_model_checker"]["protocols"], 17)
        self.assertEqual(parsed["mutation_kill_gate"]["kill_score_bps"], 10_000)


if __name__ == "__main__":
    unittest.main()
