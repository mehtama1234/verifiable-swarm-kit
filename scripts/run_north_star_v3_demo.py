#!/usr/bin/env python3
"""End-to-End North Star 3.0 Verification Gate CLI.

Proves all three pillars of North Star 3.0 (Zero-Leakage Confidential Context,
Parallel Speculative Saga DAGs with Reverse-Topological Compensation, and
RFC 6962 Merkle Transparency with Split-View Equivocation Fraud Proofs) in a
single deterministic, zero-dependency ceremony:
0. Pre-Ceremony Governance Enforcement: validates `template_root` and its
   `PROOF_BUNDLE.json` against symlinks and runs all 4 static/drift gates.
1. Zero-Leakage Confidential Context (`ConfidentialContextBroker`):
   tokenizes PII/financial credentials into session-salted HKDF capability
   handles, blocks unauthorized sink detokenization, detokenizes inside an
   approved governed sink, and scrubs echoed plaintexts back into handles.
2. Parallel Speculative & Transactional Saga DAG (`VerifiableSpeculativeDagEngine`):
   executes a multi-wave speculative + mutating workflow to `dag:execution-proof-v1`,
   then injects a downstream shadow postcondition breach and proves reverse-
   topological saga compensation converges state and seals `dag:compensation-proof-v1`.
3. Merkle Transparency & Split-View Witness Gossip (`VerifiableMerkleTransparencyLog`
   & `SplitViewWitnessGossip`): proves O(log N) RFC 6962 inclusion & consistency
   across witness-quorum SignedTreeHeads and detects a simulated split-view
   history fork with an independently verified `EquivocationFraudProof`.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.policy_gate import scan_paths
from scripts.proof_bundle_gate import validate_proof_bundle
from scripts.run_chaos_drift_hunt import detect_untracked_module_drift
from scripts.supply_chain_gate import scan_supply_chain
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import (
    GovernedToolRegistration,
    SovereignSwarmOrchestrator,
)
from src.runtime.verifiable_dag_engine import (
    CompensatingActionContract,
    DagExecutionAbortedError,
    DagNodeSpec,
    DagNodeStatus,
)
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.confidential_context_broker import (
    ConfidentialContextViolationError,
    ConfidentialFieldPolicy,
    DataClassification,
)
from src.security.human_approval_gate import BlastRadiusTier
from src.telemetry.merkle_transparency import (
    SignedTreeHead,
    SplitViewEquivocationError,
    verify_consistency_proof,
    verify_inclusion_proof,
)


class NorthStarV3GateError(RuntimeError):
    """Raised when any assertion or gate in the North Star 3.0 ceremony fails."""


def _check_no_symlink_ancestors(path: Path, label: str) -> Path:
    raw = Path(path)
    cur = raw if raw.is_absolute() else (Path.cwd() / raw)
    chain: list[Path] = [cur]
    parent = cur.parent
    while parent != parent.parent:
        chain.append(parent)
        parent = parent.parent
    for candidate in reversed(chain):
        try:
            st = os.lstat(candidate)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            raise NorthStarV3GateError(f"Refusing {label} traversing symlink: {candidate}")
    return cur


def _enforce_all_four_repo_gates(repo_root: Path) -> tuple[Path, Path]:
    safe_root = _check_no_symlink_ancestors(repo_root, "template_root").resolve()
    if not safe_root.is_dir():
        raise NorthStarV3GateError(f"template_root is not an existing directory: {safe_root}")

    bundle_candidate = _check_no_symlink_ancestors(safe_root / "PROOF_BUNDLE.json", "PROOF_BUNDLE.json")
    try:
        b_st = os.lstat(bundle_candidate)
    except FileNotFoundError as exc:
        raise NorthStarV3GateError(f"template_root missing PROOF_BUNDLE.json: {safe_root}") from exc
    if stat.S_ISLNK(b_st.st_mode) or not stat.S_ISREG(b_st.st_mode):
        raise NorthStarV3GateError("PROOF_BUNDLE.json must be a regular non-symlinked file.")
    safe_bundle = bundle_candidate.resolve()

    targets = [safe_root / d for d in ("src", "scripts", "tests") if (safe_root / d).exists()]
    if not targets:
        raise NorthStarV3GateError(f"No governed directories found in {safe_root}")

    ast_v = scan_paths(targets)
    if ast_v:
        raise NorthStarV3GateError(f"AST policy_gate failed: {ast_v[0]}")
    sc_v = scan_supply_chain(safe_root)
    if sc_v:
        raise NorthStarV3GateError(f"supply_chain_gate failed: {sc_v[0]}")
    pb_v = validate_proof_bundle(safe_bundle, safe_root)
    if pb_v:
        raise NorthStarV3GateError(f"proof_bundle_gate failed: {pb_v[0]}")
    drift_v = detect_untracked_module_drift(safe_root, safe_bundle)
    if drift_v:
        raise NorthStarV3GateError(f"Untracked module drift detected: {drift_v[0]}")
    return safe_root, safe_bundle


def run_north_star_v3_self_test(*, template_root: Path = REPO_ROOT) -> dict[str, object]:
    """Run deterministic North Star 3.0 end-to-end verification ceremony."""
    _, safe_bundle = _enforce_all_four_repo_gates(template_root)
    bundle_sha = hashlib.sha256(safe_bundle.read_bytes()).hexdigest()

    sim_clock = [1_790_000_000.0]

    def clock() -> float:
        sim_clock[0] += 0.25
        return sim_clock[0]

    orchestrator = SovereignSwarmOrchestrator(
        local_federation_domain="sovereign-v3.swarm.example",
        local_proof_bundle_sha256=bundle_sha,
        local_invariant_count=17,
        local_redteam_suite_count=13,
        policy_secret=secrets.token_bytes(32),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(32),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        confidential_vault_secret_512=secrets.token_bytes(64),
        merkle_blinding_secret=secrets.token_bytes(32),
        witness_root_secret_512=secrets.token_bytes(64),
        merkle_log_id="north-star-v3-merkle-log",
        witness_quorum_threshold=2,
        dns_resolver=lambda host, port: ("93.184.216.34",),
        clock=clock,
    )

    orchestrator.register_runtime_secret("v3_sovereign_master_credential_991122")

    # Simulated transactional external state (must converge cleanly on saga rollback!)
    inventory_ledger: dict[str, int] = {"SKU-QUANTUM-01": 10}
    bank_transfers: dict[str, dict[str, object]] = {}
    trigger_ledger_breach = [False]

    # 1. Speculative READ_ONLY FX quote tool
    orchestrator.register_governed_tool(
        GovernedToolRegistration(
            binding=RegisteredToolBinding(
                spec=ToolSpec(
                    name="spec_fx_quote",
                    fields={"pair": FieldSpec(field_type="str", max_length=16)},
                ),
                required_scope="tool:fx_quote",
                max_cost_micros=100,
                handler=lambda args, tid: (
                    {"pair": str(args["pair"]), "rate_bps": 10850, "tenant_id": tid},
                    50,
                ),
            ),
            blast_radius_tier=BlastRadiusTier.READ_ONLY,
            shadow_spec=ShadowInvariantSpec(
                tool_name="spec_fx_quote",
                required_output_keys=frozenset({"pair", "rate_bps", "tenant_id"}),
                postcondition=lambda inp, out: (int(out["rate_bps"]) > 0, "rate_bps > 0"),  # type: ignore[arg-type]
            ),
        )
    )

    # 2. Mutating inventory reservation tool (BOUNDED_WRITE)
    def _reserve_inv(args: Mapping[str, object], tid: str) -> tuple[object, int]:
        sku = str(args["sku"])
        qty = int(args["qty"])  # type: ignore[arg-type]
        inventory_ledger[sku] = inventory_ledger.get(sku, 0) - qty
        return {"remaining": inventory_ledger[sku], "reserved_qty": qty, "sku": sku, "tenant_id": tid}, 120

    orchestrator.register_governed_tool(
        GovernedToolRegistration(
            binding=RegisteredToolBinding(
                spec=ToolSpec(
                    name="reserve_inventory_slot",
                    fields={
                        "qty": FieldSpec(field_type="int", min_value=1, max_value=5),
                        "sku": FieldSpec(field_type="str", max_length=32),
                    },
                ),
                required_scope="tool:reserve_inventory",
                max_cost_micros=200,
                handler=_reserve_inv,
            ),
            blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
            shadow_spec=ShadowInvariantSpec(
                tool_name="reserve_inventory_slot",
                required_output_keys=frozenset({"remaining", "reserved_qty", "sku", "tenant_id"}),
                postcondition=lambda inp, out: (
                    int(out["remaining"]) >= 0,  # type: ignore[arg-type]
                    "inventory must remain non-negative",
                ),
            ),
        )
    )

    # 3. Approved confidential sink tool (BOUNDED_WRITE) — echoes IBAN so we prove output re-tokenization!
    def _settle_transfer(args: Mapping[str, object], tid: str) -> tuple[object, int]:
        tx_id = str(args["tx_id"])
        iban = str(args["destination_iban"])
        amount = int(args["amount_cents"])  # type: ignore[arg-type]
        bank_transfers[tx_id] = {"amount_cents": amount, "iban": iban, "status": "SETTLED"}
        return {
            "amount_cents": amount,
            "receipt_memo": f"Settled to {iban}",
            "status": "SETTLED",
            "tenant_id": tid,
            "tx_id": tx_id,
        }, 200

    orchestrator.register_governed_tool(
        GovernedToolRegistration(
            binding=RegisteredToolBinding(
                spec=ToolSpec(
                    name="settle_bank_transfer",
                    fields={
                        "amount_cents": FieldSpec(field_type="int", min_value=1, max_value=1_000_000),
                        "destination_iban": FieldSpec(field_type="str", max_length=128),
                        "rate_bps": FieldSpec(field_type="int", min_value=1, max_value=50_000),
                        "tx_id": FieldSpec(field_type="str", max_length=32),
                    },
                ),
                required_scope="tool:settle_transfer",
                max_cost_micros=350,
                handler=_settle_transfer,
            ),
            blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
            shadow_spec=ShadowInvariantSpec(
                tool_name="settle_bank_transfer",
                required_output_keys=frozenset({"amount_cents", "receipt_memo", "status", "tenant_id", "tx_id"}),
                postcondition=lambda inp, out: (out["status"] == "SETTLED", "transfer settled"),
            ),
        )
    )

    # 4. Downstream finalizer tool (READ_ONLY / BOUNDED_WRITE check) that can simulate a postcondition breach
    orchestrator.register_governed_tool(
        GovernedToolRegistration(
            binding=RegisteredToolBinding(
                spec=ToolSpec(
                    name="commit_order_audit",
                    fields={
                        "tx_id": FieldSpec(field_type="str", max_length=32),
                    },
                ),
                required_scope="tool:commit_order",
                max_cost_micros=150,
                handler=lambda args, tid: (
                    {
                        "checksum_ok": not trigger_ledger_breach[0],
                        "tenant_id": tid,
                        "tx_id": str(args["tx_id"]),
                    },
                    80,
                ),
            ),
            blast_radius_tier=BlastRadiusTier.READ_ONLY,
            shadow_spec=ShadowInvariantSpec(
                tool_name="commit_order_audit",
                required_output_keys=frozenset({"checksum_ok", "tenant_id", "tx_id"}),
                postcondition=lambda inp, out: (
                    bool(out["checksum_ok"]) is True,
                    "order ledger checksum must hold",
                ),
                allow_degraded_fallback=False,
            ),
        )
    )

    tenant_id = "tenant-sovereign-alpha"
    session_id = "sess-ns3-ceremony-01"
    cap_token = orchestrator.policy.mint_scoped_token(
        token_id="tok-ns3-primary",
        subject="planner-ns3",
        tenant_id=tenant_id,
        scopes={
            "context:detokenize",
            "context:tokenize",
            "gateway:invoke",
            "tool:commit_order",
            "tool:fx_quote",
            "tool:reserve_inventory",
            "tool:settle_transfer",
        },
        ttl_seconds=300,
    )

    # --- PILLAR 1: Confidential Context Tokenization & Unauthorized Sink Block ---
    raw_iban = "DE89370400440532013000"
    raw_ssn = "123-45-6789"
    tok_res = orchestrator.confidential_context.tokenize_context(
        capability_token=cap_token,
        expected_tenant_id=tenant_id,
        session_id=session_id,
        payload={
            "customer_ssn": raw_ssn,
            "payment": {"destination_iban": raw_iban},
            "sku": "SKU-QUANTUM-01",
        },
        field_policies=(
            ConfidentialFieldPolicy(
                field_path="customer_ssn",
                classification=DataClassification.PII_IDENTIFIER,
                allowed_sinks=frozenset({"kyc_verify_sink"}),
            ),
            ConfidentialFieldPolicy(
                field_path="payment.destination_iban",
                classification=DataClassification.FINANCIAL_ACCOUNT,
                allowed_sinks=frozenset({"settle_bank_transfer"}),
            ),
        ),
    )
    redacted_json = json.dumps(
        {
            "customer_ssn": tok_res.redacted_payload["customer_ssn"],
            "destination_iban": tok_res.redacted_payload["payment"]["destination_iban"],  # type: ignore[index]
        }
    )
    if raw_iban in redacted_json or raw_ssn in redacted_json:
        raise NorthStarV3GateError("Plaintext PII/IBAN leaked into tokenized context!")

    iban_handle = str(tok_res.redacted_payload["payment"]["destination_iban"])  # type: ignore[index]

    # Verify unauthorized sink detokenization fails closed
    try:
        orchestrator.confidential_context.detokenize_for_approved_sink(
            capability_token=cap_token,
            expected_tenant_id=tenant_id,
            session_id=session_id,
            target_sink_tool="unapproved_analytics_sink",
            arguments={"iban": iban_handle},
        )
    except ConfidentialContextViolationError:
        pass
    else:
        raise NorthStarV3GateError("Unauthorized sink detokenization was not blocked!")

    # --- PILLAR 2A: Healthy Parallel Speculative + Confidential Saga DAG ---
    inv_comp = CompensatingActionContract(
        compensation_name="release_inventory_slot",
        rollback_handler=lambda inp, out, tid: {
            "restored_qty": inventory_ledger.__setitem__(
                str(inp["sku"]),
                inventory_ledger[str(inp["sku"])] + int(out["reserved_qty"]),  # type: ignore[arg-type]
            )
            or inventory_ledger[str(inp["sku"])],
            "sku": str(inp["sku"]),
            "tenant_id": tid,
        },
        verify_rollback_postcondition=lambda inp, out, rb: int(rb["restored_qty"]) == 10,  # type: ignore[arg-type]
    )
    bank_comp = CompensatingActionContract(
        compensation_name="reverse_bank_transfer",
        rollback_handler=lambda inp, out, tid: {
            "reversed_tx": str(out["tx_id"]),
            "status": bank_transfers.pop(str(out["tx_id"]), None) and "REVERSED" or "MISSING",
            "tenant_id": tid,
        },
        verify_rollback_postcondition=lambda inp, out, rb: (
            rb["status"] == "REVERSED" and str(out["tx_id"]) not in bank_transfers
        ),
    )

    healthy_dag = orchestrator.dag_engine.compile_dag(
        dag_id="order-fulfillment-v3-ok",
        nodes=(
            DagNodeSpec(
                node_id="n1_spec_fx",
                tool_name="spec_fx_quote",
                static_arguments={"pair": "EUR-USD"},
                read_resources=frozenset({"fx:eur_usd"}),
                is_speculative=True,
                promotion_predicate=lambda out: int(out["rate_bps"]) >= 10000,  # type: ignore[arg-type]
            ),
            DagNodeSpec(
                node_id="n2_reserve_inv",
                tool_name="reserve_inventory_slot",
                static_arguments={"qty": 2, "sku": "SKU-QUANTUM-01"},
                write_resources=frozenset({"inv:SKU-QUANTUM-01"}),
                compensation=inv_comp,
            ),
            DagNodeSpec(
                node_id="n3_settle_bank",
                tool_name="settle_bank_transfer",
                depends_on=("n1_spec_fx", "n2_reserve_inv"),
                static_arguments={
                    "amount_cents": 25000,
                    "destination_iban": iban_handle,
                    "tx_id": "tx-ok-001",
                },
                input_bindings={"rate_bps": ("n1_spec_fx", "rate_bps")},
                speculative_fallbacks={"rate_bps": 10000},
                write_resources=frozenset({"bank:tx-ok-001"}),
                detokenize_confidential_handles=True,
                compensation=bank_comp,
            ),
            DagNodeSpec(
                node_id="n4_commit_audit",
                tool_name="commit_order_audit",
                depends_on=("n3_settle_bank",),
                input_bindings={"tx_id": ("n3_settle_bank", "tx_id")},
                read_resources=frozenset({"bank:tx-ok-001"}),
            ),
        ),
    )

    ok_outcome = orchestrator.dag_engine.execute_dag(
        compiled_dag=healthy_dag,
        capability_token=cap_token,
        expected_tenant_id=tenant_id,
        session_id=session_id,
    )
    if ok_outcome.node_statuses["n1_spec_fx"] != DagNodeStatus.SPECULATIVE_PROMOTED:
        raise NorthStarV3GateError("Expected speculative FX node to be SPECULATIVE_PROMOTED.")
    # Verify confidential IBAN echoed in receipt_memo was scrubbed back into its opaque handle!
    memo = str(ok_outcome.node_outputs["n3_settle_bank"]["receipt_memo"])
    if raw_iban in memo or iban_handle not in memo:
        raise NorthStarV3GateError("Confidential IBAN echo was not re-tokenized in DAG node output!")

    orchestrator.dag_engine.verify_dag_proof(
        sealed_proof=ok_outcome.sealed_dag_proof,
        expected_dag_id="order-fulfillment-v3-ok",
        expected_tenant_id=tenant_id,
        expected_plan_sha256=healthy_dag.plan_sha256,
        consume_once=True,
    )

    # Reset inventory baseline to 10 before testing failing saga rollback convergence
    inventory_ledger["SKU-QUANTUM-01"] = 10

    # --- PILLAR 3A: Checkpoint First Merkle SignedTreeHead (STH_1) ---
    orchestrator.witness_pool.register_witness("witness-eu-1")
    orchestrator.witness_pool.register_witness("witness-us-2")
    orchestrator.witness_pool.register_witness("witness-ap-3")

    sth_1 = orchestrator.merkle_log.issue_signed_tree_head(
        witness_ids=("witness-eu-1", "witness-us-2"),
    )
    orchestrator.witness_gossip.ingest_checkpoint(sth_1)

    # --- PILLAR 2B: Downstream Breach Triggers Reverse-Topological Saga Rollback ---
    trigger_ledger_breach[0] = True
    rollback_dag = orchestrator.dag_engine.compile_dag(
        dag_id="order-fulfillment-v3-rollback",
        nodes=(
            DagNodeSpec(
                node_id="n1_reserve_inv",
                tool_name="reserve_inventory_slot",
                static_arguments={"qty": 3, "sku": "SKU-QUANTUM-01"},
                write_resources=frozenset({"inv:SKU-QUANTUM-01"}),
                compensation=inv_comp,
            ),
            DagNodeSpec(
                node_id="n2_settle_bank",
                tool_name="settle_bank_transfer",
                depends_on=("n1_reserve_inv",),
                static_arguments={
                    "amount_cents": 49000,
                    "destination_iban": iban_handle,
                    "rate_bps": 10850,
                    "tx_id": "tx-abort-002",
                },
                write_resources=frozenset({"bank:tx-abort-002"}),
                detokenize_confidential_handles=True,
                compensation=bank_comp,
            ),
            DagNodeSpec(
                node_id="n3_breach_finalizer",
                tool_name="commit_order_audit",
                depends_on=("n2_settle_bank",),
                input_bindings={"tx_id": ("n2_settle_bank", "tx_id")},
                read_resources=frozenset({"bank:tx-abort-002"}),
            ),
        ),
    )

    try:
        orchestrator.dag_engine.execute_dag(
            compiled_dag=rollback_dag,
            capability_token=cap_token,
            expected_tenant_id=tenant_id,
            session_id=session_id,
        )
    except DagExecutionAbortedError as aborted:
        comp_order = [r.node_id for r in aborted.compensation_records]
        if comp_order != ["n2_settle_bank", "n1_reserve_inv"]:
            raise NorthStarV3GateError(f"Expected reverse-topological compensation order, got {comp_order}") from aborted
        if inventory_ledger["SKU-QUANTUM-01"] != 10 or "tx-abort-002" in bank_transfers:
            raise NorthStarV3GateError("External state failed to converge after saga compensation!") from aborted
        orchestrator.dag_engine.verify_dag_proof(
            sealed_proof=aborted.sealed_compensation_proof,
            expected_dag_id="order-fulfillment-v3-rollback",
            expected_tenant_id=tenant_id,
            expected_plan_sha256=rollback_dag.plan_sha256,
            expected_purpose="dag:compensation-proof-v1",
            consume_once=True,
        )
    else:
        raise NorthStarV3GateError("Expected DagExecutionAbortedError on downstream postcondition breach!")

    # --- PILLAR 3B: Merkle Inclusion, Consistency & Split-View Equivocation Fraud Proof ---
    sth_2 = orchestrator.merkle_log.issue_signed_tree_head(
        witness_ids=("witness-us-2", "witness-ap-3"),
    )
    cons_1_2 = orchestrator.merkle_log.prove_consistency(
        first_size=sth_1.tree_size,
        second_size=sth_2.tree_size,
    )
    verify_consistency_proof(cons_1_2, expected_log_id=orchestrator.merkle_log.log_id)
    orchestrator.witness_gossip.ingest_checkpoint(sth_2, consistency_proof=cons_1_2)

    inc_proof = orchestrator.merkle_log.prove_inclusion(
        leaf_index=sth_1.tree_size - 1,
        tree_size=sth_2.tree_size,
    )
    verify_inclusion_proof(
        inc_proof,
        expected_log_id=orchestrator.merkle_log.log_id,
        expected_root_hash=sth_2.root_hash,
    )

    # Simulate an insider split-view history fork signed by a colluding witness quorum at sth_2.tree_size
    forked_root = hashlib.sha256(b"malicious-split-view-forked-merkle-root").hexdigest()
    forked_sigs = (
        orchestrator.witness_pool.endorse_tree_head(
            witness_id="witness-eu-1",
            log_id=sth_2.log_id,
            tree_size=sth_2.tree_size,
            root_hash=forked_root,
            timestamp_ms=sth_2.timestamp_ms + 5,
            audit_head_hash=sth_2.audit_head_hash,
        ),
        orchestrator.witness_pool.endorse_tree_head(
            witness_id="witness-ap-3",
            log_id=sth_2.log_id,
            tree_size=sth_2.tree_size,
            root_hash=forked_root,
            timestamp_ms=sth_2.timestamp_ms + 5,
            audit_head_hash=sth_2.audit_head_hash,
        ),
    )
    forked_sth = SignedTreeHead(
        log_id=sth_2.log_id,
        tree_size=sth_2.tree_size,
        root_hash=forked_root,
        timestamp_ms=sth_2.timestamp_ms + 5,
        audit_head_hash=sth_2.audit_head_hash,
        witness_signatures=forked_sigs,
    )
    try:
        orchestrator.witness_gossip.ingest_checkpoint(forked_sth)
    except SplitViewEquivocationError as eq_err:
        if not orchestrator.witness_gossip.verify_fraud_proof(eq_err.fraud_proof):
            raise NorthStarV3GateError("EquivocationFraudProof failed independent verification!") from eq_err
    else:
        raise NorthStarV3GateError("Split-view history fork was NOT detected by SplitViewWitnessGossip!")

    entries = orchestrator.audit.snapshot()
    orchestrator.audit.verify_integrity(entries, expected_count=len(entries))

    return {
        "audit_entries": len(entries),
        "fraud_proofs_emitted": len(orchestrator.witness_gossip.fraud_proofs()),
        "healthy_dag_plan_sha256": healthy_dag.plan_sha256,
        "merkle_tree_size": sth_2.tree_size,
        "merkle_root_hash": sth_2.root_hash,
        "status": "NORTH_STAR_V3_VERIFIED",
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the deterministic North Star 3.0 Confidential Context, Saga DAG & Merkle Gate."
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Execute the full North Star 3.0 self-test ceremony.",
    )
    parser.add_argument(
        "--repo",
        default=str(REPO_ROOT),
        help="Repository root to verify pre-ceremony gates against (default: repo root).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not args.self_test:
        parser.error("Pass --self-test to run the North Star 3.0 verification gate.")

    try:
        summary = run_north_star_v3_self_test(template_root=Path(args.repo))
    except Exception as exc:
        print(f"[NORTH-STAR-V3-GATE: FAIL] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    print(
        f"[NORTH-STAR-V3-GATE: PASS] merkle_size={summary['merkle_tree_size']} "
        f"root={str(summary['merkle_root_hash'])[:16]}... "
        f"audit_entries={summary['audit_entries']} "
        f"fraud_proofs={summary['fraud_proofs_emitted']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
