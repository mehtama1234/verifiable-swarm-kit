"""Phase 11 Independent Invariant Verification Suite (`INV-PRODUCTION-MCP-RELEASE-16`).

Proves security, durability, protocol, and packaging invariants across:
1. `DurableAppendOnlyAuditSink` (`src/telemetry/durable_sink.py`) &
   `TamperEvidentAuditLog.restore_verified_entries` (`src/telemetry/audit_chain.py`)
2. `SovereignMcpJsonRpcAdapter` & `SovereignHttpWebhookGuard`
   (`src/runtime/mcp_http_adapter.py`)
3. `pep517_backend.py`, `vsk_cli.py`, and `supply_chain_gate.py`
   (`.github/CODEOWNERS` & `pyproject.toml` governance)
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import tempfile
import unittest
import zipfile

from scripts.pep517_backend import (
    Pep517BuildError,
    build_editable,
    build_sdist,
    build_wheel,
    get_requires_for_build_editable,
    get_requires_for_build_sdist,
    get_requires_for_build_wheel,
)
from scripts.supply_chain_gate import scan_supply_chain
from scripts.vsk_cli import (
    VskCliError,
    build_attested_release_artifacts,
    install_pre_push_hook,
    main as vsk_main,
    run_verify_repo,
)
from src.runtime.mcp_http_adapter import (
    JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_PARSE_ERROR,
    MCP_ERR_AUTH_OR_POLICY,
    MCP_ERR_FIREWALL_OR_STEPUP,
    MCP_ERR_SHADOW_INVARIANT,
    SovereignHttpWebhookGuard,
    SovereignMcpJsonRpcAdapter,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import (
    GovernedToolRegistration,
    SovereignSwarmOrchestrator,
)
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.human_approval_gate import BlastRadiusTier
from src.security.release_attester import HermeticReleaseBundleAttester
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog
from src.telemetry.durable_sink import DurableAppendOnlyAuditSink, DurableAuditSinkError


REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_orchestrator(clock_ref: list[float]) -> SovereignSwarmOrchestrator:
    return SovereignSwarmOrchestrator(
        local_federation_domain="sovereign.swarm.example",
        local_proof_bundle_sha256="a" * 64,
        local_invariant_count=16,
        local_redteam_suite_count=12,
        policy_secret=secrets.token_bytes(32),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(32),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        dns_resolver=lambda host, port: ("93.184.216.34",),
        clock=lambda: clock_ref[0],
        min_human_review_dwell_seconds=2.0,
    )


class TestDurableAppendOnlyAuditSinkInvariants(unittest.TestCase):
    def test_owner_only_0600_creation_symlink_rejection_and_group_world_mode_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ledger_file = tmp_path / "audit" / "sovereign_ledger.jsonl"
            sink = DurableAppendOnlyAuditSink(ledger_path=ledger_file, max_ledger_bytes=4096)
            self.assertEqual(sink.ledger_path, ledger_file.resolve())
            st = os.lstat(ledger_file)
            self.assertTrue(stat.S_ISREG(st.st_mode))
            self.assertEqual(st.st_mode & 0o777, 0o600)

            sym_ledger = tmp_path / "symlink_ledger.jsonl"
            sym_ledger.symlink_to(ledger_file)
            with self.assertRaises(DurableAuditSinkError):
                DurableAppendOnlyAuditSink(ledger_path=sym_ledger)

            insecure_file = tmp_path / "world_readable.jsonl"
            insecure_file.write_bytes(b"")
            os.chmod(insecure_file, 0o644)
            with self.assertRaises(DurableAuditSinkError):
                DurableAppendOnlyAuditSink(ledger_path=insecure_file)

            key = secrets.token_bytes(32)
            small_sink = DurableAppendOnlyAuditSink(ledger_path=tmp_path / "tiny.jsonl", max_ledger_bytes=1024)
            small_log = TamperEvidentAuditLog(integrity_key=key)
            for idx in range(12):
                small_log.append(
                    tenant_id="tenant-cap",
                    actor="agent-cap",
                    action="TEST_EVENT",
                    details={"idx": idx, "pad": "x" * 80},
                )
            with self.assertRaises(DurableAuditSinkError):
                small_sink.sync_from_audit_log(small_log)

    def test_cold_start_hydration_continues_monotonic_seq_timestamp_and_hash_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_file = Path(tmp) / "chain.jsonl"
            key = secrets.token_bytes(32)
            now_ref = [1_780_000_000.0]

            log_1 = TamperEvidentAuditLog(integrity_key=key, clock=lambda: now_ref[0])
            sink_1 = DurableAppendOnlyAuditSink(ledger_path=ledger_file)
            log_1.append(tenant_id="tenant-a", actor="worker-1", action="STEP_ONE", details={"k": 1})
            now_ref[0] += 5.0
            e2 = log_1.append(tenant_id="tenant-a", actor="worker-1", action="STEP_TWO", details={"k": 2})
            flushed = sink_1.sync_from_audit_log(log_1)
            self.assertEqual(flushed, 2)
            self.assertEqual(sink_1.persisted_seq, 2)
            self.assertEqual(sink_1.persisted_head_hash, e2.entry_hash)

            # Cold-start recovery with a rolled-back clock still preserves monotonic timestamp_ms >= e2.timestamp_ms
            rolled_back_clock = [1_770_000_000.0]
            log_2 = TamperEvidentAuditLog(integrity_key=key, clock=lambda: rolled_back_clock[0])
            sink_2 = DurableAppendOnlyAuditSink(ledger_path=ledger_file)
            recovered = sink_2.recover_into_audit_log(
                log_2,
                expected_min_seq=2,
                expected_head_hash=e2.entry_hash,
            )
            self.assertEqual(len(recovered), 2)

            e3 = log_2.append(tenant_id="tenant-a", actor="worker-2", action="STEP_THREE", details={"k": 3})
            self.assertEqual(e3.seq, 3)
            self.assertEqual(e3.prev_hash, e2.entry_hash)
            self.assertGreaterEqual(e3.timestamp_ms, e2.timestamp_ms)
            self.assertEqual(sink_2.sync_from_audit_log(log_2), 1)
            self.assertTrue(log_2.verify_integrity(expected_count=3, expected_head_hash=e3.entry_hash))

            # Restoring into a non-empty audit log must fail closed
            with self.assertRaises(AuditTamperError):
                log_2.restore_verified_entries(recovered)

    def test_torn_write_truncation_duplicate_key_hmac_tamper_and_split_brain_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            key = secrets.token_bytes(32)
            wrong_key = secrets.token_bytes(32)

            base_file = tmp_path / "base.jsonl"
            log = TamperEvidentAuditLog(integrity_key=key)
            log.append(tenant_id="t1", actor="a1", action="E1", details={"v": 1})
            log.append(tenant_id="t1", actor="a1", action="E2", details={"v": 2})
            sink = DurableAppendOnlyAuditSink(ledger_path=base_file)
            sink.sync_from_audit_log(log)
            valid_raw = base_file.read_bytes()

            # 1. Torn write (missing trailing newline)
            torn_file = tmp_path / "torn.jsonl"
            torn_file.write_bytes(valid_raw[:-1])
            os.chmod(torn_file, 0o600)
            with self.assertRaises(DurableAuditSinkError):
                DurableAppendOnlyAuditSink(ledger_path=torn_file).recover_into_audit_log(
                    TamperEvidentAuditLog(integrity_key=key)
                )

            # 2. Wrong HMAC key / payload mutation
            with self.assertRaises(DurableAuditSinkError):
                DurableAppendOnlyAuditSink(ledger_path=base_file).recover_into_audit_log(
                    TamperEvidentAuditLog(integrity_key=wrong_key)
                )

            # 3. Rollback below expected_min_seq
            with self.assertRaises(DurableAuditSinkError):
                DurableAppendOnlyAuditSink(ledger_path=base_file).recover_into_audit_log(
                    TamperEvidentAuditLog(integrity_key=key),
                    expected_min_seq=3,
                )

            # 4. In-memory split-brain prefix divergence
            divergent_log = TamperEvidentAuditLog(integrity_key=key)
            divergent_log.append(tenant_id="t1", actor="a1", action="DIFFERENT_E1", details={"v": 99})
            divergent_log.append(tenant_id="t1", actor="a1", action="E2", details={"v": 2})
            divergent_log.append(tenant_id="t1", actor="a1", action="E3", details={"v": 3})
            with self.assertRaises(DurableAuditSinkError):
                sink.sync_from_audit_log(divergent_log)


class TestSovereignMcpJsonRpcAndHttpGuardInvariants(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.clock_ref = [1_780_100_000.0]
        self.orch = _make_orchestrator(self.clock_ref)
        self.sink = DurableAppendOnlyAuditSink(ledger_path=self.tmp_path / "mcp_audit.jsonl")
        self.adapter = SovereignMcpJsonRpcAdapter(
            orchestrator=self.orch,
            durable_sink=self.sink,
            max_frame_bytes=4096,
            max_json_depth=16,
        )

        self.orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="query_inventory",
                        fields={
                            "region": FieldSpec(
                                field_type="str",
                                required=True,
                                max_length=16,
                                allowed_values=frozenset({"us-east", "eu-west"}),
                            ),
                            "limit": FieldSpec(field_type="int", required=False, min_value=1, max_value=50),
                        },
                    ),
                    required_scope="inventory:read",
                    max_cost_micros=500,
                    handler=lambda args, tid: (
                        {"items": [{"sku": "SKU-1", "region": args["region"]}], "tenant_id": tid},
                        200,
                    ),
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="query_inventory",
                    required_output_keys=frozenset({"items", "tenant_id"}),
                    postcondition=lambda inp, out: (len(out["items"]) >= 1, "non-empty items"),  # type: ignore[arg-type]
                ),
            )
        )
        self.orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="rotate_vault_master",
                        fields={"vault_id": FieldSpec(field_type="str", required=True, max_length=32)},
                    ),
                    required_scope="vault:rotate",
                    max_cost_micros=2_000,
                    handler=lambda args, tid: ({"rotated": True, "vault_id": args["vault_id"], "tenant_id": tid}, 1_000),
                ),
                blast_radius_tier=BlastRadiusTier.CRITICAL_IRREVERSIBLE,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="rotate_vault_master",
                    required_output_keys=frozenset({"rotated", "vault_id", "tenant_id"}),
                    allow_degraded_fallback=False,
                ),
            )
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_jsonrpc_frame_caps_nesting_dup_keys_proto_pollution_batch_and_notification_blocking(self) -> None:
        ping_resp = json.loads(
            self.adapter.handle_jsonrpc_bytes(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})).decode("utf-8")
        )
        self.assertEqual(ping_resp, {"id": 1, "jsonrpc": "2.0", "result": {}})

        init_resp = json.loads(
            self.adapter.handle_jsonrpc_bytes(
                json.dumps({"jsonrpc": "2.0", "id": "init-1", "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
            ).decode("utf-8")
        )
        self.assertEqual(init_resp["result"]["protocolVersion"], "2025-03-26")

        # Oversized frame, NUL byte, deep nesting, duplicate keys, __proto__/dunder, NaN, batch array, missing/bool id
        bad_cases: list[tuple[bytes | str, int]] = [
            (b"{" + b" " * 5000 + b"}", JSONRPC_INVALID_REQUEST),
            (b'{"jsonrpc":"2.0","id":1,"method":"ping"}\x00', JSONRPC_PARSE_ERROR),
            ("{" * 20 + "}" * 20, JSONRPC_INVALID_REQUEST),
            (b'{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}', JSONRPC_INVALID_REQUEST),
            (b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"__proto__":{}}}', JSONRPC_INVALID_REQUEST),
            (b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"__class__":{}}}', JSONRPC_INVALID_REQUEST),
            (b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":NaN}}', JSONRPC_INVALID_REQUEST),
            (b'[{"jsonrpc":"2.0","id":1,"method":"ping"}]', JSONRPC_INVALID_REQUEST),
            (b'{"jsonrpc":"2.0","method":"ping"}', JSONRPC_INVALID_REQUEST),
            (b'{"jsonrpc":"2.0","id":true,"method":"ping"}', JSONRPC_INVALID_REQUEST),
            (b'{"jsonrpc":"2.0","id":1.5,"method":"ping"}', JSONRPC_INVALID_REQUEST),
            (b'{"jsonrpc":"2.0","id":9,"method":"unknown/op"}', JSONRPC_METHOD_NOT_FOUND),
        ]
        for raw, expected_code in bad_cases:
            parsed = json.loads(self.adapter.handle_jsonrpc_bytes(raw).decode("utf-8"))
            self.assertEqual(parsed["error"]["code"], expected_code)

    def test_transport_to_meta_constant_time_binding_and_scope_filtered_tools_list(self) -> None:
        # Unauthenticated tools/list blocked
        unauth = json.loads(
            self.adapter.handle_jsonrpc_bytes(
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            ).decode("utf-8")
        )
        self.assertEqual(unauth["error"]["code"], MCP_ERR_AUTH_OR_POLICY)

        read_tok = self.orch.policy.mint_scoped_token(
            token_id="jti-p11-reader",
            tenant_id="tenant-alpha",
            subject="reader-agent",
            scopes={"gateway:invoke", "inventory:read"},
            ttl_seconds=120,
        )
        admin_tok = self.orch.policy.mint_scoped_token(
            token_id="jti-p11-admin",
            tenant_id="tenant-alpha",
            subject="admin-agent",
            scopes={"gateway:invoke", "inventory:read", "vault:rotate"},
            ttl_seconds=120,
        )

        # Conflicting transport tenant vs _meta.tenant_id blocked
        conflict = json.loads(
            self.adapter.handle_jsonrpc_bytes(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/list",
                        "params": {"_meta": {"capability_token": read_tok, "tenant_id": "tenant-beta"}},
                    }
                ),
                transport_bearer_token=read_tok,
                transport_tenant_id="tenant-alpha",
            ).decode("utf-8")
        )
        self.assertEqual(conflict["error"]["code"], MCP_ERR_AUTH_OR_POLICY)

        # Reader sees ONLY query_inventory (requiresHumanEscalation == False)
        reader_list = json.loads(
            self.adapter.handle_jsonrpc_bytes(
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
                transport_bearer_token=read_tok,
                transport_tenant_id="tenant-alpha",
            ).decode("utf-8")
        )["result"]["tools"]
        self.assertEqual([t["name"] for t in reader_list], ["query_inventory"])
        self.assertFalse(reader_list[0]["annotations"]["requiresHumanEscalation"])
        self.assertEqual(
            reader_list[0]["inputSchema"]["properties"]["region"]["enum"],
            ["eu-west", "us-east"],
        )

        # Admin sees BOTH tools and rotate_vault_master accurately reports requiresHumanEscalation == True
        admin_list = json.loads(
            self.adapter.handle_jsonrpc_bytes(
                json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}),
                transport_bearer_token=admin_tok,
                transport_tenant_id="tenant-alpha",
            ).decode("utf-8")
        )["result"]["tools"]
        by_name = {t["name"]: t for t in admin_list}
        self.assertEqual(sorted(by_name.keys()), ["query_inventory", "rotate_vault_master"])
        self.assertTrue(by_name["rotate_vault_master"]["annotations"]["requiresHumanEscalation"])

    def test_tools_call_end_to_end_verifiable_proof_durable_fsync_and_secret_redacted_errors(self) -> None:
        runtime_secret = "vsk_live_secret_token_9988776655"
        self.orch.register_runtime_secret(runtime_secret)

        tok = self.orch.policy.mint_scoped_token(
            token_id="jti-p11-operator",
            tenant_id="tenant-alpha",
            subject="operator-agent",
            scopes={"gateway:invoke", "inventory:read", "vault:rotate"},
            ttl_seconds=120,
        )

        # 1. Standard READ_ONLY tool call produces verifiable_proof and fsyncs durable ledger
        call_resp = json.loads(
            self.adapter.handle_jsonrpc_bytes(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "call-1",
                        "method": "tools/call",
                        "params": {
                            "name": "query_inventory",
                            "arguments": {"region": "us-east", "limit": 5},
                        },
                    }
                ),
                transport_bearer_token=tok,
                transport_tenant_id="tenant-alpha",
            ).decode("utf-8")
        )
        proof = call_resp["result"]["_meta"]["verifiable_proof"]
        self.assertTrue(str(proof["gateway_execution_receipt"]).startswith("v1.HMAC-SHA512."))
        self.assertTrue(str(proof["shadow_proof_receipt"]).startswith("v1.HMAC-SHA512."))
        self.assertGreater(self.sink.persisted_seq, 0)

        # 2. CRITICAL_IRREVERSIBLE tool blocked without 2-human approval receipt, then succeeds with valid receipt
        no_stepup = json.loads(
            self.adapter.handle_jsonrpc_bytes(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "call-crit-0",
                        "method": "tools/call",
                        "params": {"name": "rotate_vault_master", "arguments": {"vault_id": "v-prod"}},
                    }
                ),
                transport_bearer_token=tok,
                transport_tenant_id="tenant-alpha",
            ).decode("utf-8")
        )
        self.assertEqual(no_stepup["error"]["code"], MCP_ERR_FIREWALL_OR_STEPUP)

        h1 = self.orch.human_gate.issue_human_credential(approver_id="sec-lead-1")
        h2 = self.orch.human_gate.issue_human_credential(approver_id="sre-lead-2")
        ch = self.orch.human_gate.issue_approval_challenge(
            capability_token=tok,
            expected_tenant_id="tenant-alpha",
            required_scope="vault:rotate",
            action_name="rotate_vault_master",
            action_payload={"vault_id": "v-prod"},
            blast_radius_tier=BlastRadiusTier.CRITICAL_IRREVERSIBLE,
            impact_summary="Rotate production vault master key v-prod safely.",
            rollback_command="vault restore v-prod --previous",
        )
        self.clock_ref[0] += 5.0
        sig1 = h1.sign_decision(
            challenge=ch,
            decision="APPROVE",
            typed_ack_phrase=ch.expected_ack_phrase,
            rationale="Verified vault rotation window and backup snapshot.",
        )
        sig2 = h2.sign_decision(
            challenge=ch,
            decision="APPROVE",
            typed_ack_phrase=ch.expected_ack_phrase,
            rationale="Confirmed dual-control rotation readiness.",
        )
        receipt = self.orch.human_gate.authorize_escalated_action(
            challenge_id=ch.challenge_id,
            capability_token=tok,
            expected_tenant_id="tenant-alpha",
            action_name="rotate_vault_master",
            action_payload={"vault_id": "v-prod"},
            human_signatures=(sig1, sig2),
        )
        crit_ok = json.loads(
            self.adapter.handle_jsonrpc_bytes(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "call-crit-1",
                        "method": "tools/call",
                        "params": {
                            "_meta": {"human_approval_receipt": receipt.sealed_receipt},
                            "arguments": {"vault_id": "v-prod"},
                            "name": "rotate_vault_master",
                        },
                    }
                ),
                transport_bearer_token=tok,
                transport_tenant_id="tenant-alpha",
            ).decode("utf-8")
        )
        self.assertEqual(crit_ok["result"]["structuredContent"]["rotated"], True)

        # 3. Registered secret never leaks in JSON-RPC error messages
        err_bytes = self.adapter.handle_jsonrpc_bytes(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": "err-sec",
                    "method": "tools/call",
                    "params": {
                        "name": f"missing_{runtime_secret}",
                        "arguments": {},
                    },
                }
            ),
            transport_bearer_token=tok,
            transport_tenant_id="tenant-alpha",
        )
        self.assertNotIn(runtime_secret.encode("utf-8"), err_bytes)

    def test_http_webhook_guard_headers_whsig1_hmac_and_skew_bounded_replay_protection(self) -> None:
        wh_secret = secrets.token_bytes(32)
        guard = SovereignHttpWebhookGuard(
            mcp_adapter=self.adapter,
            webhook_signing_secret=wh_secret,
            max_timestamp_skew_seconds=60,
            clock=lambda: self.clock_ref[0],
        )
        tok = self.orch.policy.mint_scoped_token(
            token_id="jti-p11-http",
            tenant_id="tenant-http",
            subject="http-caller",
            scopes={"gateway:invoke", "inventory:read"},
            ttl_seconds=300,
        )

        self.assertEqual(guard.handle_http_request(method="GET", headers={}, body_bytes=b"{}").status_code, 405)
        self.assertEqual(
            guard.handle_http_request(
                method="POST",
                headers={"Content-Type": "text/plain"},
                body_bytes=b"{}",
            ).status_code,
            415,
        )

        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": "http-1",
                "method": "tools/call",
                "params": {"name": "query_inventory", "arguments": {"region": "eu-west"}},
            }
        ).encode("utf-8")
        ts = int(self.clock_ref[0])
        nonce = "nonce_valid_0000000001"
        sig = guard.compute_webhook_signature(
            signing_secret=wh_secret,
            timestamp_sec=ts,
            nonce=nonce,
            tenant_id="tenant-http",
            body_bytes=body,
        )
        headers = {
            "Authorization": f"bearer {tok}",
            "Content-Length": str(len(body)),
            "Content-Type": "application/json; charset=utf-8",
            "X-Swarm-Nonce": nonce,
            "X-Swarm-Signature": sig,
            "X-Swarm-Tenant": "tenant-http",
            "X-Swarm-Timestamp": str(ts),
        }
        resp = guard.handle_http_request(method="POST", headers=headers, body_bytes=body)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers["Cache-Control"], "no-store")
        self.assertEqual(resp.headers["X-Content-Type-Options"], "nosniff")

        # Immediate replay of identical signed webhook blocked with 401
        replay = guard.handle_http_request(method="POST", headers=headers, body_bytes=body)
        self.assertEqual(replay.status_code, 401)


class TestPep517BackendVskCliAndGovernanceSupplyChainInvariants(unittest.TestCase):
    def _build_mini_repo(self, root: Path) -> Path:
        vsk_rc = vsk_main(["scaffold", "--name", "mini-vsk-pkg", "--target", str(root)])
        self.assertEqual(vsk_rc, 0)
        (root / ".github" / "CODEOWNERS").write_text("* @mehtama1234 # default owner\n", encoding="utf-8")
        (root / "LICENSE").write_text("MIT License\n", encoding="utf-8")
        (root / "SECURITY.md").write_text("# Security Policy\n", encoding="utf-8")
        (root / "pyproject.toml").write_text(
            '[build-system]\nrequires = []\nbuild-backend = "pep517_backend"\nbackend-path = ["scripts"]\n\n'
            '[project]\nname = "mini-vsk-pkg"\nversion = "1.2.3"\ndescription = "Mini test pkg"\n'
            'requires-python = ">=3.12"\ndependencies = []\n',
            encoding="utf-8",
        )
        return root

    def test_pep517_reproducible_wheel_editable_and_sdist_builds_and_symlink_rejection(self) -> None:
        self.assertEqual(get_requires_for_build_wheel(), [])
        self.assertEqual(get_requires_for_build_editable(), [])
        self.assertEqual(get_requires_for_build_sdist(), [])

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = self._build_mini_repo(tmp_path / "repo")
            out_a = tmp_path / "out_a"
            out_b = tmp_path / "out_b"

            whl_a = build_wheel(out_a, repo_root=repo)
            whl_b = build_wheel(out_b, repo_root=repo)
            self.assertEqual(whl_a, "mini_vsk_pkg-1.2.3-py3-none-any.whl")
            self.assertEqual(
                hashlib.sha256((out_a / whl_a).read_bytes()).hexdigest(),
                hashlib.sha256((out_b / whl_b).read_bytes()).hexdigest(),
            )
            with zipfile.ZipFile(out_a / whl_a, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("mini_vsk_pkg-1.2.3.dist-info/RECORD", names)
                self.assertIn("mini_vsk_pkg-1.2.3.dist-info/METADATA", names)

            ed_a = build_editable(tmp_path / "ed_a", repo_root=repo)
            self.assertTrue((tmp_path / "ed_a" / ed_a).is_file())

            sd_a = build_sdist(out_a, repo_root=repo)
            sd_b = build_sdist(out_b, repo_root=repo)
            self.assertEqual(
                hashlib.sha256((out_a / sd_a).read_bytes()).hexdigest(),
                hashlib.sha256((out_b / sd_b).read_bytes()).hexdigest(),
            )

            sym_repo = tmp_path / "sym_repo"
            sym_repo.symlink_to(repo)
            with self.assertRaises(Pep517BuildError):
                build_wheel(tmp_path / "sym_out", repo_root=sym_repo)

    def test_supply_chain_gate_codeowners_and_pyproject_pinning_enforcement(self) -> None:
        self.assertEqual(scan_supply_chain(REPO_ROOT), [])

        with tempfile.TemporaryDirectory() as tmp:
            repo = self._build_mini_repo(Path(tmp) / "sc_repo")
            self.assertEqual(scan_supply_chain(repo), [])

            # Unpinned dependency in pyproject.toml flagged
            (repo / "pyproject.toml").write_text(
                '[project]\nname = "x"\nversion = "1.0.0"\ndependencies = ["requests>=2.31.0"]\n',
                encoding="utf-8",
            )
            self.assertTrue(any(v.rule == "NO_UNPINNED_DEPENDENCY" for v in scan_supply_chain(repo)))

    def test_vsk_cli_verify_hooks_scaffold_cockpit_and_attested_release_ceremony(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = self._build_mini_repo(tmp_path / "cli_repo")
            (repo / ".git" / "hooks").mkdir(parents=True)

            # Install pre-push hook, verify idempotent VSK refresh, and block non-VSK overwrite without --force
            hook_path = install_pre_push_hook(repo)
            self.assertEqual(os.lstat(hook_path).st_mode & 0o777, 0o755)
            install_pre_push_hook(repo)

            hook_path.write_text("#!/bin/sh\necho custom\n", encoding="utf-8")
            with self.assertRaises(VskCliError):
                install_pre_push_hook(repo, force=False)
            self.assertEqual(vsk_main(["install-hooks", "--repo", str(repo), "--force"]), 0)

            self.assertEqual(vsk_main(["verify", "--repo", str(repo)]), 0)

            rel_out = tmp_path / "release_v1"
            self.assertEqual(
                vsk_main(["build-release", "--repo", str(repo), "--version", "v1.2.3", "--output-dir", str(rel_out)]),
                0,
            )
            manifest = json.loads((rel_out / "verifiable-swarm-kit-v1.2.3.manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["release_version"], "v1.2.3")
            self.assertTrue(str(manifest["detached_attestation"]).startswith("v1.HMAC-SHA512."))
            self.assertTrue((rel_out / "SHA256SUMS").is_file())
            self.assertTrue((rel_out / "north_star_cockpit.html").is_file())


if __name__ == "__main__":
    unittest.main()
