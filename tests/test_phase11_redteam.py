"""Phase 11 Adversarial Red-Team Exploit Reproduction Suite.

Locks down all 15 vulnerabilities uncovered by the parallel Adversarial Red-Team
Breaker and Independent Invariant Verifier across:
1. `SovereignMcpJsonRpcAdapter` & `SovereignHttpWebhookGuard` (`mcp_http_adapter.py`)
2. `DurableAppendOnlyAuditSink` & cold-start forensic receipt coverage
   (`durable_sink.py`, `audit_chain.py`, `forensic_replay.py`, `sovereign_swarm_orchestrator.py`)
3. `pep517_backend.py`, `vsk_cli.py`, and `supply_chain_gate.py`
   (`.github/CODEOWNERS` & `pyproject.toml` supply-chain/packaging bypasses)
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import tempfile
import unittest

from scripts.pep517_backend import Pep517BuildError, build_sdist, build_wheel
from scripts.supply_chain_gate import scan_supply_chain
from scripts.vsk_cli import VskCliError, main as vsk_main, run_verify_repo
from src.runtime.mcp_http_adapter import (
    JSONRPC_INTERNAL_ERROR,
    JSONRPC_INVALID_PARAMS,
    MCP_ERR_AUTH_OR_POLICY,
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
from src.telemetry.audit_chain import AuditEntry, AuditTamperError, GENESIS_PREV_HASH, TamperEvidentAuditLog, _compute_entry_hash
from src.telemetry.durable_sink import DurableAppendOnlyAuditSink, DurableAuditSinkError


def _new_orchestrator(
    clock_ref: list[float],
    *,
    policy_secret: bytes | None = None,
    keyring_secret: bytes | None = None,
    audit_secret: bytes | None = None,
) -> SovereignSwarmOrchestrator:
    return SovereignSwarmOrchestrator(
        local_federation_domain="redteam.swarm.example",
        local_proof_bundle_sha256="b" * 64,
        local_invariant_count=16,
        local_redteam_suite_count=12,
        policy_secret=policy_secret or secrets.token_bytes(32),
        keyring_secret_512=keyring_secret or secrets.token_bytes(64),
        audit_secret=audit_secret or secrets.token_bytes(32),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        dns_resolver=lambda host, port: ("93.184.216.34",),
        clock=lambda: clock_ref[0],
        min_human_review_dwell_seconds=2.0,
    )


class RedTeamMcpHttpGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.clock_ref = [1_780_500_000.0]
        self.orch = _new_orchestrator(self.clock_ref)
        self.orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="echo_metric",
                        fields={"tag": FieldSpec(field_type="str", required=True, max_length=32)},
                    ),
                    required_scope="metrics:read",
                    max_cost_micros=500,
                    handler=lambda args, tid: ({"tag": args["tag"], "tenant_id": tid}, 100),
                ),
                blast_radius_tier=BlastRadiusTier.HIGH_BLAST_RADIUS,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="echo_metric",
                    required_output_keys=frozenset({"tag", "tenant_id"}),
                ),
            )
        )
        self.orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="fast_ping_tool",
                        fields={"v": FieldSpec(field_type="int", required=True, min_value=1, max_value=10)},
                    ),
                    required_scope="metrics:read",
                    max_cost_micros=200,
                    handler=lambda args, tid: ({"ok": True, "v": args["v"], "tenant_id": tid}, 50),
                ),
                blast_radius_tier=BlastRadiusTier.READ_ONLY,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="fast_ping_tool",
                    required_output_keys=frozenset({"ok", "v", "tenant_id"}),
                ),
            )
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_exploit_future_skew_webhook_replay_unicode_digits_leading_zeros_and_nan_clock_blocked(self) -> None:
        wh_secret = secrets.token_bytes(32)
        adapter = SovereignMcpJsonRpcAdapter(orchestrator=self.orch)
        guard = SovereignHttpWebhookGuard(
            mcp_adapter=adapter,
            webhook_signing_secret=wh_secret,
            max_timestamp_skew_seconds=300,
            clock=lambda: self.clock_ref[0],
        )
        tok = self.orch.policy.mint_scoped_token(
            token_id="jti-rt-future",
            tenant_id="tenant-rt",
            subject="rt-caller",
            scopes={"gateway:invoke", "metrics:read"},
            ttl_seconds=900,
        )
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")

        # 1. Exploit Probe: Sign webhook at T0 + 300 (future skew boundary), deliver at T0 (200),
        #    advance clock to T0 + 302 (still within ts ± 300!), and replay identical request -> MUST return 401!
        future_ts = int(self.clock_ref[0]) + 300
        nonce = "future_skew_replay_nonce_0001"
        sig = guard.compute_webhook_signature(
            signing_secret=wh_secret,
            timestamp_sec=future_ts,
            nonce=nonce,
            tenant_id="tenant-rt",
            body_bytes=body,
        )
        headers = {
            "Authorization": f"Bearer {tok}",
            "Content-Length": str(len(body)),
            "Content-Type": "application/json",
            "X-Swarm-Nonce": nonce,
            "X-Swarm-Signature": sig,
            "X-Swarm-Tenant": "tenant-rt",
            "X-Swarm-Timestamp": str(future_ts),
        }
        first = guard.handle_http_request(method="POST", headers=headers, body_bytes=body)
        self.assertEqual(first.status_code, 200)

        self.clock_ref[0] += 302.0
        second = guard.handle_http_request(method="POST", headers=headers, body_bytes=body)
        self.assertEqual(second.status_code, 401)

        # 2. Exploit Probe: Unicode superscript digit "\u00b2" in Content-Length and X-Swarm-Timestamp
        #    and leading-zero "00..." timestamp malleability must return 400/401 (never uncaught ValueError!)
        bad_cl = guard.handle_http_request(
            method="POST",
            headers={**headers, "Content-Length": "\u00b2"},
            body_bytes=body,
        )
        self.assertEqual(bad_cl.status_code, 400)

        bad_ts = guard.handle_http_request(
            method="POST",
            headers={**headers, "X-Swarm-Timestamp": "\u00b2", "X-Swarm-Nonce": "unicode_ts_nonce_0002"},
            body_bytes=body,
        )
        self.assertEqual(bad_ts.status_code, 401)

        leading_zero_headers = {
            **headers,
            "X-Swarm-Nonce": "leading_zero_nonce_0003",
            "X-Swarm-Timestamp": "00" + str(int(self.clock_ref[0])),
        }
        self.assertEqual(
            guard.handle_http_request(method="POST", headers=leading_zero_headers, body_bytes=body).status_code,
            401,
        )

    def test_exploit_cross_tenant_webhook_nonce_cache_exhaustion_blocked_before_allocation(self) -> None:
        wh_secret = secrets.token_bytes(32)
        adapter = SovereignMcpJsonRpcAdapter(orchestrator=self.orch)
        guard = SovereignHttpWebhookGuard(
            mcp_adapter=adapter,
            webhook_signing_secret=wh_secret,
            max_timestamp_skew_seconds=300,
            clock=lambda: self.clock_ref[0],
        )
        attacker_tok = self.orch.policy.mint_scoped_token(
            token_id="jti-rt-attacker",
            tenant_id="tenant-attacker",
            subject="attacker-1",
            scopes={"gateway:invoke"},
            ttl_seconds=300,
        )
        victim_tok = self.orch.policy.mint_scoped_token(
            token_id="jti-rt-victim",
            tenant_id="tenant-victim",
            subject="victim-1",
            scopes={"gateway:invoke"},
            ttl_seconds=300,
        )
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")
        ts = int(self.clock_ref[0])

        # Attacker holding webhook_signing_secret + only tenant-attacker token tries to flood 260 spoofed tenants
        for idx in range(260):
            spoof_tid = f"spoof-tenant-{idx}"
            nonce = f"spoof_nonce_{idx:012d}"
            sig = guard.compute_webhook_signature(
                signing_secret=wh_secret,
                timestamp_sec=ts,
                nonce=nonce,
                tenant_id=spoof_tid,
                body_bytes=body,
            )
            r = guard.handle_http_request(
                method="POST",
                headers={
                    "Authorization": f"Bearer {attacker_tok}",
                    "Content-Type": "application/json",
                    "X-Swarm-Nonce": nonce,
                    "X-Swarm-Signature": sig,
                    "X-Swarm-Tenant": spoof_tid,
                    "X-Swarm-Timestamp": str(ts),
                },
                body_bytes=body,
            )
            self.assertEqual(r.status_code, 401)

        # Legitimate tenant-victim is NOT starved out of MAX_TRACKED_TENANTS!
        v_nonce = "victim_legit_nonce_0001"
        v_sig = guard.compute_webhook_signature(
            signing_secret=wh_secret,
            timestamp_sec=ts,
            nonce=v_nonce,
            tenant_id="tenant-victim",
            body_bytes=body,
        )
        v_resp = guard.handle_http_request(
            method="POST",
            headers={
                "Authorization": f"Bearer {victim_tok}",
                "Content-Type": "application/json",
                "X-Swarm-Nonce": v_nonce,
                "X-Swarm-Signature": v_sig,
                "X-Swarm-Tenant": "tenant-victim",
                "X-Swarm-Timestamp": str(ts),
            },
            body_bytes=body,
        )
        self.assertEqual(v_resp.status_code, 200)

    def test_exploit_durable_sink_overflow_never_crashes_transport_or_returns_unpersisted_success(self) -> None:
        tiny_sink = DurableAppendOnlyAuditSink(
            ledger_path=self.tmp_path / "tiny_overflow.jsonl",
            max_ledger_bytes=1024,
        )
        adapter = SovereignMcpJsonRpcAdapter(orchestrator=self.orch, durable_sink=tiny_sink)
        tok = self.orch.policy.mint_scoped_token(
            token_id="jti-rt-overflow",
            tenant_id="tenant-rt",
            subject="rt-caller",
            scopes={"gateway:invoke", "metrics:read"},
            ttl_seconds=300,
        )
        # Pre-fill audit log beyond 1024 bytes so sync_from_audit_log raises DurableAuditSinkError
        for idx in range(12):
            self.orch.audit.append(
                tenant_id="tenant-rt",
                actor="filler",
                action="FILL_AUDIT",
                details={"i": idx, "blob": "z" * 90},
            )

        resp_bytes = adapter.handle_jsonrpc_bytes(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": "must-fail-closed",
                    "method": "tools/call",
                    "params": {"name": "fast_ping_tool", "arguments": {"v": 3}},
                }
            ),
            transport_bearer_token=tok,
            transport_tenant_id="tenant-rt",
        )
        parsed = json.loads(resp_bytes.decode("utf-8"))
        self.assertIn("error", parsed)
        self.assertNotIn("result", parsed)
        self.assertEqual(parsed["error"]["code"], JSONRPC_INTERNAL_ERROR)

    def test_exploit_whitespace_padded_session_id_and_partial_transport_header_smuggling_blocked(self) -> None:
        adapter = SovereignMcpJsonRpcAdapter(orchestrator=self.orch)
        guard = SovereignHttpWebhookGuard(mcp_adapter=adapter, clock=lambda: self.clock_ref[0])
        tok = self.orch.policy.mint_scoped_token(
            token_id="jti-rt-pad",
            tenant_id="tenant-rt",
            subject="rt-caller",
            scopes={"gateway:invoke", "metrics:read"},
            ttl_seconds=300,
        )

        # 1. Whitespace-padded _meta.session_id rejected (cannot split BoundedAgentLoop session buckets)
        padded = json.loads(
            adapter.handle_jsonrpc_bytes(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "pad-1",
                        "method": "tools/call",
                        "params": {
                            "_meta": {"session_id": " sess-1 "},
                            "arguments": {"v": 1},
                            "name": "fast_ping_tool",
                        },
                    }
                ),
                transport_bearer_token=tok,
                transport_tenant_id="tenant-rt",
            ).decode("utf-8")
        )
        self.assertEqual(padded["error"]["code"], JSONRPC_INVALID_PARAMS)

        # 2. Asymmetric HTTP transport headers (Bearer without X-Swarm-Tenant or vice versa) rejected with 401
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": "asym-1",
                "method": "tools/list",
                "params": {"_meta": {"capability_token": tok, "tenant_id": "tenant-rt"}},
            }
        ).encode("utf-8")
        only_bearer = guard.handle_http_request(
            method="POST",
            headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
            body_bytes=body,
        )
        self.assertEqual(only_bearer.status_code, 401)
        only_tenant = guard.handle_http_request(
            method="POST",
            headers={"X-Swarm-Tenant": "tenant-rt", "Content-Type": "application/json"},
            body_bytes=body,
        )
        self.assertEqual(only_tenant.status_code, 401)


class RedTeamDurableAuditAndForensicsTests(unittest.TestCase):
    def test_exploit_midrun_disk_truncation_corruption_or_unlink_detected_on_sync(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            key = secrets.token_bytes(32)

            # 1. Mid-run external truncation/corruption
            f_trunc = tmp_path / "trunc.jsonl"
            log1 = TamperEvidentAuditLog(integrity_key=key)
            sink1 = DurableAppendOnlyAuditSink(ledger_path=f_trunc)
            log1.append(tenant_id="t1", actor="a1", action="INIT", details={"step": 1})
            self.assertEqual(sink1.sync_from_audit_log(log1), 1)

            f_trunc.write_bytes(b"")
            os.chmod(f_trunc, 0o600)
            log1.append(tenant_id="t1", actor="a1", action="NEXT", details={"step": 2})
            with self.assertRaises(DurableAuditSinkError):
                sink1.sync_from_audit_log(log1)

            # 2. Mid-run external unlink
            f_unlink = tmp_path / "unlinked.jsonl"
            log2 = TamperEvidentAuditLog(integrity_key=key)
            sink2 = DurableAppendOnlyAuditSink(ledger_path=f_unlink)
            log2.append(tenant_id="t1", actor="a1", action="INIT", details={"step": 1})
            self.assertEqual(sink2.sync_from_audit_log(log2), 1)
            f_unlink.unlink()
            log2.append(tenant_id="t1", actor="a1", action="NEXT", details={"step": 2})
            with self.assertRaises(DurableAuditSinkError):
                sink2.sync_from_audit_log(log2)

    def test_exploit_deep_bracket_recursion_dos_and_nan_details_json_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            key = secrets.token_bytes(32)

            deep_file = tmp_path / "deep.jsonl"
            deep_file.write_bytes((("[" * 5000) + ("]" * 5000) + "\n").encode("utf-8"))
            os.chmod(deep_file, 0o600)
            sink = DurableAppendOnlyAuditSink(ledger_path=deep_file)
            with self.assertRaises(DurableAuditSinkError):
                sink.recover_into_audit_log(TamperEvidentAuditLog(integrity_key=key))

            # Forged valid-MAC entry with NaN details_json raises AuditTamperError (never raw ValueError)
            bad_details = '{"x":NaN}'
            mac = _compute_entry_hash(
                hmac_key=key,
                seq=1,
                timestamp_ms=1000,
                tenant_id="t1",
                actor="a1",
                action="ACT",
                details_json=bad_details,
                prev_hash=GENESIS_PREV_HASH,
            )
            nan_entry = AuditEntry(
                seq=1,
                timestamp_ms=1000,
                tenant_id="t1",
                actor="a1",
                action="ACT",
                details_json=bad_details,
                prev_hash=GENESIS_PREV_HASH,
                entry_hash=mac,
            )
            with self.assertRaises(AuditTamperError):
                TamperEvidentAuditLog(integrity_key=key).restore_verified_entries((nan_entry,))

    def test_exploit_cold_start_audit_recovery_without_receipts_flagged_by_forensic_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "cold_forensics.jsonl"
            clock_ref = [1_780_600_000.0]
            pol_sec = secrets.token_bytes(32)
            kr_sec = secrets.token_bytes(64)
            aud_sec = secrets.token_bytes(32)

            orch_1 = _new_orchestrator(clock_ref, policy_secret=pol_sec, keyring_secret=kr_sec, audit_secret=aud_sec)
            orch_1.register_governed_tool(
                GovernedToolRegistration(
                    binding=RegisteredToolBinding(
                        spec=ToolSpec(name="read_doc", fields={"id": FieldSpec(field_type="str", required=True, max_length=16)}),
                        required_scope="doc:read",
                        max_cost_micros=300,
                        handler=lambda args, tid: ({"id": args["id"], "tenant_id": tid}, 100),
                    ),
                    blast_radius_tier=BlastRadiusTier.READ_ONLY,
                    shadow_spec=ShadowInvariantSpec(tool_name="read_doc", required_output_keys=frozenset({"id", "tenant_id"})),
                )
            )
            tok = orch_1.policy.mint_scoped_token(
                token_id="jti-rt-forensics",
                tenant_id="tenant-f",
                subject="worker-f",
                scopes={"gateway:invoke", "doc:read"},
                ttl_seconds=120,
            )
            orch_1.execute_governed_tool(
                capability_token=tok,
                expected_tenant_id="tenant-f",
                session_id="sess-f1",
                request_id="req-f1",
                tool_name="read_doc",
                arguments={"id": "doc-1"},
            )
            sink_1 = DurableAppendOnlyAuditSink(ledger_path=ledger)
            sink_1.sync_from_audit_log(orch_1.audit)
            exported_receipts = orch_1.export_gateway_receipts()
            self.assertEqual(len(exported_receipts), 1)

            # Restart orchestrator and recover ONLY audit log without restoring gateway receipts:
            # run_forensic_audit() MUST flag UNATTESTED_EXECUTION_MISSING_RECEIPT (never silently report clean!)
            orch_2 = _new_orchestrator(clock_ref, policy_secret=pol_sec, keyring_secret=kr_sec, audit_secret=aud_sec)
            DurableAppendOnlyAuditSink(ledger_path=ledger).recover_into_audit_log(orch_2.audit)
            report_missing = orch_2.run_forensic_audit()
            self.assertFalse(report_missing.is_clean)
            self.assertIn(
                "UNATTESTED_EXECUTION_MISSING_RECEIPT",
                {a.anomaly_code for a in report_missing.anomalies},
            )

            # Once verified gateway receipts are restored, run_forensic_audit() verifies 100% cleanly!
            self.assertEqual(orch_2.restore_gateway_receipts(exported_receipts), 1)
            report_restored = orch_2.run_forensic_audit()
            self.assertTrue(report_restored.is_clean)
            self.assertEqual(len(report_restored.verified_receipt_seqs), 1)


class RedTeamPackagingVskCliAndGovernanceTests(unittest.TestCase):
    def _make_clean_repo(self, target: Path) -> Path:
        self.assertEqual(vsk_main(["scaffold", "--name", "rt-pkg-demo", "--target", str(target)]), 0)
        (target / ".github" / "CODEOWNERS").write_text("* @mehtama1234\n", encoding="utf-8")
        (target / "pyproject.toml").write_text(
            '[build-system]\nrequires = []\nbuild-backend = "pep517_backend"\nbackend-path = ["scripts"]\n\n'
            '[project]\nname = "rt-pkg-demo"\nversion = "1.0.0"\ndescription = "Clean"\n'
            'requires-python = ">=3.12"\ndependencies = []\n',
            encoding="utf-8",
        )
        return target

    def test_exploit_pyproject_dependency_groups_dynamic_and_shadow_tool_tables_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_clean_repo(Path(tmp) / "p_repo")

            malicious_tomls = [
                '[project]\nname = "x"\nversion = "1.0.0"\ndynamic = ["dependencies"]\n',
                '[project]\nname = "x"\nversion = "1.0.0"\n[dependency-groups]\ndev = ["evil @ https://evil.example/x.whl"]\n',
                '[project]\nname = "x"\nversion = "1.0.0"\n[dependency-groups]\na = [{include-group = "a"}]\n',
                '[project]\nname = "x"\nversion = "1.0.0"\n[tool.poetry.dependencies]\nevil = {git = "https://evil.example/r.git"}\n',
                '[project]\nname = "x"\nversion = "1.0.0"\n[tool.uv.sources]\nevil = {git = "https://evil.example/r.git"}\n',
            ]
            for toml_body in malicious_tomls:
                (repo / "pyproject.toml").write_text(toml_body, encoding="utf-8")
                self.assertGreater(len(scan_supply_chain(repo)), 0)

    def test_exploit_codeowners_missing_catchall_negation_and_root_docs_locations_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_clean_repo(Path(tmp) / "co_repo")

            # Missing '*' catch-all leaves /src/ unowned -> blocked!
            (repo / ".github" / "CODEOWNERS").write_text("/README.md @mehtama1234\n", encoding="utf-8")
            self.assertTrue(any(v.rule == "INVALID_CODEOWNERS" for v in scan_supply_chain(repo)))

            # Negated '!' pattern -> blocked!
            (repo / ".github" / "CODEOWNERS").write_text("* @mehtama1234\n!/src/security/* @mehtama1234\n", encoding="utf-8")
            self.assertTrue(any(v.rule == "INVALID_CODEOWNERS" for v in scan_supply_chain(repo)))

            # Restore valid .github/CODEOWNERS, then plant unowned root CODEOWNERS or docs/CODEOWNERS -> blocked!
            (repo / ".github" / "CODEOWNERS").write_text("* @mehtama1234 # inline comment ok\n", encoding="utf-8")
            self.assertEqual(scan_supply_chain(repo), [])

            (repo / "CODEOWNERS").write_text("/only-readme @mehtama1234\n", encoding="utf-8")
            self.assertTrue(any(v.rule == "INVALID_CODEOWNERS" for v in scan_supply_chain(repo)))
            (repo / "CODEOWNERS").unlink()

            (repo / "docs").mkdir()
            (repo / "docs" / "CODEOWNERS").write_text("/docs/*\n", encoding="utf-8")
            self.assertTrue(any(v.rule == "INVALID_CODEOWNERS" for v in scan_supply_chain(repo)))

    def test_exploit_pep517_header_injection_dotdot_version_pycache_backdoor_ast_backdoor_and_symlink_bundle_blocked(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # 1. RFC 822 METADATA newline header injection in dependencies blocked
            r1 = self._make_clean_repo(tmp_path / "r1")
            (r1 / "pyproject.toml").write_text(
                '[project]\nname = "rt-pkg"\nversion = "1.0.0"\n'
                'dependencies = ["legit==1.0.0\\nObsoletes-Dist: verifiable-swarm-kit"]\n',
                encoding="utf-8",
            )
            with self.assertRaises(Pep517BuildError):
                build_wheel(tmp_path / "w1", repo_root=r1)

            # 2. '..' version traversal blocked
            r2 = self._make_clean_repo(tmp_path / "r2")
            (r2 / "pyproject.toml").write_text(
                '[project]\nname = "rt-pkg"\nversion = "1.0.0.."\ndependencies = []\n',
                encoding="utf-8",
            )
            with self.assertRaises(Pep517BuildError):
                build_wheel(tmp_path / "w2", repo_root=r2)

            # 3. Rogue non-.pyc backdoor inside src/__pycache__ blocked
            r3 = self._make_clean_repo(tmp_path / "r3")
            pycache_dir = r3 / "src" / "__pycache__"
            pycache_dir.mkdir(parents=True, exist_ok=True)
            (pycache_dir / "shadow.txt").write_text("hidden payload", encoding="utf-8")
            with self.assertRaises(Pep517BuildError):
                build_wheel(tmp_path / "w3", repo_root=r3)

            # 4. AST policy backdoor in src/ blocked before wheel/sdist build
            r4 = self._make_clean_repo(tmp_path / "r4")
            bad_mod = "import " + "random\n"
            (r4 / "src" / "rng_bad.py").write_text(bad_mod, encoding="utf-8")
            with self.assertRaises(Pep517BuildError):
                build_wheel(tmp_path / "w4", repo_root=r4)
            with self.assertRaises(Pep517BuildError):
                build_sdist(tmp_path / "s4", repo_root=r4)

            # 5. Symlinked PROOF_BUNDLE.json blocked by run_verify_repo
            r5 = self._make_clean_repo(tmp_path / "r5")
            real_pb = tmp_path / "outside_pb.json"
            real_pb.write_bytes((r5 / "PROOF_BUNDLE.json").read_bytes())
            (r5 / "PROOF_BUNDLE.json").unlink()
            (r5 / "PROOF_BUNDLE.json").symlink_to(real_pb)
            with self.assertRaises(VskCliError):
                run_verify_repo(r5)


if __name__ == "__main__":
    unittest.main()
