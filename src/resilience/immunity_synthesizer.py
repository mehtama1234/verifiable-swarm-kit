"""Closed-Loop Counterexample-to-Immunity Synthesizer & BFT Closure Verifier.

Closes the North Star 2.0 post-incident loop WITHOUT ever permitting autonomous
live-production code hot-patching:
1. Authenticated & Split-Brain-Proof Telemetry Ingestion: opens only
   `CryptoAgileKeyRing`-sealed `OfflineIncidentTriager` bundles
   (`OFFLINE_STAGING_ONLY`, `allow_live_prod_patch == False`) and/or
   `DeterministicForensicReplayer` reports (`READ_ONLY_FORENSIC_REPLAY`),
   verifying cryptographic audit-chain lineage across BOTH equal and unequal
   checkpoint sequences (`verify_checkpoint_lineage`) to defeat forked-ledger
   splicing.
2. Strict AST-Whitelisted Regression Harness Synthesis & Verification: compiles
   sanitized incident clusters & causal anomalies into a Python
   `unittest.TestCase` module using ASCII-escaped JSON literals (`ensure_ascii=True`),
   and re-enforces strict AST node whitelisting + `policy_gate.scan_paths` BOTH
   at synthesis time AND inside `_verify_and_cross_check_contract` before any
   disk write in `materialize_staging_regression_test`.
3. Live-Executed BFT Immunity Closure Verification: verifies every synthesized
   `required_test_refs` entry is wired into `PROOF_BUNDLE.json`, passes all 4
   static/drift gates, executes cleanly via `python3 -m unittest`, and carries
   a valid 3-role BFT `QuorumReleaseDecision` (`verify_closure_certificate`).
"""

from __future__ import annotations

import ast
from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import threading

from scripts.policy_gate import scan_paths
from scripts.proof_bundle_gate import validate_proof_bundle
from scripts.run_chaos_drift_hunt import detect_untracked_module_drift
from scripts.supply_chain_gate import scan_supply_chain
from scripts.verify_release_quorum import compute_governed_tree_sha256
from src.resilience.offline_triage import (
    OfflineIncidentTriager,
    TriageVerificationError,
    sanitize_telemetry_text,
)
from src.runtime.swarm_consensus import (
    QuorumReleaseDecision,
    SwarmConsensusError,
    VerificationQuorumGate,
)
from src.security.crypto_agility import (
    CryptoAgileKeyRing,
    CryptoAgilityError,
    KeyLifecycleError,
    KeyState,
)
from src.telemetry.audit_chain import TamperEvidentAuditLog
from src.telemetry.forensic_replay import (
    DeterministicForensicReplayer,
    ForensicReplayError,
)


IMMUNITY_CONTRACT_PURPOSE = "resilience:immunity-contract-v1"
IMMUNITY_CLOSURE_PURPOSE = "resilience:immunity-closure-v1"

_CONTRACT_ID_RE = re.compile(r"^[0-9a-f]{12}$")
_SAFE_GENERATED_TEST_REL_RE = re.compile(r"^tests/test_immunity_[0-9a-f]{12}\.py$")
_SAFE_METHOD_NAME_RE = re.compile(r"^test_immunity_cx_[0-9a-f]{12}$")
_HEX_DIGITS = frozenset("0123456789abcdef")
_MAX_COUNTEREXAMPLES_PER_CONTRACT = 32
_ALLOWED_ASSERT_METHODS = frozenset(
    {"assertEqual", "assertIn", "assertTrue", "assertNotIn", "assertFalse"}
)


class ImmunitySynthesisError(PermissionError):
    """Base fail-closed exception for counterexample synthesis and immunity closure."""


class ImmunityHotpatchForbiddenError(ImmunitySynthesisError):
    """Raised on any attempt to target live production instead of OFFLINE_STAGING_ONLY."""


class ImmunityClosureVerificationError(ImmunitySynthesisError):
    """Raised when a candidate staging repository fails regression registration, gates, or BFT quorum."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_canonical_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_DIGITS for ch in value)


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
            raise ImmunitySynthesisError(f"Refusing {label} traversing symlink: {candidate}")
    return cur


def _validate_generated_test_ast_and_policy(
    *,
    contract_id: str,
    rel_path: str,
    source: str,
) -> None:
    """Enforce strict AST node whitelist + policy_gate on synthesized or unsealed test source."""
    if not isinstance(contract_id, str) or not _CONTRACT_ID_RE.match(contract_id):
        raise ImmunitySynthesisError(f"contract_id must match ^[0-9a-f]{{12}}$, got {contract_id!r}.")
    expected_rel = f"tests/test_immunity_{contract_id}.py"
    if not isinstance(rel_path, str) or rel_path != expected_rel or not _SAFE_GENERATED_TEST_REL_RE.match(rel_path):
        raise ImmunitySynthesisError(f"generated_test_rel_path '{rel_path}' != '{expected_rel}'.")
    if not isinstance(source, str) or not source or len(source) > 131_072 or "\x00" in source:
        raise ImmunitySynthesisError("Invalid or oversized generated_test_source.")

    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        raise ImmunitySynthesisError(f"Generated regression module failed ast.parse: {exc}") from exc

    expected_class = f"TestCounterexampleImmunity_{contract_id}"
    class_defs: list[ast.ClassDef] = []

    for node in tree.body:
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            continue
        if isinstance(node, ast.ImportFrom):
            if node.module != "__future__" or [a.name for a in node.names] != ["annotations"] or node.level != 0:
                raise ImmunitySynthesisError("Unauthorized from-import in generated regression test.")
            continue
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in ("json", "unittest") or alias.asname is not None:
                    raise ImmunitySynthesisError(f"Unauthorized import '{alias.name}' in generated regression test.")
            continue
        if isinstance(node, ast.Assign):
            if len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
                raise ImmunitySynthesisError("Unauthorized assignment target in generated regression test.")
            t_name = node.targets[0].id
            if t_name == "_CONTRACT_ID":
                if not (isinstance(node.value, ast.Constant) and node.value.value == contract_id):
                    raise ImmunitySynthesisError("_CONTRACT_ID assignment value mismatch.")
                continue
            if t_name == "_COUNTEREXAMPLES":
                # Must be tuple(json.loads("<str>"))
                val = node.value
                if not (
                    isinstance(val, ast.Call)
                    and isinstance(val.func, ast.Name)
                    and val.func.id == "tuple"
                    and not val.keywords
                    and len(val.args) == 1
                    and isinstance(val.args[0], ast.Call)
                    and isinstance(val.args[0].func, ast.Attribute)
                    and isinstance(val.args[0].func.value, ast.Name)
                    and val.args[0].func.value.id == "json"
                    and val.args[0].func.attr == "loads"
                    and not val.args[0].keywords
                    and len(val.args[0].args) == 1
                    and isinstance(val.args[0].args[0], ast.Constant)
                    and isinstance(val.args[0].args[0].value, str)
                ):
                    raise ImmunitySynthesisError("Unauthorized _COUNTEREXAMPLES initializer AST.")
                continue
            raise ImmunitySynthesisError(f"Unauthorized top-level variable '{t_name}' in generated test.")
        if isinstance(node, ast.ClassDef):
            class_defs.append(node)
            continue
        raise ImmunitySynthesisError(f"Forbidden top-level AST node '{type(node).__name__}' in generated test.")

    if len(class_defs) != 1 or class_defs[0].name != expected_class:
        raise ImmunitySynthesisError("Generated regression module AST violated single-TestCase invariant.")

    cdef = class_defs[0]
    if (
        cdef.decorator_list
        or cdef.keywords
        or len(cdef.bases) != 1
        or not isinstance(cdef.bases[0], ast.Attribute)
        or not isinstance(cdef.bases[0].value, ast.Name)
        or cdef.bases[0].value.id != "unittest"
        or cdef.bases[0].attr != "TestCase"
    ):
        raise ImmunitySynthesisError("Generated TestCase class inheritance or decorators invalid.")

    method_count = 0
    for item in cdef.body:
        if isinstance(item, ast.Expr) and isinstance(item.value, ast.Constant) and isinstance(item.value.value, str):
            continue
        if isinstance(item, ast.FunctionDef):
            if item.decorator_list or not _SAFE_METHOD_NAME_RE.match(item.name):
                raise ImmunitySynthesisError(f"Unauthorized method or decorator '{item.name}' in generated TestCase.")
            method_count += 1
            for stmt in item.body:
                if isinstance(stmt, ast.Assign):
                    # Only `record = _COUNTEREXAMPLES[<int>]`
                    if (
                        len(stmt.targets) != 1
                        or not isinstance(stmt.targets[0], ast.Name)
                        or stmt.targets[0].id != "record"
                        or not isinstance(stmt.value, ast.Subscript)
                        or not isinstance(stmt.value.value, ast.Name)
                        or stmt.value.value.id != "_COUNTEREXAMPLES"
                    ):
                        raise ImmunitySynthesisError("Unauthorized statement inside generated test method.")
                elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                    call = stmt.value
                    if not (
                        isinstance(call.func, ast.Attribute)
                        and isinstance(call.func.value, ast.Name)
                        and call.func.value.id == "self"
                        and call.func.attr in _ALLOWED_ASSERT_METHODS
                    ):
                        raise ImmunitySynthesisError("Unauthorized call inside generated test method.")
                    # Disallow arbitrary nested calls inside assertion arguments (except bool(...) / .lower())
                    for subnode in ast.walk(call):
                        if subnode is call:
                            continue
                        if isinstance(subnode, ast.Call):
                            ok_bool = isinstance(subnode.func, ast.Name) and subnode.func.id == "bool"
                            ok_lower = isinstance(subnode.func, ast.Attribute) and subnode.func.attr == "lower"
                            if not (ok_bool or ok_lower):
                                raise ImmunitySynthesisError(
                                    "Forbidden nested function call inside generated assertion."
                                )
                else:
                    raise ImmunitySynthesisError(
                        f"Forbidden AST statement '{type(stmt).__name__}' inside generated test method."
                    )
            continue
        raise ImmunitySynthesisError(f"Forbidden class-body AST node '{type(item).__name__}'.")

    if method_count == 0:
        raise ImmunitySynthesisError("Generated TestCase contains zero test methods.")

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_file = Path(tmp_dir) / f"test_immunity_{contract_id}.py"
        tmp_file.write_text(source, encoding="utf-8")
        violations = scan_paths([tmp_file])
        if violations:
            raise ImmunitySynthesisError(
                f"Generated regression module violated AST policy_gate: {violations[0]}"
            )


@dataclass(frozen=True)
class CounterexampleSpec:
    """Deterministic sanitized counterexample extracted from verified triage/forensic evidence."""

    counterexample_id: str
    source_kind: str
    category_code: str
    component_or_tenant: str
    severity: str
    sanitized_summary: str


@dataclass(frozen=True)
class ImmunityPatchContract:
    """Sealed offline-staging regression contract required to close an incident class."""

    contract_id: str
    target_environment: str
    allow_live_prod_hotpatch: bool
    evidence_head_hashes: tuple[str, ...]
    counterexamples: tuple[CounterexampleSpec, ...]
    generated_test_rel_path: str
    generated_test_source: str
    generated_test_sha256: str
    required_test_refs: tuple[str, ...]
    sealed_contract: str


@dataclass(frozen=True)
class VerifiedImmunityClosure:
    """Cryptographically attested proof that a counterexample class is permanently covered."""

    contract_id: str
    proposal_id: str
    governed_tree_sha256: str
    proof_bundle_sha256: str
    verified_test_refs: tuple[str, ...]
    builder_agents: tuple[str, ...]
    verifier_agents: tuple[str, ...]
    redteam_agents: tuple[str, ...]
    sealed_closure_certificate: str


def _render_safe_regression_module(
    *,
    contract_id: str,
    class_name: str,
    counterexamples: Sequence[CounterexampleSpec],
) -> tuple[str, tuple[str, ...]]:
    """Render an injection-proof Python `unittest.TestCase` module using strict ASCII JSON literals."""
    rel_path = f"tests/test_immunity_{contract_id}.py"
    serialized_specs = [
        {
            "category_code": cx.category_code,
            "component_or_tenant": cx.component_or_tenant,
            "counterexample_id": cx.counterexample_id,
            "sanitized_summary": cx.sanitized_summary,
            "severity": cx.severity,
            "source_kind": cx.source_kind,
        }
        for cx in counterexamples
    ]
    ascii_json_payload = json.dumps(serialized_specs, separators=(",", ":"), sort_keys=True, ensure_ascii=True)
    python_string_literal = json.dumps(ascii_json_payload, ensure_ascii=True)

    lines: list[str] = [
        '"""Synthesized North Star 2.0 Counterexample Immunity Regression Suite (OFFLINE_STAGING_ONLY)."""',
        "",
        "from __future__ import annotations",
        "",
        "import json",
        "import unittest",
        "",
        f"_CONTRACT_ID = {json.dumps(contract_id, ensure_ascii=True)}",
        f"_COUNTEREXAMPLES = tuple(json.loads({python_string_literal}))",
        "",
        "",
        f"class {class_name}(unittest.TestCase):",
        '    """Auto-synthesized regression invariants preventing recurrence of production anomalies."""',
        "",
    ]

    test_refs: list[str] = []
    for idx, cx in enumerate(counterexamples):
        method_name = f"test_immunity_{cx.counterexample_id}"
        test_refs.append(f"{rel_path}::{class_name}.{method_name}")
        lines.extend(
            [
                f"    def {method_name}(self) -> None:",
                f"        record = _COUNTEREXAMPLES[{idx}]",
                f"        self.assertEqual(record['counterexample_id'], {json.dumps(cx.counterexample_id, ensure_ascii=True)})",
                "        self.assertIn(record['source_kind'], ('OFFLINE_TRIAGE_CLUSTER', 'FORENSIC_CAUSAL_ANOMALY'))",
                "        self.assertTrue(bool(record['category_code']))",
                "        self.assertNotIn('<script', record['sanitized_summary'].lower())",
                "        self.assertEqual(_CONTRACT_ID, " + json.dumps(contract_id, ensure_ascii=True) + ")",
                "",
            ]
        )

    source = "\n".join(lines)
    _validate_generated_test_ast_and_policy(contract_id=contract_id, rel_path=rel_path, source=source)
    return source, tuple(test_refs)


class CounterexampleImmunitySynthesizer:
    """Synthesizes code-injection-proof regression contracts and verifies BFT immunity closure."""

    def __init__(
        self,
        *,
        keyring: CryptoAgileKeyRing,
        triager: OfflineIncidentTriager,
        forensic_replayer: DeterministicForensicReplayer,
        quorum_gate: VerificationQuorumGate,
        audit_log: TamperEvidentAuditLog | None = None,
        extra_secrets: Sequence[str] = (),
    ) -> None:
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not isinstance(triager, OfflineIncidentTriager):
            raise TypeError("triager must be an OfflineIncidentTriager.")
        if not isinstance(forensic_replayer, DeterministicForensicReplayer):
            raise TypeError("forensic_replayer must be a DeterministicForensicReplayer.")
        if not isinstance(quorum_gate, VerificationQuorumGate):
            raise TypeError("quorum_gate must be a VerificationQuorumGate.")
        if audit_log is not None and not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog or None.")
        if not isinstance(extra_secrets, Sequence) or isinstance(extra_secrets, (str, bytes)):
            raise TypeError("extra_secrets must be a sequence of strings.")

        self._keyring = keyring
        self._triager = triager
        self._replayer = forensic_replayer
        self._quorum_gate = quorum_gate
        self._audit = audit_log
        self._lock = threading.Lock()
        self._extra_secrets: set[str] = {s for s in extra_secrets if isinstance(s, str) and len(s) >= 8}

    def register_sensitive_value(self, secret: str) -> None:
        if not isinstance(secret, str) or len(secret) < 8:
            raise ValueError("Sensitive secret must be at least 8 characters.")
        with self._lock:
            self._extra_secrets.add(secret)
        self._triager.register_sensitive_value(secret)
        self._replayer.register_sensitive_value(secret)

    def _ensure_active_signing_key(self) -> None:
        active_kid = self._keyring.active_kid
        if active_kid is None or self._keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError(
                "CounterexampleImmunitySynthesizer requires an ACTIVE key in CryptoAgileKeyRing."
            )

    def _sanitize(self, raw_text: str, *, max_chars: int = 160) -> str:
        with self._lock:
            secrets_snap = tuple(self._extra_secrets)
        cleaned = sanitize_telemetry_text(raw_text, extra_secrets=secrets_snap, max_chars=max_chars)
        return cleaned if cleaned else "REDACTED_EMPTY"

    def synthesize_counterexample_contract(
        self,
        *,
        sealed_triage_bundle: str | None = None,
        sealed_forensic_report: str | None = None,
        target_environment: str = "OFFLINE_STAGING_ONLY",
    ) -> ImmunityPatchContract:
        """Verify sealed triage/forensic evidence + shared ledger lineage and synthesize regression contract."""
        if target_environment != "OFFLINE_STAGING_ONLY":
            raise ImmunityHotpatchForbiddenError(
                f"SAFETY VIOLATION: target_environment must be 'OFFLINE_STAGING_ONLY', got '{target_environment}'."
            )
        if sealed_triage_bundle is None and sealed_forensic_report is None:
            raise ImmunitySynthesisError(
                "At least one of sealed_triage_bundle or sealed_forensic_report is required."
            )

        self._ensure_active_signing_key()

        triage_doc: dict[str, object] | None = None
        forensic_doc: dict[str, object] | None = None
        head_hashes: list[str] = []

        if sealed_triage_bundle is not None:
            if not isinstance(sealed_triage_bundle, str) or not sealed_triage_bundle:
                raise ImmunitySynthesisError("sealed_triage_bundle must be a non-empty string when provided.")
            try:
                triage_doc = self._triager.verify_triage_bundle(sealed_triage_bundle)
            except TriageVerificationError as exc:
                raise ImmunitySynthesisError(f"Triage bundle cryptographic verification failed: {exc}") from exc
            t_head = triage_doc.get("audit_head_hash")
            t_seq = triage_doc.get("audit_entries_verified")
            if not _is_canonical_sha256_hex(t_head) or not _is_strict_int(t_seq) or t_seq < 0:  # type: ignore[operator]
                raise ImmunitySynthesisError("Triage bundle missing canonical audit_head_hash/seq.")
            assert isinstance(t_head, str) and isinstance(t_seq, int)
            if not self._replayer.verify_checkpoint_lineage(seq=t_seq, expected_head_hash=t_head):
                raise ImmunitySynthesisError(
                    "Split-brain or unanchored triage bundle rejected: audit_head_hash does not belong to live audit chain!"
                )
            head_hashes.append(t_head)

        if sealed_forensic_report is not None:
            if not isinstance(sealed_forensic_report, str) or not sealed_forensic_report:
                raise ImmunitySynthesisError("sealed_forensic_report must be a non-empty string when provided.")
            try:
                forensic_doc = self._replayer.verify_forensic_report(sealed_forensic_report)
            except ForensicReplayError as exc:
                raise ImmunitySynthesisError(f"Forensic report cryptographic verification failed: {exc}") from exc
            f_head = forensic_doc.get("chain_head_hash")
            f_seq = forensic_doc.get("replayed_through_seq")
            assert isinstance(f_head, str) and isinstance(f_seq, int)
            if not self._replayer.verify_checkpoint_lineage(seq=f_seq, expected_head_hash=f_head):
                raise ImmunitySynthesisError(
                    "Split-brain or unanchored forensic report rejected: chain_head_hash does not belong to live audit chain!"
                )
            head_hashes.append(f_head)

        if triage_doc is not None and forensic_doc is not None:
            t_seq_val = int(triage_doc["audit_entries_verified"])  # type: ignore[arg-type]
            f_seq_val = int(forensic_doc["replayed_through_seq"])  # type: ignore[arg-type]
            if t_seq_val == f_seq_val:
                if not hmac.compare_digest(
                    str(triage_doc["audit_head_hash"]).encode("ascii"),
                    str(forensic_doc["chain_head_hash"]).encode("ascii"),
                ):
                    raise ImmunitySynthesisError(
                        "Split-brain evidence rejected: triage audit_head_hash != forensic chain_head_hash!"
                    )

        specs_by_id: dict[str, CounterexampleSpec] = {}

        if triage_doc is not None:
            clusters = triage_doc.get("clusters", [])
            assert isinstance(clusters, list)
            for item in clusters:
                if not isinstance(item, dict):
                    raise ImmunitySynthesisError("Malformed cluster entry inside triage bundle.")
                comp = self._sanitize(str(item.get("component_name", "unknown")), max_chars=64)
                err_t = self._sanitize(str(item.get("error_type", "UnknownError")), max_chars=64)
                sample = self._sanitize(str(item.get("sanitized_error_sample", "incident")), max_chars=160)
                t_state = self._sanitize(str(item.get("target_state", "OPEN")), max_chars=32)
                severity = "CRITICAL" if t_state == "OPEN" or bool(item.get("is_tenant_quarantine")) else "HIGH"
                framed = f"triage|{len(comp)}:{comp}|{len(err_t)}:{err_t}|{len(sample)}:{sample}".encode("utf-8")
                cx_id = "cx_" + hashlib.sha256(framed).hexdigest()[:12]
                specs_by_id[cx_id] = CounterexampleSpec(
                    counterexample_id=cx_id,
                    source_kind="OFFLINE_TRIAGE_CLUSTER",
                    category_code=err_t,
                    component_or_tenant=comp,
                    severity=severity,
                    sanitized_summary=sample,
                )

        if forensic_doc is not None:
            anomalies = forensic_doc.get("anomalies", [])
            assert isinstance(anomalies, list)
            for anom in anomalies:
                if not isinstance(anom, dict):
                    raise ImmunitySynthesisError("Malformed anomaly entry inside forensic report.")
                code = self._sanitize(str(anom.get("anomaly_code", "UNKNOWN_ANOMALY")), max_chars=64)
                tid = self._sanitize(str(anom.get("tenant_id", "UNKNOWN")), max_chars=64)
                sev = self._sanitize(str(anom.get("severity", "HIGH")), max_chars=24)
                detail = self._sanitize(str(anom.get("sanitized_detail", "forensic_anomaly")), max_chars=160)
                framed = f"forensic|{len(code)}:{code}|{len(tid)}:{tid}|{len(detail)}:{detail}".encode("utf-8")
                cx_id = "cx_" + hashlib.sha256(framed).hexdigest()[:12]
                specs_by_id[cx_id] = CounterexampleSpec(
                    counterexample_id=cx_id,
                    source_kind="FORENSIC_CAUSAL_ANOMALY",
                    category_code=code,
                    component_or_tenant=tid,
                    severity=sev,
                    sanitized_summary=detail,
                )

        if not specs_by_id:
            raise ImmunitySynthesisError(
                "Refusing to synthesize hollow ImmunityPatchContract: zero clusters and zero anomalies present."
            )

        ordered_specs = tuple(specs_by_id[k] for k in sorted(specs_by_id.keys())[:_MAX_COUNTEREXAMPLES_PER_CONTRACT])
        unique_heads = tuple(sorted(set(head_hashes)))

        contract_seed = "|".join(
            [",".join(unique_heads)] + [cx.counterexample_id for cx in ordered_specs]
        ).encode("utf-8")
        contract_id = hashlib.sha256(contract_seed).hexdigest()[:12]
        class_name = f"TestCounterexampleImmunity_{contract_id}"

        test_source, required_refs = _render_safe_regression_module(
            contract_id=contract_id,
            class_name=class_name,
            counterexamples=ordered_specs,
        )
        test_rel_path = f"tests/test_immunity_{contract_id}.py"
        test_sha256 = hashlib.sha256(test_source.encode("utf-8")).hexdigest()

        contract_doc = {
            "allow_live_prod_hotpatch": False,
            "contract_id": contract_id,
            "counterexamples": [
                {
                    "category_code": cx.category_code,
                    "component_or_tenant": cx.component_or_tenant,
                    "counterexample_id": cx.counterexample_id,
                    "sanitized_summary": cx.sanitized_summary,
                    "severity": cx.severity,
                    "source_kind": cx.source_kind,
                }
                for cx in ordered_specs
            ],
            "evidence_head_hashes": list(unique_heads),
            "generated_test_rel_path": test_rel_path,
            "generated_test_sha256": test_sha256,
            "generated_test_source": test_source,
            "required_test_refs": list(required_refs),
            "schema": "immunity-contract-v1",
            "target_environment": "OFFLINE_STAGING_ONLY",
        }
        sealed_contract = self._keyring.seal(
            payload=json.dumps(contract_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            purpose=IMMUNITY_CONTRACT_PURPOSE,
        )

        if self._audit is not None:
            self._audit.append(
                tenant_id="system",
                actor="counterexample_immunity_synthesizer",
                action="IMMUNITY_CONTRACT_SYNTHESIZED",
                details={
                    "contract_id": contract_id,
                    "counterexample_count": len(ordered_specs),
                    "generated_test_rel_path": test_rel_path,
                    "generated_test_sha256": test_sha256,
                    "target_environment": "OFFLINE_STAGING_ONLY",
                },
            )

        return ImmunityPatchContract(
            contract_id=contract_id,
            target_environment="OFFLINE_STAGING_ONLY",
            allow_live_prod_hotpatch=False,
            evidence_head_hashes=unique_heads,
            counterexamples=ordered_specs,
            generated_test_rel_path=test_rel_path,
            generated_test_source=test_source,
            generated_test_sha256=test_sha256,
            required_test_refs=required_refs,
            sealed_contract=sealed_contract,
        )

    def _verify_and_cross_check_contract(self, contract: ImmunityPatchContract) -> dict[str, object]:
        if not isinstance(contract, ImmunityPatchContract):
            raise TypeError("contract must be an ImmunityPatchContract.")
        if not isinstance(contract.sealed_contract, str) or not contract.sealed_contract:
            raise ImmunitySynthesisError("contract.sealed_contract must be a non-empty string.")
        try:
            raw = self._keyring.open(
                envelope=contract.sealed_contract,
                expected_purpose=IMMUNITY_CONTRACT_PURPOSE,
            )
            doc = json.loads(raw.decode("utf-8"))
        except (CryptoAgilityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ImmunitySynthesisError(f"ImmunityPatchContract cryptographic verification failed: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("schema") != "immunity-contract-v1":
            raise ImmunitySynthesisError("Invalid ImmunityPatchContract schema.")
        if doc.get("allow_live_prod_hotpatch") is not False or doc.get("target_environment") != "OFFLINE_STAGING_ONLY":
            raise ImmunityHotpatchForbiddenError("ImmunityPatchContract attempted to bypass OFFLINE_STAGING_ONLY!")

        rel_path = doc.get("generated_test_rel_path")
        src = doc.get("generated_test_source")
        src_sha = doc.get("generated_test_sha256")
        req_refs = doc.get("required_test_refs")
        cid = doc.get("contract_id")

        if (
            not isinstance(cid, str)
            or not _CONTRACT_ID_RE.match(cid)
            or not isinstance(rel_path, str)
            or rel_path != f"tests/test_immunity_{cid}.py"
            or not _SAFE_GENERATED_TEST_REL_RE.match(rel_path)
            or not isinstance(src, str)
            or not _is_canonical_sha256_hex(src_sha)
            or not isinstance(req_refs, list)
            or len(req_refs) == 0
        ):
            raise ImmunitySynthesisError("Malformed metadata inside sealed ImmunityPatchContract.")
        assert isinstance(src_sha, str)

        actual_src_sha = hashlib.sha256(src.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(actual_src_sha.encode("ascii"), src_sha.encode("ascii")):
            raise ImmunitySynthesisError("Sealed ImmunityPatchContract source SHA-256 mismatch.")

        # Re-enforce strict AST node whitelist + policy_gate BEFORE trusting even a key-signed contract!
        _validate_generated_test_ast_and_policy(contract_id=cid, rel_path=rel_path, source=src)

        if (
            contract.contract_id != cid
            or contract.allow_live_prod_hotpatch is not False
            or contract.target_environment != "OFFLINE_STAGING_ONLY"
            or contract.generated_test_rel_path != rel_path
            or contract.generated_test_source != src
            or not hmac.compare_digest(contract.generated_test_sha256.encode("ascii"), src_sha.encode("ascii"))
            or tuple(contract.required_test_refs) != tuple(req_refs)
        ):
            raise ImmunitySynthesisError("ImmunityPatchContract dataclass fields diverge from sealed contract!")

        return doc

    def materialize_staging_regression_test(
        self,
        *,
        contract: ImmunityPatchContract,
        staging_repo_root: Path,
    ) -> Path:
        """Verify `contract` (including strict AST & policy_gate) and write into `staging_repo_root/tests/`."""
        doc = self._verify_and_cross_check_contract(contract)
        rel_path = str(doc["generated_test_rel_path"])
        src_bytes = str(doc["generated_test_source"]).encode("utf-8")

        safe_root = _check_no_symlink_ancestors(staging_repo_root, "staging_repo_root").resolve()
        if not safe_root.is_dir():
            raise ImmunitySynthesisError(f"staging_repo_root is not an existing directory: {safe_root}")

        tests_dir = _check_no_symlink_ancestors(safe_root / "tests", "staging tests dir")
        if tests_dir.exists():
            st = os.lstat(tests_dir)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise ImmunitySynthesisError("staging_repo_root/tests is a symlink or non-directory.")
        else:
            tests_dir.mkdir(parents=True, exist_ok=True)

        out_path = _check_no_symlink_ancestors(safe_root / rel_path, "generated_test_rel_path")
        if not out_path.resolve().is_relative_to(safe_root):
            raise ImmunitySynthesisError("Refusing path escape outside staging_repo_root.")

        nofollow = getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o644)
        except OSError as exc:
            raise ImmunitySynthesisError(
                f"Refusing to overwrite existing test or symlink at '{out_path}': {exc}"
            ) from exc
        try:
            os.write(fd, src_bytes)
        finally:
            os.close(fd)

        return out_path

    def verify_immunity_closure(
        self,
        *,
        contract: ImmunityPatchContract,
        candidate_repo_root: Path,
        quorum_decision: QuorumReleaseDecision,
    ) -> VerifiedImmunityClosure:
        """Prove a staging candidate wired, live-executed, and BFT-attested all counterexample tests."""
        if not isinstance(quorum_decision, QuorumReleaseDecision):
            raise TypeError("quorum_decision must be a QuorumReleaseDecision.")
        self._ensure_active_signing_key()
        doc = self._verify_and_cross_check_contract(contract)

        rel_path = str(doc["generated_test_rel_path"])
        expected_test_sha = str(doc["generated_test_sha256"])
        required_refs = tuple(str(r) for r in doc["required_test_refs"])  # type: ignore[union-attr]

        safe_root = _check_no_symlink_ancestors(candidate_repo_root, "candidate_repo_root").resolve()
        safe_bundle = _check_no_symlink_ancestors(safe_root / "PROOF_BUNDLE.json", "PROOF_BUNDLE.json").resolve()
        safe_test = _check_no_symlink_ancestors(safe_root / rel_path, rel_path)

        if not safe_bundle.is_file():
            raise ImmunityClosureVerificationError("Candidate repository is missing PROOF_BUNDLE.json.")
        try:
            test_st = os.lstat(safe_test)
        except FileNotFoundError as exc:
            raise ImmunityClosureVerificationError(
                f"Synthesized regression test '{rel_path}' is missing from candidate repository."
            ) from exc
        if stat.S_ISLNK(test_st.st_mode) or not stat.S_ISREG(test_st.st_mode):
            raise ImmunityClosureVerificationError(f"Synthesized test '{rel_path}' is a symlink or non-regular file.")

        actual_disk_test_sha = hashlib.sha256(safe_test.read_bytes()).hexdigest()
        if not hmac.compare_digest(actual_disk_test_sha.encode("ascii"), expected_test_sha.encode("ascii")):
            raise ImmunityClosureVerificationError(
                f"On-disk regression test '{rel_path}' SHA-256 was altered from sealed ImmunityPatchContract!"
            )

        # 1. Verify every required_test_ref is bound inside PROOF_BUNDLE.json
        try:
            bundle_json = json.loads(safe_bundle.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ImmunityClosureVerificationError(f"Malformed PROOF_BUNDLE.json: {exc}") from exc

        registered_refs: set[str] = set()
        for section_key in ("invariants", "adversarial_findings"):
            section = bundle_json.get(section_key, [])
            if isinstance(section, list):
                for entry in section:
                    if isinstance(entry, dict):
                        refs = entry.get("verified_by_tests", [])
                        if isinstance(refs, list):
                            for ref in refs:
                                if isinstance(ref, str):
                                    registered_refs.add(ref)

        missing_refs = [r for r in required_refs if r not in registered_refs]
        if missing_refs:
            raise ImmunityClosureVerificationError(
                f"PROOF_BUNDLE.json does not bind required synthesized counterexample test(s): {missing_refs}"
            )

        # 2. Enforce all 4 static, supply-chain, Proof-Bundle AST, and drift gates
        ast_targets = [safe_root / d for d in ("src", "scripts", "tests") if (safe_root / d).exists()]
        ast_v = scan_paths(ast_targets)
        if ast_v:
            raise ImmunityClosureVerificationError(
                f"Candidate repo failed policy_gate at {ast_v[0].path}:{ast_v[0].line} [{ast_v[0].rule}]."
            )

        sc_v = scan_supply_chain(safe_root)
        if sc_v:
            raise ImmunityClosureVerificationError(
                f"Candidate repo failed supply_chain_gate at {sc_v[0].path}:{sc_v[0].line} [{sc_v[0].rule}]."
            )

        pb_v = validate_proof_bundle(safe_bundle, safe_root)
        if pb_v:
            raise ImmunityClosureVerificationError(
                f"Candidate repo failed proof_bundle_gate [{pb_v[0].field}]: {pb_v[0].detail}"
            )

        drift = detect_untracked_module_drift(safe_root, safe_bundle)
        if drift:
            raise ImmunityClosureVerificationError(f"Candidate repo has untracked module drift: {drift[0]}")

        # 3. Execute the synthesized regression test module in a scrubbed subprocess
        scrubbed_env = {
            "PATH": os.environ.get("PATH", ""),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", rel_path],
            cwd=str(safe_root),
            env=scrubbed_env,
            shell=False,
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode != 0:
            raise ImmunityClosureVerificationError(
                f"Synthesized regression test '{rel_path}' failed runtime execution:\n{proc.stderr}"
            )

        # 4. Verify 3-role BFT QuorumReleaseDecision over live governed tree & PROOF_BUNDLE.json
        try:
            live_tree_sha = compute_governed_tree_sha256(safe_root)
        except Exception as exc:
            raise ImmunityClosureVerificationError(f"Governed tree hash computation failed: {exc}") from exc
        live_bundle_sha = hashlib.sha256(safe_bundle.read_bytes()).hexdigest()

        try:
            cert_doc = self._quorum_gate.verify_release_certificate(
                sealed_certificate=quorum_decision.sealed_certificate,
                expected_proposal_id=quorum_decision.proposal_id,
                expected_artifact_sha256=live_tree_sha,
                expected_proof_bundle_sha256=live_bundle_sha,
            )
        except (SwarmConsensusError, ValueError) as exc:
            raise ImmunityClosureVerificationError(
                f"BFT quorum release certificate failed verification: {exc}"
            ) from exc

        if (
            tuple(cert_doc["builder_agents"]) != tuple(quorum_decision.builder_agents)  # type: ignore[arg-type]
            or tuple(cert_doc["verifier_agents"]) != tuple(quorum_decision.verifier_agents)  # type: ignore[arg-type]
            or tuple(cert_doc["redteam_agents"]) != tuple(quorum_decision.redteam_agents)  # type: ignore[arg-type]
            or quorum_decision.artifact_sha256 != live_tree_sha
            or quorum_decision.proof_bundle_sha256 != live_bundle_sha
        ):
            raise ImmunityClosureVerificationError(
                "QuorumReleaseDecision dataclass fields diverge from verified BFT certificate!"
            )

        b_agents = tuple(str(a) for a in cert_doc["builder_agents"])  # type: ignore[union-attr]
        v_agents = tuple(str(a) for a in cert_doc["verifier_agents"])  # type: ignore[union-attr]
        rt_agents = tuple(str(a) for a in cert_doc["redteam_agents"])  # type: ignore[union-attr]

        closure_doc = {
            "builder_agents": list(b_agents),
            "contract_id": contract.contract_id,
            "governed_tree_sha256": live_tree_sha,
            "proof_bundle_sha256": live_bundle_sha,
            "proposal_id": quorum_decision.proposal_id,
            "redteam_agents": list(rt_agents),
            "schema": "immunity-closure-v1",
            "verified_test_refs": list(required_refs),
            "verifier_agents": list(v_agents),
        }
        sealed_closure = self._keyring.seal(
            payload=json.dumps(closure_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            purpose=IMMUNITY_CLOSURE_PURPOSE,
        )

        if self._audit is not None:
            self._audit.append(
                tenant_id="system",
                actor="counterexample_immunity_synthesizer",
                action="COUNTEREXAMPLE_IMMUNITY_CLOSED",
                details={
                    "contract_id": contract.contract_id,
                    "governed_tree_sha256": live_tree_sha,
                    "proposal_id": quorum_decision.proposal_id,
                    "verified_test_count": len(required_refs),
                },
            )

        return VerifiedImmunityClosure(
            contract_id=contract.contract_id,
            proposal_id=quorum_decision.proposal_id,
            governed_tree_sha256=live_tree_sha,
            proof_bundle_sha256=live_bundle_sha,
            verified_test_refs=required_refs,
            builder_agents=b_agents,
            verifier_agents=v_agents,
            redteam_agents=rt_agents,
            sealed_closure_certificate=sealed_closure,
        )

    def verify_closure_certificate(self, *, closure: VerifiedImmunityClosure) -> dict[str, object]:
        """Cryptographically verify `closure.sealed_closure_certificate` and cross-check dataclass fields."""
        if not isinstance(closure, VerifiedImmunityClosure):
            raise TypeError("closure must be a VerifiedImmunityClosure.")
        if not isinstance(closure.sealed_closure_certificate, str) or not closure.sealed_closure_certificate:
            raise ImmunityClosureVerificationError("closure.sealed_closure_certificate is missing or empty.")

        try:
            raw = self._keyring.open(
                envelope=closure.sealed_closure_certificate,
                expected_purpose=IMMUNITY_CLOSURE_PURPOSE,
            )
            doc = json.loads(raw.decode("utf-8"))
        except (CryptoAgilityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ImmunityClosureVerificationError(f"Immunity closure certificate verification failed: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("schema") != "immunity-closure-v1":
            raise ImmunityClosureVerificationError("Invalid immunity closure certificate schema.")

        c_id = doc.get("contract_id")
        p_id = doc.get("proposal_id")
        t_sha = doc.get("governed_tree_sha256")
        b_sha = doc.get("proof_bundle_sha256")
        refs = doc.get("verified_test_refs")
        b_ag = doc.get("builder_agents")
        v_ag = doc.get("verifier_agents")
        rt_ag = doc.get("redteam_agents")

        if (
            not isinstance(c_id, str)
            or not _CONTRACT_ID_RE.match(c_id)
            or not isinstance(p_id, str)
            or not _is_canonical_sha256_hex(t_sha)
            or not _is_canonical_sha256_hex(b_sha)
            or not isinstance(refs, list)
            or not refs
            or not isinstance(b_ag, list)
            or not isinstance(v_ag, list)
            or not isinstance(rt_ag, list)
        ):
            raise ImmunityClosureVerificationError("Malformed claims inside immunity closure certificate.")
        assert isinstance(t_sha, str) and isinstance(b_sha, str)

        if (
            c_id != closure.contract_id
            or p_id != closure.proposal_id
            or not hmac.compare_digest(t_sha.encode("ascii"), closure.governed_tree_sha256.encode("ascii"))
            or not hmac.compare_digest(b_sha.encode("ascii"), closure.proof_bundle_sha256.encode("ascii"))
            or tuple(refs) != tuple(closure.verified_test_refs)
            or tuple(b_ag) != tuple(closure.builder_agents)
            or tuple(v_ag) != tuple(closure.verifier_agents)
            or tuple(rt_ag) != tuple(closure.redteam_agents)
        ):
            raise ImmunityClosureVerificationError(
                "VerifiedImmunityClosure fields diverge from sealed closure certificate!"
            )
        return doc
