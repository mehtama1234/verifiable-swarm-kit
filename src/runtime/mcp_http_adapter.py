"""Zero-Dependency MCP JSON-RPC 2.0 & HTTP Transport Guard Adapter.

Wraps `SovereignSwarmOrchestrator` (Phases 1–10) and optional
`DurableAppendOnlyAuditSink` behind a drop-in Model Context Protocol (`MCP`)
JSON-RPC 2.0 handler and hardened HTTP `POST` envelope guard:
1. Pre-Parse Frame & Structural Hardening: rejects frames `> max_frame_bytes`
   (default `65_536`), NUL bytes, UTF-16 surrogates, O(1) bracket nesting `> 32`,
   duplicate JSON keys, prototype-pollution & dunder keys (`__proto__`,
   `constructor`, `prototype`, `__*__`), non-finite `NaN`/`Infinity`, JSON-RPC
   batch arrays (`[...]`), and unacknowledged notification smuggling.
2. Symmetric Transport-to-Payload Identity Binding: binds out-of-band HTTP
   `Authorization: Bearer <token>` and `X-Swarm-Tenant` headers symmetrically
   and against JSON-RPC `_meta` in constant time.
3. Authenticated Scope-Filtered `tools/list`: refuses unauthenticated tool
   enumeration, exposes accurate `FieldSpec` JSON Schema + `requiresHumanEscalation`,
   and returns only tools authorized on the caller's capability token.
4. Fail-Closed Proven `tools/call` + Durable Audit `fsync`: mediates tool calls
   through all 10 Sovereign phases, flushes `DurableAppendOnlyAuditSink` *before*
   returning any success receipt (failing closed with `-32603` if disk audit
   persistence fails), and redacts registered secrets from all error frames.
5. Monotonic Replay-Protected HTTP Guard (`SovereignHttpWebhookGuard`):
   enforces `POST`-only, `Content-Type: application/json`, strict ASCII
   `Content-Length` & `X-Swarm-Timestamp` (no Unicode digits or leading zeros),
   CRLF-free headers, tenant-authenticated `whsig1` HMAC-SHA256 request signing
   with full `[ts - skew, ts + skew]` anti-replay retention, and `no-store` headers.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import re
import threading
import time
from types import MappingProxyType
from typing import Callable

from src.guards.wallet_shield import (
    CircuitTrippedError,
    KillSwitchTrippedError,
    RateLimitExceededError,
    RunawayLoopError,
)
from src.resilience.canary_drift_sentinel import CanarySentinelError
from src.resilience.containment import ContainmentOpenError
from src.runtime.shadow_verifier import ShadowVerificationError
from src.runtime.sovereign_swarm_orchestrator import (
    GovernedToolRegistration,
    SovereignExecutionOutcome,
    SovereignSwarmOrchestrator,
)
from src.runtime.swarm_consensus import DelegationAttenuationError
from src.security.ai_firewall import FieldSpec, FirewallBlockedError
from src.security.crypto_agility import CryptoAgilityError
from src.security.human_approval_gate import BlastRadiusTier, HumanApprovalError
from src.security.memory_guard import MemoryGuardError
from src.security.policy import AuthorizationError
from src.telemetry.audit_chain import AuditTamperError, CanaryTripwireError
from src.telemetry.durable_sink import DurableAppendOnlyAuditSink, DurableAuditSinkError


SUPPORTED_MCP_PROTOCOL_VERSIONS = frozenset({"2024-11-05", "2025-03-26"})
_FORBIDDEN_JSON_KEYS = frozenset({"__proto__", "constructor", "prototype"})
_SAFE_REQ_ID_STR_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_SAFE_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_CANONICAL_UINT_RE = re.compile(r"^(?:0|[1-9][0-9]{0,15})$")
_HEX_DIGITS = frozenset("0123456789abcdef")

# Deterministic JSON-RPC 2.0 & North Star application error codes
JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603

MCP_ERR_AUTH_OR_POLICY = -32001
MCP_ERR_WALLET_OR_LOOP = -32002
MCP_ERR_FIREWALL_OR_STEPUP = -32003
MCP_ERR_SHADOW_INVARIANT = -32004
MCP_ERR_CONTAINMENT_OPEN = -32005


class McpAdapterError(PermissionError):
    """Fail-closed exception for MCP/HTTP transport framing or signature violations."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _thaw_frozen_tree(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(k): _thaw_frozen_tree(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw_frozen_tree(v) for v in value]
    return value


def _check_json_nesting_depth(raw_text: str, max_depth: int) -> None:
    """O(1)-stack pre-parse bracket depth check preventing json.loads RecursionError DoS."""
    depth = 0
    in_string = False
    escaped = False
    for ch in raw_text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds max_depth ({max_depth}).")
        elif ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                raise ValueError("Unbalanced closing JSON bracket.")


def _strict_json_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, val in pairs:
        if not isinstance(key, str):
            raise ValueError("Non-string JSON object key.")
        if key in _FORBIDDEN_JSON_KEYS or (len(key) >= 4 and key.startswith("__") and key.endswith("__")):
            raise ValueError(f"Prototype-pollution or dunder key '{key}' is forbidden.")
        if key in out:
            raise ValueError(f"Duplicate JSON object key '{key}' is forbidden.")
        out[key] = val
    return out


def _reject_nonfinite_constant(token: str) -> object:
    raise ValueError(f"Non-finite JSON constant '{token}' is forbidden.")


def _field_spec_to_json_schema(fspec: FieldSpec) -> dict[str, object]:
    type_map: dict[str, str] = {
        "str": "string",
        "int": "integer",
        "bool": "boolean",
        "url": "string",
        "rel_path": "string",
    }
    schema: dict[str, object] = {"type": type_map.get(fspec.field_type, "string")}
    if fspec.field_type == "url":
        schema["format"] = "uri"
    if fspec.max_length is not None and fspec.field_type in ("str", "url", "rel_path"):
        schema["maxLength"] = fspec.max_length
    if fspec.min_value is not None:
        schema["minimum"] = fspec.min_value
    if fspec.max_value is not None:
        schema["maximum"] = fspec.max_value
    if fspec.allowed_values is not None:
        schema["enum"] = sorted(fspec.allowed_values)
    return schema


def _registration_to_mcp_tool_descriptor(reg: GovernedToolRegistration) -> dict[str, object]:
    spec = reg.binding.spec
    properties: dict[str, object] = {}
    required: list[str] = []
    for fname in sorted(spec.fields.keys()):
        fspec = spec.fields[fname]
        properties[fname] = _field_spec_to_json_schema(fspec)
        if fspec.required:
            required.append(fname)
    needs_human = reg.blast_radius_tier in (
        BlastRadiusTier.HIGH_BLAST_RADIUS,
        BlastRadiusTier.CRITICAL_IRREVERSIBLE,
    )
    return {
        "annotations": {
            "blastRadiusTier": reg.blast_radius_tier.value,
            "maxCostMicros": reg.binding.max_cost_micros,
            "requiredScope": reg.binding.required_scope,
            "requiresHumanEscalation": needs_human,
        },
        "inputSchema": {
            "additionalProperties": False,
            "properties": properties,
            "required": required,
            "type": "object",
        },
        "name": spec.name,
    }


@dataclass(frozen=True)
class HttpGuardResponse:
    status_code: int
    headers: Mapping[str, str]
    body_bytes: bytes


class SovereignMcpJsonRpcAdapter:
    """Zero-trust MCP JSON-RPC 2.0 adapter mediating `SovereignSwarmOrchestrator`."""

    DEFAULT_MAX_FRAME_BYTES = 65_536
    DEFAULT_MAX_JSON_DEPTH = 32

    def __init__(
        self,
        *,
        orchestrator: SovereignSwarmOrchestrator,
        durable_sink: DurableAppendOnlyAuditSink | None = None,
        server_name: str = "verifiable-swarm-mcp-guard",
        server_version: str = "2.0.0",
        max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
        max_json_depth: int = DEFAULT_MAX_JSON_DEPTH,
    ) -> None:
        if not isinstance(orchestrator, SovereignSwarmOrchestrator):
            raise TypeError("orchestrator must be a SovereignSwarmOrchestrator.")
        if durable_sink is not None and not isinstance(durable_sink, DurableAppendOnlyAuditSink):
            raise TypeError("durable_sink must be a DurableAppendOnlyAuditSink or None.")
        if not isinstance(server_name, str) or not server_name.strip() or len(server_name) > 64:
            raise ValueError("server_name must be 1..64 clean chars.")
        if not isinstance(server_version, str) or not server_version.strip() or len(server_version) > 32:
            raise ValueError("server_version must be 1..32 clean chars.")
        if not _is_strict_int(max_frame_bytes) or max_frame_bytes < 512 or max_frame_bytes > 1_048_576:
            raise ValueError("max_frame_bytes must be between 512 and 1_048_576.")
        if not _is_strict_int(max_json_depth) or max_json_depth < 4 or max_json_depth > 64:
            raise ValueError("max_json_depth must be between 4 and 64.")

        self._orch = orchestrator
        self._sink = durable_sink
        self._server_name = server_name.strip()
        self._server_version = server_version.strip()
        self._max_frame_bytes = max_frame_bytes
        self._max_json_depth = max_json_depth
        self._seq_lock = threading.Lock()
        self._req_counter = 0

    def _next_request_tag(self, rpc_id: int | str) -> str:
        with self._seq_lock:
            self._req_counter += 1
            seq = self._req_counter
        raw_id = str(rpc_id)
        safe_suffix = re.sub(r"[^A-Za-z0-9._:-]", "_", raw_id)[:32]
        return f"mcp-{seq}-{safe_suffix}"

    def _flush_durable_audit(self) -> None:
        if self._sink is not None:
            try:
                self._sink.sync_from_audit_log(self._orch.audit)
            except DurableAuditSinkError:
                raise
            except OSError as exc:
                raise DurableAuditSinkError(f"Durable audit disk I/O error: {exc}") from exc

    def _finalize_error_with_durable_flush(
        self,
        *,
        rpc_id: int | str | None,
        code: int,
        message: str,
    ) -> bytes:
        try:
            self._flush_durable_audit()
        except (DurableAuditSinkError, AuditTamperError):
            return self._encode_jsonrpc_error(
                rpc_id=rpc_id,
                code=JSONRPC_INTERNAL_ERROR,
                message="Durable audit sink persistence failure (failing closed).",
            )
        return self._encode_jsonrpc_error(rpc_id=rpc_id, code=code, message=message)

    def _sanitize_error_message(self, raw_msg: str) -> str:
        cleaned = self._orch.triager.sanitize_text(raw_msg, max_chars=200)
        try:
            self._orch.firewall.scan_outbound_text(cleaned, field_name="mcp_jsonrpc_error")
        except FirewallBlockedError:
            return "[REDACTED_SECURITY_POLICY_VIOLATION]"
        return cleaned

    def _encode_jsonrpc_error(
        self,
        *,
        rpc_id: int | str | None,
        code: int,
        message: str,
    ) -> bytes:
        safe_msg = self._sanitize_error_message(message)
        doc = {
            "error": {
                "code": code,
                "message": safe_msg,
            },
            "id": rpc_id,
            "jsonrpc": "2.0",
        }
        return json.dumps(doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")

    @staticmethod
    def _encode_jsonrpc_result(*, rpc_id: int | str, result: Mapping[str, object]) -> bytes:
        doc = {
            "id": rpc_id,
            "jsonrpc": "2.0",
            "result": dict(result),
        }
        return json.dumps(doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")

    @staticmethod
    def _validate_rpc_id(raw_id: object) -> int | str:
        if isinstance(raw_id, bool) or raw_id is None:
            raise ValueError("JSON-RPC 'id' is required (notifications and boolean IDs are forbidden).")
        if isinstance(raw_id, int):
            if raw_id < -9_007_199_254_740_991 or raw_id > 9_007_199_254_740_991:
                raise ValueError("JSON-RPC integer 'id' exceeds IEEE-754 safe integer bounds.")
            return raw_id
        if isinstance(raw_id, str):
            if not _SAFE_REQ_ID_STR_RE.match(raw_id):
                raise ValueError("JSON-RPC string 'id' must match ^[A-Za-z0-9._:-]{1,64}$.")
            return raw_id
        raise ValueError("JSON-RPC 'id' must be a safe integer or clean identifier string.")

    def _resolve_bound_auth(
        self,
        *,
        meta: Mapping[str, object],
        transport_bearer_token: str | None,
        transport_tenant_id: str | None,
    ) -> tuple[str, str]:
        if (transport_bearer_token is None) != (transport_tenant_id is None):
            raise AuthorizationError(
                "Symmetric transport identity required: supply both Authorization Bearer and X-Swarm-Tenant together."
            )

        meta_tok = meta.get("capability_token")
        meta_ten = meta.get("tenant_id")

        if meta_tok is not None and (not isinstance(meta_tok, str) or not meta_tok):
            raise AuthorizationError("Invalid '_meta.capability_token' type.")
        if meta_ten is not None and (not isinstance(meta_ten, str) or not meta_ten):
            raise AuthorizationError("Invalid '_meta.tenant_id' type.")

        if transport_bearer_token is not None and transport_tenant_id is not None:
            if not isinstance(transport_bearer_token, str) or not transport_bearer_token:
                raise AuthorizationError("Invalid transport bearer token.")
            if not isinstance(transport_tenant_id, str) or not transport_tenant_id:
                raise AuthorizationError("Invalid transport tenant_id.")
            if meta_tok is not None and not hmac.compare_digest(
                transport_bearer_token.encode("utf-8"),
                meta_tok.encode("utf-8"),
            ):
                raise AuthorizationError("Transport Authorization bearer token conflicts with JSON-RPC _meta token!")
            if meta_ten is not None and not hmac.compare_digest(
                transport_tenant_id.encode("utf-8"),
                meta_ten.encode("utf-8"),
            ):
                raise AuthorizationError("Transport X-Swarm-Tenant header conflicts with JSON-RPC _meta.tenant_id!")
            return transport_bearer_token, transport_tenant_id

        if isinstance(meta_tok, str) and meta_tok and isinstance(meta_ten, str) and meta_ten:
            return meta_tok, meta_ten

        raise AuthorizationError(
            "Missing capability_token or tenant_id (supply HTTP Bearer + X-Swarm-Tenant or _meta credentials)."
        )

    def handle_jsonrpc_bytes(
        self,
        raw_frame: bytes | str,
        *,
        transport_bearer_token: str | None = None,
        transport_tenant_id: str | None = None,
    ) -> bytes:
        """Process one single-message MCP JSON-RPC 2.0 frame and return canonical UTF-8 JSON bytes."""
        if isinstance(raw_frame, str):
            try:
                frame_bytes = raw_frame.encode("utf-8")
            except UnicodeEncodeError:
                return self._encode_jsonrpc_error(
                    rpc_id=None,
                    code=JSONRPC_PARSE_ERROR,
                    message="Invalid UTF-8 surrogates in JSON-RPC frame.",
                )
        elif isinstance(raw_frame, (bytes, bytearray)):
            frame_bytes = bytes(raw_frame)
        else:
            raise TypeError("raw_frame must be bytes or str.")

        if not frame_bytes or len(frame_bytes) > self._max_frame_bytes:
            return self._encode_jsonrpc_error(
                rpc_id=None,
                code=JSONRPC_INVALID_REQUEST,
                message=f"JSON-RPC frame must be 1..{self._max_frame_bytes} bytes.",
            )
        if b"\x00" in frame_bytes:
            return self._encode_jsonrpc_error(
                rpc_id=None,
                code=JSONRPC_PARSE_ERROR,
                message="NUL bytes are forbidden in JSON-RPC frames.",
            )

        try:
            frame_text = frame_bytes.decode("utf-8")
            _check_json_nesting_depth(frame_text, self._max_json_depth)
            payload = json.loads(
                frame_text,
                object_pairs_hook=_strict_json_object_pairs,
                parse_constant=_reject_nonfinite_constant,
            )
        except json.JSONDecodeError as exc:
            return self._encode_jsonrpc_error(
                rpc_id=None,
                code=JSONRPC_PARSE_ERROR,
                message=f"Malformed JSON: {exc.msg}",
            )
        except ValueError as exc:
            return self._encode_jsonrpc_error(
                rpc_id=None,
                code=JSONRPC_INVALID_REQUEST,
                message=str(exc),
            )

        if isinstance(payload, list):
            return self._encode_jsonrpc_error(
                rpc_id=None,
                code=JSONRPC_INVALID_REQUEST,
                message="JSON-RPC batch arrays are forbidden; send one governed request per frame.",
            )
        if not isinstance(payload, dict):
            return self._encode_jsonrpc_error(
                rpc_id=None,
                code=JSONRPC_INVALID_REQUEST,
                message="JSON-RPC frame root must be a JSON object.",
            )

        if "id" not in payload:
            return self._encode_jsonrpc_error(
                rpc_id=None,
                code=JSONRPC_INVALID_REQUEST,
                message="Unacknowledged JSON-RPC notifications (missing 'id') are forbidden.",
            )

        try:
            rpc_id = self._validate_rpc_id(payload.get("id"))
        except ValueError as exc:
            return self._encode_jsonrpc_error(
                rpc_id=None,
                code=JSONRPC_INVALID_REQUEST,
                message=str(exc),
            )

        if payload.get("jsonrpc") != "2.0":
            return self._encode_jsonrpc_error(
                rpc_id=rpc_id,
                code=JSONRPC_INVALID_REQUEST,
                message="jsonrpc version must be exactly '2.0'.",
            )

        extra_root_keys = set(payload.keys()) - {"jsonrpc", "id", "method", "params"}
        if extra_root_keys:
            return self._encode_jsonrpc_error(
                rpc_id=rpc_id,
                code=JSONRPC_INVALID_REQUEST,
                message="Unexpected top-level JSON-RPC keys.",
            )

        method = payload.get("method")
        if not isinstance(method, str) or not method or len(method) > 64:
            return self._encode_jsonrpc_error(
                rpc_id=rpc_id,
                code=JSONRPC_INVALID_REQUEST,
                message="JSON-RPC 'method' must be a 1..64 char string.",
            )

        raw_params = payload.get("params", {})
        if raw_params is None:
            params: dict[str, object] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return self._encode_jsonrpc_error(
                rpc_id=rpc_id,
                code=JSONRPC_INVALID_PARAMS,
                message="JSON-RPC 'params' must be a JSON object.",
            )

        try:
            if method == "ping":
                self._flush_durable_audit()
                return self._encode_jsonrpc_result(rpc_id=rpc_id, result={})

            if method == "initialize":
                proto_ver = params.get("protocolVersion", "2025-03-26")
                if not isinstance(proto_ver, str) or proto_ver not in SUPPORTED_MCP_PROTOCOL_VERSIONS:
                    return self._encode_jsonrpc_error(
                        rpc_id=rpc_id,
                        code=JSONRPC_INVALID_PARAMS,
                        message=f"Unsupported MCP protocolVersion; supported: {sorted(SUPPORTED_MCP_PROTOCOL_VERSIONS)}.",
                    )
                self._flush_durable_audit()
                return self._encode_jsonrpc_result(
                    rpc_id=rpc_id,
                    result={
                        "capabilities": {"tools": {"listChanged": False}},
                        "protocolVersion": proto_ver,
                        "serverInfo": {
                            "name": self._server_name,
                            "version": self._server_version,
                        },
                    },
                )

            raw_meta = params.get("_meta", {})
            if not isinstance(raw_meta, dict):
                return self._encode_jsonrpc_error(
                    rpc_id=rpc_id,
                    code=JSONRPC_INVALID_PARAMS,
                    message="params._meta must be a JSON object.",
                )

            if method == "tools/list":
                cap_tok, tenant_id = self._resolve_bound_auth(
                    meta=raw_meta,
                    transport_bearer_token=transport_bearer_token,
                    transport_tenant_id=transport_tenant_id,
                )
                claims = self._orch.policy.authorize(
                    token=cap_tok,
                    expected_tenant_id=tenant_id,
                    required_scope="gateway:invoke",
                )
                if self._orch.shield.is_kill_switch_active(claims.tenant_id):
                    raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

                visible_tools = [
                    _registration_to_mcp_tool_descriptor(reg)
                    for reg in self._orch.list_governed_tools()
                    if reg.binding.required_scope in claims.scopes
                ]
                self._flush_durable_audit()
                return self._encode_jsonrpc_result(rpc_id=rpc_id, result={"tools": visible_tools})

            if method == "tools/call":
                cap_tok, tenant_id = self._resolve_bound_auth(
                    meta=raw_meta,
                    transport_bearer_token=transport_bearer_token,
                    transport_tenant_id=transport_tenant_id,
                )
                tool_name = params.get("name")
                tool_args = params.get("arguments", {})
                if not isinstance(tool_name, str) or not tool_name or len(tool_name) > 128:
                    return self._encode_jsonrpc_error(
                        rpc_id=rpc_id,
                        code=JSONRPC_INVALID_PARAMS,
                        message="tools/call 'name' must be a 1..128 char string.",
                    )
                if not isinstance(tool_args, dict):
                    return self._encode_jsonrpc_error(
                        rpc_id=rpc_id,
                        code=JSONRPC_INVALID_PARAMS,
                        message="tools/call 'arguments' must be a JSON object.",
                    )

                default_sess = f"mcp-session-{re.sub(r'[^A-Za-z0-9._:-]', '_', tenant_id)[:64]}"
                session_id = raw_meta.get("session_id", default_sess)
                if not isinstance(session_id, str) or not _SAFE_SESSION_ID_RE.match(session_id):
                    return self._encode_jsonrpc_error(
                        rpc_id=rpc_id,
                        code=JSONRPC_INVALID_PARAMS,
                        message="_meta.session_id must match ^[A-Za-z0-9._:-]{1,128}$ (no padding spaces).",
                    )

                human_receipt = raw_meta.get("human_approval_receipt")
                if human_receipt is not None and (not isinstance(human_receipt, str) or not human_receipt):
                    return self._encode_jsonrpc_error(
                        rpc_id=rpc_id,
                        code=JSONRPC_INVALID_PARAMS,
                        message="_meta.human_approval_receipt must be a non-empty string when provided.",
                    )

                resource_id = raw_meta.get("resource_id")
                if resource_id is not None and (not isinstance(resource_id, str) or not resource_id):
                    return self._encode_jsonrpc_error(
                        rpc_id=rpc_id,
                        code=JSONRPC_INVALID_PARAMS,
                        message="_meta.resource_id must be a non-empty string when provided.",
                    )

                outcome: SovereignExecutionOutcome = self._orch.execute_governed_tool(
                    capability_token=cap_tok,
                    expected_tenant_id=tenant_id,
                    session_id=session_id,
                    request_id=self._next_request_tag(rpc_id),
                    tool_name=tool_name,
                    arguments=tool_args,
                    sealed_human_receipt=human_receipt,
                    resource_id=resource_id,
                )
                # Fail-closed durable persistence BEFORE returning any success receipt!
                self._flush_durable_audit()

                structured_out = _thaw_frozen_tree(outcome.frozen_output)
                content_json = json.dumps(structured_out, separators=(",", ":"), sort_keys=True, allow_nan=False)
                result_body: dict[str, object] = {
                    "_meta": {
                        "verifiable_proof": {
                            "blast_radius_tier": outcome.blast_radius_tier.value,
                            "charged_cost_micros": outcome.charged_cost_micros,
                            "gateway_audit_seq": outcome.shadow_result.gateway_audit_seq,
                            "gateway_execution_receipt": outcome.gateway_result.sealed_receipt,
                            "output_sha256": outcome.shadow_result.output_sha256,
                            "routed_cohort": (
                                outcome.routed_cohort.value if outcome.routed_cohort is not None else None
                            ),
                            "routed_release_version": outcome.routed_release_version,
                            "shadow_audit_seq": outcome.shadow_result.shadow_audit_seq,
                            "shadow_proof_receipt": outcome.shadow_result.sealed_shadow_proof,
                        }
                    },
                    "content": [{"text": content_json, "type": "text"}],
                    "isError": False,
                    "structuredContent": structured_out,
                }
                return self._encode_jsonrpc_result(rpc_id=rpc_id, result=result_body)

            return self._encode_jsonrpc_error(
                rpc_id=rpc_id,
                code=JSONRPC_METHOD_NOT_FOUND,
                message=f"Unsupported MCP method '{method}'.",
            )

        except (DurableAuditSinkError, AuditTamperError):
            return self._encode_jsonrpc_error(
                rpc_id=rpc_id,
                code=JSONRPC_INTERNAL_ERROR,
                message="Durable audit sink persistence failure (failing closed).",
            )
        except ShadowVerificationError as exc:
            return self._finalize_error_with_durable_flush(
                rpc_id=rpc_id,
                code=MCP_ERR_SHADOW_INVARIANT,
                message=str(exc),
            )
        except ContainmentOpenError as exc:
            return self._finalize_error_with_durable_flush(
                rpc_id=rpc_id,
                code=MCP_ERR_CONTAINMENT_OPEN,
                message=str(exc),
            )
        except (
            CircuitTrippedError,
            KillSwitchTrippedError,
            RateLimitExceededError,
            RunawayLoopError,
            DelegationAttenuationError,
        ) as exc:
            return self._finalize_error_with_durable_flush(
                rpc_id=rpc_id,
                code=MCP_ERR_WALLET_OR_LOOP,
                message=str(exc),
            )
        except (
            FirewallBlockedError,
            HumanApprovalError,
            MemoryGuardError,
            CanaryTripwireError,
            CanarySentinelError,
        ) as exc:
            return self._finalize_error_with_durable_flush(
                rpc_id=rpc_id,
                code=MCP_ERR_FIREWALL_OR_STEPUP,
                message=str(exc),
            )
        except (AuthorizationError, CryptoAgilityError) as exc:
            return self._finalize_error_with_durable_flush(
                rpc_id=rpc_id,
                code=MCP_ERR_AUTH_OR_POLICY,
                message=str(exc),
            )
        except (ValueError, TypeError) as exc:
            return self._finalize_error_with_durable_flush(
                rpc_id=rpc_id,
                code=JSONRPC_INVALID_PARAMS,
                message=str(exc),
            )
        except Exception:
            return self._finalize_error_with_durable_flush(
                rpc_id=rpc_id,
                code=JSONRPC_INTERNAL_ERROR,
                message="Internal governed tool execution failure.",
            )


class SovereignHttpWebhookGuard:
    """Hardened HTTP `POST` transport wrapper around `SovereignMcpJsonRpcAdapter`."""

    MAX_NONCES_PER_TENANT = 1_024
    MAX_TRACKED_TENANTS = 256

    def __init__(
        self,
        *,
        mcp_adapter: SovereignMcpJsonRpcAdapter,
        webhook_signing_secret: bytes | None = None,
        max_timestamp_skew_seconds: int = 300,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(mcp_adapter, SovereignMcpJsonRpcAdapter):
            raise TypeError("mcp_adapter must be a SovereignMcpJsonRpcAdapter.")
        if webhook_signing_secret is not None:
            if not isinstance(webhook_signing_secret, (bytes, bytearray)) or len(webhook_signing_secret) < 32:
                raise ValueError("webhook_signing_secret must be at least 32 random bytes when enabled.")
            self._webhook_key: bytes | None = bytes(webhook_signing_secret)
        else:
            self._webhook_key = None
        if not _is_strict_int(max_timestamp_skew_seconds) or max_timestamp_skew_seconds < 5 or max_timestamp_skew_seconds > 900:
            raise ValueError("max_timestamp_skew_seconds must be between 5 and 900.")
        if not callable(clock):
            raise TypeError("clock must be callable.")

        self._adapter = mcp_adapter
        self._max_skew = max_timestamp_skew_seconds
        self._clock = clock
        self._nonce_lock = threading.Lock()
        self._last_clock: float = 0.0
        self._tenant_nonces: OrderedDict[str, dict[str, float]] = OrderedDict()

    def _read_monotonic_now_locked(self) -> float:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or raw < 0:
            raise McpAdapterError("Clock returned non-finite or negative timestamp.")
        now = max(float(raw), self._last_clock)
        self._last_clock = now
        return now

    @staticmethod
    def compute_webhook_signature(
        *,
        signing_secret: bytes,
        timestamp_sec: int,
        nonce: str,
        tenant_id: str,
        body_bytes: bytes,
    ) -> str:
        """Compute canonical domain-separated `whsig1=<hex>` HMAC-SHA256 request signature."""
        if not isinstance(signing_secret, (bytes, bytearray)) or len(signing_secret) < 32:
            raise ValueError("signing_secret must be >= 32 bytes.")
        if not _is_strict_int(timestamp_sec) or timestamp_sec < 0:
            raise ValueError("timestamp_sec must be a non-negative integer.")
        prefix = f"vsk-http-webhook-v1|{timestamp_sec}|{len(nonce)}:{nonce}|{len(tenant_id)}:{tenant_id}|".encode(
            "utf-8"
        )
        mac = hmac.new(bytes(signing_secret), prefix + bytes(body_bytes), hashlib.sha256).hexdigest()
        return f"whsig1={mac}"

    @staticmethod
    def _security_headers() -> Mapping[str, str]:
        return MappingProxyType(
            {
                "Cache-Control": "no-store",
                "Content-Type": "application/json; charset=utf-8",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
            }
        )

    def _http_error(self, status_code: int, rpc_code: int, message: str) -> HttpGuardResponse:
        body = self._adapter._encode_jsonrpc_error(rpc_id=None, code=rpc_code, message=message)
        return HttpGuardResponse(
            status_code=status_code,
            headers=self._security_headers(),
            body_bytes=body,
        )

    def _verify_and_record_webhook_hmac(
        self,
        *,
        norm_headers: Mapping[str, str],
        tenant_id: str,
        bearer_token: str,
        body_bytes: bytes,
    ) -> None:
        assert self._webhook_key is not None
        raw_ts = norm_headers.get("x-swarm-timestamp")
        raw_nonce = norm_headers.get("x-swarm-nonce")
        raw_sig = norm_headers.get("x-swarm-signature")
        if not raw_ts or not raw_nonce or not raw_sig:
            raise McpAdapterError("Missing X-Swarm-Timestamp, X-Swarm-Nonce, or X-Swarm-Signature header.")
        if not _CANONICAL_UINT_RE.match(raw_ts):
            raise McpAdapterError("Malformed X-Swarm-Timestamp header (canonical ASCII digits required).")
        ts_sec = int(raw_ts)
        if not _SAFE_NONCE_RE.match(raw_nonce):
            raise McpAdapterError("Malformed X-Swarm-Nonce header.")
        if not raw_sig.startswith("whsig1=") or len(raw_sig) != 7 + 64 or any(
            c not in _HEX_DIGITS for c in raw_sig[7:]
        ):
            raise McpAdapterError("Malformed X-Swarm-Signature header.")

        expected_sig = self.compute_webhook_signature(
            signing_secret=self._webhook_key,
            timestamp_sec=ts_sec,
            nonce=raw_nonce,
            tenant_id=tenant_id,
            body_bytes=body_bytes,
        )
        if not hmac.compare_digest(raw_sig.encode("ascii"), expected_sig.encode("ascii")):
            raise McpAdapterError("HTTP webhook HMAC-SHA256 signature verification failed.")

        # Authenticate tenant-bound capability token BEFORE touching _tenant_nonces so a single
        # caller holding webhook_signing_secret cannot spoof 256 tenant headers to lock out all tenants!
        try:
            self._adapter._orch.policy.authorize(
                token=bearer_token,
                expected_tenant_id=tenant_id,
                required_scope="gateway:invoke",
            )
        except AuthorizationError as exc:
            raise McpAdapterError(f"Webhook tenant authorization failed: {exc}") from exc

        with self._nonce_lock:
            now = self._read_monotonic_now_locked()
            if abs(now - float(ts_sec)) > float(self._max_skew):
                raise McpAdapterError("HTTP webhook timestamp outside allowed replay skew window.")

            t_cache = self._tenant_nonces.get(tenant_id)
            if t_cache is not None:
                expired = [n for n, exp in t_cache.items() if exp <= now]
                for n in expired:
                    del t_cache[n]
                if raw_nonce in t_cache:
                    raise McpAdapterError("Replayed HTTP webhook X-Swarm-Nonce blocked.")
                if len(t_cache) >= self.MAX_NONCES_PER_TENANT:
                    raise McpAdapterError("Per-tenant HTTP webhook replay cache full (fail-closed).")
            else:
                if len(self._tenant_nonces) >= self.MAX_TRACKED_TENANTS:
                    evicted = False
                    for cand_tid in list(self._tenant_nonces.keys()):
                        cand_map = self._tenant_nonces[cand_tid]
                        if all(exp <= now for exp in cand_map.values()):
                            del self._tenant_nonces[cand_tid]
                            evicted = True
                            break
                    if not evicted:
                        raise McpAdapterError("Global HTTP webhook tenant replay capacity reached (fail-closed).")
                t_cache = {}
                self._tenant_nonces[tenant_id] = t_cache

            # Retain nonce across the ENTIRE future+past timestamp validity window!
            t_cache[raw_nonce] = max(now, float(ts_sec)) + float(self._max_skew) + 1.0

    def handle_http_request(
        self,
        *,
        method: str,
        headers: Mapping[str, str],
        body_bytes: bytes,
    ) -> HttpGuardResponse:
        """Validate HTTP envelope, transport credentials, and optional HMAC before invoking MCP adapter."""
        if not isinstance(method, str) or method.upper() != "POST":
            return self._http_error(405, JSONRPC_INVALID_REQUEST, "HTTP method must be POST.")
        if not isinstance(headers, Mapping):
            raise TypeError("headers must be a mapping of string header pairs.")
        if not isinstance(body_bytes, (bytes, bytearray)):
            raise TypeError("body_bytes must be bytes.")
        raw_body = bytes(body_bytes)

        if len(raw_body) > self._adapter._max_frame_bytes:
            return self._http_error(413, JSONRPC_INVALID_REQUEST, "HTTP request body exceeds max_frame_bytes.")

        norm_headers: dict[str, str] = {}
        for hk, hv in headers.items():
            if not isinstance(hk, str) or not isinstance(hv, str):
                return self._http_error(400, JSONRPC_INVALID_REQUEST, "Non-string HTTP header name or value.")
            if any(ch in hk or ch in hv for ch in ("\r", "\n", "\x00")):
                return self._http_error(400, JSONRPC_INVALID_REQUEST, "CRLF / NUL header injection blocked.")
            lk = hk.strip().lower()
            if lk in norm_headers:
                return self._http_error(400, JSONRPC_INVALID_REQUEST, f"Duplicate HTTP header '{lk}' blocked.")
            norm_headers[lk] = hv.strip()

        ctype = norm_headers.get("content-type", "")
        media_type = ctype.split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            return self._http_error(415, JSONRPC_INVALID_REQUEST, "Content-Type must be application/json.")

        if "content-length" in norm_headers:
            cl_str = norm_headers["content-length"]
            if not _CANONICAL_UINT_RE.match(cl_str) or int(cl_str) != len(raw_body):
                return self._http_error(400, JSONRPC_INVALID_REQUEST, "Content-Length header does not match body size.")

        has_auth = "authorization" in norm_headers
        has_tenant = "x-swarm-tenant" in norm_headers
        if has_auth != has_tenant:
            return self._http_error(
                401,
                MCP_ERR_AUTH_OR_POLICY,
                "Symmetric transport identity required: supply both Authorization Bearer and X-Swarm-Tenant.",
            )

        bearer_token: str | None = None
        if has_auth:
            auth_val = norm_headers["authorization"]
            if len(auth_val) <= 7 or auth_val[:7].lower() != "bearer ":
                return self._http_error(401, MCP_ERR_AUTH_OR_POLICY, "Malformed Authorization Bearer header.")
            candidate_tok = auth_val[7:].strip()
            if not candidate_tok or any(ch.isspace() for ch in candidate_tok):
                return self._http_error(401, MCP_ERR_AUTH_OR_POLICY, "Malformed Authorization Bearer token.")
            bearer_token = candidate_tok

        tenant_header: str | None = norm_headers.get("x-swarm-tenant")
        if has_tenant and not tenant_header:
            return self._http_error(401, MCP_ERR_AUTH_OR_POLICY, "Empty X-Swarm-Tenant header.")

        if self._webhook_key is not None:
            if not tenant_header or not bearer_token:
                return self._http_error(
                    401,
                    MCP_ERR_AUTH_OR_POLICY,
                    "Authorization Bearer and X-Swarm-Tenant headers required for signed webhooks.",
                )
            try:
                self._verify_and_record_webhook_hmac(
                    norm_headers=norm_headers,
                    tenant_id=tenant_header,
                    bearer_token=bearer_token,
                    body_bytes=raw_body,
                )
            except McpAdapterError as exc:
                return self._http_error(401, MCP_ERR_AUTH_OR_POLICY, str(exc))

        rpc_resp_bytes = self._adapter.handle_jsonrpc_bytes(
            raw_body,
            transport_bearer_token=bearer_token,
            transport_tenant_id=tenant_header,
        )

        status = 200
        try:
            parsed = json.loads(rpc_resp_bytes.decode("utf-8"))
            err = parsed.get("error") if isinstance(parsed, dict) else None
            if isinstance(err, dict):
                code = err.get("code")
                if code == MCP_ERR_AUTH_OR_POLICY:
                    status = 401
                elif code == MCP_ERR_WALLET_OR_LOOP:
                    status = 429
                elif code in (MCP_ERR_FIREWALL_OR_STEPUP, MCP_ERR_SHADOW_INVARIANT):
                    status = 403
                elif code == MCP_ERR_CONTAINMENT_OPEN:
                    status = 503
                elif code in (JSONRPC_PARSE_ERROR, JSONRPC_INVALID_REQUEST, JSONRPC_INVALID_PARAMS):
                    status = 400
                elif code == JSONRPC_METHOD_NOT_FOUND:
                    status = 404
                else:
                    status = 500
        except Exception:
            status = 500

        return HttpGuardResponse(
            status_code=status,
            headers=self._security_headers(),
            body_bytes=rpc_resp_bytes,
        )
