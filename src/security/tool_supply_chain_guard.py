"""Cryptographic Tool-Supply-Chain Pinning & MCP Rug-Pull Attestation Registry.

Defeats dynamic MCP / plugin tool rug-pulls, silent schema/cost widening,
prompt-worm description poisoning, homoglyph tool squatting, closure/kwdefault
backdoors, and cross-tenant publisher assassination:
1. Pure-Function Canonical Tool Manifest (`compute_tool_supply_chain_sha256`):
   - Requires pure stateless Python functions (rejecting bound methods, stateful
     callable instances, and any mutable `dict`/`list`/`set`/`bytearray` in
     `co_consts`, `__defaults__`, `__kwdefaults__`, or nested `__closure__` cells!).
   - Commits to `(tool_name, semver, publisher_id, required_scope,
     blast_radius_tier, max_cost_micros, canonical_schema_json, description,
     handler_code_sha256)` including `co_freevars`, `co_cellvars`, `__defaults__`,
     sorted `__kwdefaults__`, and recursive nested function digests.
2. Separation-of-Powers HKDF Registration & SemVer Cost/Schema Anti-Widening:
   - Requires independent `BUILDER` + `INDEPENDENT_VERIFIER` HKDF `asig1`
     attestations bound to a one-time `toolpin:<ceremony_id>` challenge nonce.
   - Blocks minor/patch updates (`allow_major_breaking_upgrade=False`) from
     escalating `blast_radius_tier`, `max_cost_micros`, `required_scope`,
     `publisher_id`, or widening `ToolSpec` fields (`allowed_hosts`,
     `allowed_values`, `max_length`, `min_value`/`max_value`, `required`, or new fields).
3. Tenant-Isolated Publisher Revocation & Zero-Framing Kernel Integrity Guard:
   - Isolates publisher revocations per tenant (`_revoked_publishers_by_tenant`) so
     Tenant B can NEVER assassinate Tenant A's publisher, gates public
     `verify_live_tool_integrity` behind `supplychain:verify`, and exposes
     `verify_registered_kernel_tool` wired directly into
     `SovereignSwarmOrchestrator.execute_governed_tool`!
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import re
import threading
import time
from types import CodeType, FunctionType, MappingProxyType
import unicodedata
import urllib.parse

from src.guards.wallet_shield import KillSwitchTrippedError, WalletShield
from src.resilience.containment import SelfHealingCoordinator
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.security.agent_identity import (
    AgentIdentityBroker,
    AgentIdentityError,
    AgentSigningCredential,
)
from src.security.ai_firewall import (
    FieldSpec,
    FirewallBlockedError,
    ToolSpec,
    _precheck_json_nesting_depth,
)
from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError, KeyLifecycleError, KeyState
from src.security.human_approval_gate import BlastRadiusTier
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


TOOL_ATTESTATION_PROOF_PURPOSE = "supplychain:tool-attestation-v1"

MAX_DESCRIPTION_CHARS = 2_048
MAX_TOOL_FIELDS = 64

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_CEREMONY_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,48}$")
_TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_SEMVER_STRICT_RE = re.compile(r"^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class ToolSupplyChainError(PermissionError):
    """Base fail-closed error for cryptographic tool supply-chain pinning."""


class ToolRugPullDetectedError(ToolSupplyChainError):
    """Raised when a live tool's schema, description, scope, or handler bytecode drifts from its attested pin."""


class ToolEscalationBlockedError(ToolSupplyChainError):
    """Raised when a tool version attempts a downgrade or an unauthorized scope/tier/cost/schema escalation."""


class ToolAttestationProofError(ToolSupplyChainError):
    """Raised when a `supplychain:tool-attestation-v1` proof fails verification or is replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key '{k}' in tool supply-chain envelope.")
        out[k] = v
    return out


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _validate_ceremony_id(value: object) -> str:
    if not isinstance(value, str) or not _CEREMONY_ID_RE.match(value):
        raise ValueError("ceremony_id must match ^[A-Za-z0-9._-]{1,48}$ (no ':' or '|').")
    return value


def _validate_tool_name(value: object) -> str:
    if not isinstance(value, str) or not _TOOL_NAME_RE.match(value):
        raise ValueError("tool_name must match ^[a-z][a-z0-9_]{1,63}$.")
    if unicodedata.normalize("NFKC", value) != value:
        raise ValueError("tool_name must be canonical ASCII NFKC.")
    return value


def _validate_tenant_id(value: object, label: str = "expected_tenant_id") -> str:
    if not isinstance(value, str) or not value or len(value) > 128:
        raise ValueError(f"{label} must be a non-empty string <= 128 chars.")
    if "|" in value or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{label} cannot contain control characters or '|'.")
    value.encode("utf-8")
    return value


def _validate_clean_str(value: object, label: str, *, max_len: int = 128) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise ValueError(f"{label} must be a non-empty string <= {max_len} chars.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{label} cannot contain ASCII control characters.")
    value.encode("utf-8")
    return value


def parse_strict_semver(semver: object) -> tuple[int, int, int]:
    """Parse canonical `MAJOR.MINOR.PATCH` SemVer 2.0.0 without leading zeros."""
    if not isinstance(semver, str):
        raise ValueError("semver must be a string in MAJOR.MINOR.PATCH format.")
    m = _SEMVER_STRICT_RE.match(semver)
    if m is None:
        raise ValueError(f"Invalid strict SemVer 2.0.0 '{semver}' (expected MAJOR.MINOR.PATCH with no leading zeros).")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _b64_invariants(secret_bytes: bytes) -> tuple[str, ...]:
    results: set[str] = set()
    full_b64 = base64.b64encode(secret_bytes).decode("ascii").rstrip("=")
    if len(full_b64) >= 6:
        results.add(full_b64)
        results.add(base64.urlsafe_b64encode(secret_bytes).decode("ascii").rstrip("="))
    starts = (0, 2, 3)
    sec_len = len(secret_bytes)
    for offset in (0, 1, 2):
        padded = (b"\x00" * offset) + secret_bytes
        enc = base64.b64encode(padded).decode("ascii")
        url_enc = base64.urlsafe_b64encode(padded).decode("ascii")
        s_idx = starts[offset]
        e_idx = (4 * (offset + sec_len)) // 3
        if e_idx - s_idx >= 6:
            results.add(enc[s_idx:e_idx])
            results.add(url_enc[s_idx:e_idx])
    return tuple(results)


def _unquote_fixed_point(text: str, *, max_passes: int = 6) -> str:
    cur = text
    for _ in range(max_passes):
        if "%" not in cur:
            break
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _bucket_orderings(bucket: Sequence[str]) -> tuple[Sequence[str], ...]:
    if len(bucket) <= 1:
        return (bucket,)
    rev = tuple(reversed(bucket))
    if len(bucket) <= 64:
        srt = tuple(sorted(bucket))
        if srt != tuple(bucket) and srt != rev:
            return (bucket, rev, srt)
    return (bucket, rev)


def _decode_and_check_b64_metadata(candidate: str, *, secret_bytes_list: Sequence[bytes]) -> None:
    tok = candidate.replace("-", "+").replace("_", "/")
    for trim in (0, 1, 2, 3):
        sub = tok[trim:]
        if len(sub) < 12:
            continue
        rem = len(sub) % 4
        if rem == 1:
            sub = sub[:-1]
        elif rem in (2, 3):
            sub = sub + ("=" * (4 - rem))
        try:
            dec = base64.b64decode(sub, validate=False)
        except Exception:
            continue
        if not dec:
            continue
        for sb in secret_bytes_list:
            if sb in dec:
                raise ToolSupplyChainError("Decoded Base64 runtime secret blocked in tool metadata.")
        dec_text = dec.decode("utf-8", errors="ignore")
        if dec_text:
            if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                raise ToolSupplyChainError("Decoded Base64 prompt worm blocked in tool metadata.")
            for spat in _HIGH_CONF_SECRET_PATTERNS:
                if spat.search(dec_text):
                    raise ToolSupplyChainError("Decoded Base64 credential pattern blocked in tool metadata.")


def _scan_tool_metadata_buckets(
    buckets: Sequence[Sequence[str]],
    *,
    registered_secrets: Sequence[str],
) -> None:
    secret_bytes_list = tuple(s.encode("utf-8") for s in registered_secrets)
    for raw_bucket in buckets:
        if not raw_bucket:
            continue
        for ordered in _bucket_orderings(raw_bucket):
            for probe in (" ".join(ordered), "".join(ordered)):
                unq = _unquote_fixed_point(probe)
                if any(unicodedata.category(ch) == "Cf" for ch in unq):
                    raise ToolSupplyChainError("Unicode format/BiDi character blocked in tool metadata.")
                nfkc = unicodedata.normalize("NFKC", unq)
                poison = _detect_prompt_poisoning(unq) or _detect_prompt_poisoning(nfkc)
                if poison is not None:
                    raise ToolSupplyChainError(f"Prompt-injection worm blocked in tool metadata ({poison}).")
                no_ws = _WS_RE.sub("", nfkc)
                low_no_ws = no_ws.lower()
                hex_collapsed = _NON_HEX_RE.sub("", low_no_ws)
                b64_collapsed = _NON_B64_RE.sub("", nfkc)[:16_384]
                for spat in _HIGH_CONF_SECRET_PATTERNS:
                    if spat.search(nfkc):
                        raise ToolSupplyChainError("Credential pattern blocked in tool metadata.")
                for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                    if sec in unq or sec in nfkc or sec in no_ws:
                        raise ToolSupplyChainError("Registered runtime secret blocked in tool metadata.")
                    sec_hex = sec_b.hex()
                    if len(sec_hex) >= 10 and (
                        sec_hex in low_no_ws
                        or sec_hex[1:-1] in low_no_ws
                        or sec_hex in hex_collapsed
                        or sec_hex[1:-1] in hex_collapsed
                    ):
                        raise ToolSupplyChainError("Hex-encoded runtime secret blocked in tool metadata.")
                    for bm in _b64_invariants(sec_b):
                        if bm in no_ws or bm in b64_collapsed:
                            raise ToolSupplyChainError("Base64-encoded runtime secret blocked in tool metadata.")
                for b64_m in _B64_TOKEN_RE.finditer(no_ws):
                    _decode_and_check_b64_metadata(b64_m.group(0), secret_bytes_list=secret_bytes_list)
                if len(b64_collapsed) >= 12:
                    _decode_and_check_b64_metadata(b64_collapsed, secret_bytes_list=secret_bytes_list)


def _canonical_code_const_repr(const_val: object, *, depth: int = 0) -> str:
    """Serialize ONLY strictly immutable values; fail closed (`TypeError`) on any mutable container/object."""
    if depth > 8:
        raise TypeError("Attested tool handler constant/closure nesting exceeds max depth 8.")
    if const_val is None:
        return "N"
    if isinstance(const_val, bool):
        return f"B:{int(const_val)}"
    if isinstance(const_val, int):
        return f"I:{const_val}"
    if isinstance(const_val, float):
        if not math.isfinite(const_val):
            raise ValueError("Non-finite float constant forbidden in attested tool handler bytecode.")
        return f"F:{const_val.hex()}"
    if isinstance(const_val, str):
        return f"S:{len(const_val)}:{hashlib.sha256(const_val.encode('utf-8')).hexdigest()}"
    if isinstance(const_val, bytes):
        return f"Y:{len(const_val)}:{hashlib.sha256(const_val).hexdigest()}"
    if isinstance(const_val, tuple):
        inner = ",".join(_canonical_code_const_repr(x, depth=depth + 1) for x in const_val)
        return f"T:[{inner}]"
    if isinstance(const_val, frozenset):
        inner = ",".join(sorted(_canonical_code_const_repr(x, depth=depth + 1) for x in const_val))
        return f"FS:[{inner}]"
    if isinstance(const_val, MappingProxyType):
        items: list[str] = []
        for mk in sorted(const_val.keys(), key=lambda x: str(x)):
            if not isinstance(mk, str):
                raise TypeError("MappingProxyType closure/default keys must be strings.")
            mv = _canonical_code_const_repr(const_val[mk], depth=depth + 1)
            k_sha = hashlib.sha256(mk.encode("utf-8")).hexdigest()
            items.append(f"{k_sha}:{mv}")
        return f"MP:[{','.join(items)}]"
    if isinstance(const_val, CodeType):
        return f"CODE:{_digest_code_object(const_val, depth=depth + 1)}"
    raise TypeError(
        f"Mutable or opaque object of type '{type(const_val).__qualname__}' is forbidden in attested tool handler "
        f"defaults/closures (use immutable scalars, tuple, frozenset, or MappingProxyType)."
    )


def _digest_code_object(code_obj: CodeType, *, depth: int = 0) -> str:
    if depth > 6:
        raise TypeError("Nested code object depth exceeds max depth 6.")
    h = hashlib.sha256()
    h.update(b"vsk-pycode-v2|")
    h.update(code_obj.co_code)
    h.update(f"|argc:{code_obj.co_argcount}|kw:{code_obj.co_kwonlyargcount}|flags:{code_obj.co_flags}|".encode("ascii"))
    h.update(json.dumps(list(code_obj.co_names), separators=(",", ":")).encode("utf-8"))
    h.update(b"|")
    h.update(json.dumps(list(code_obj.co_varnames), separators=(",", ":")).encode("utf-8"))
    h.update(b"|")
    h.update(json.dumps(list(code_obj.co_freevars), separators=(",", ":")).encode("utf-8"))
    h.update(b"|")
    h.update(json.dumps(list(code_obj.co_cellvars), separators=(",", ":")).encode("utf-8"))
    h.update(b"|")
    consts_repr = [_canonical_code_const_repr(c, depth=depth + 1) for c in code_obj.co_consts]
    h.update(json.dumps(consts_repr, separators=(",", ":")).encode("utf-8"))
    return h.hexdigest()


def compute_callable_code_sha256(handler: Callable[..., object], *, _depth: int = 0) -> str:
    """Compute a deterministic SHA-256 fingerprint over a pure stateless Python function's bytecode, defaults & closures."""
    if _depth > 6:
        raise TypeError("Nested closure function depth exceeds max depth 6.")
    if not callable(handler):
        raise TypeError("handler must be callable.")
    if getattr(handler, "__self__", None) is not None or not isinstance(handler, FunctionType):
        raise TypeError(
            "Attested tool handler must be a pure stateless Python function (bound methods and callable class instances are forbidden)."
        )
    code_obj = getattr(handler, "__code__", None)
    if not isinstance(code_obj, CodeType):
        raise TypeError("Attested tool handler must expose a deterministic Python __code__ object.")

    h = hashlib.sha256()
    h.update(b"vsk-handler-pin-v2|")
    h.update(_digest_code_object(code_obj).encode("ascii"))

    closure = getattr(handler, "__closure__", None) or ()
    freevars = getattr(code_obj, "co_freevars", ())
    cell_tokens: list[str] = []
    for var_name, cell in zip(freevars, closure):
        try:
            c_val = cell.cell_contents
        except ValueError as exc:
            raise TypeError(f"Unbound empty closure cell '{var_name}' forbidden in attested tool handler.") from exc
        if isinstance(c_val, FunctionType):
            nested_sha = compute_callable_code_sha256(c_val, _depth=_depth + 1)
            cell_tokens.append(f"{var_name}:FN:{nested_sha}")
        else:
            cell_tokens.append(f"{var_name}:{_canonical_code_const_repr(c_val)}")
    h.update(b"|closure:")
    h.update(json.dumps(cell_tokens, separators=(",", ":")).encode("utf-8"))

    defaults = getattr(handler, "__defaults__", None) or ()
    def_tokens = [_canonical_code_const_repr(d) for d in defaults]
    h.update(b"|defaults:")
    h.update(json.dumps(def_tokens, separators=(",", ":")).encode("utf-8"))

    kwdefaults = getattr(handler, "__kwdefaults__", None) or {}
    if not isinstance(kwdefaults, dict):
        raise TypeError("Invalid __kwdefaults__ on tool handler.")
    kw_tokens = [
        f"{len(str(k))}:{k}={_canonical_code_const_repr(kwdefaults[k])}"
        for k in sorted(kwdefaults.keys())
    ]
    h.update(b"|kwdefaults:")
    h.update(json.dumps(kw_tokens, separators=(",", ":")).encode("utf-8"))
    return h.hexdigest()


def canonicalize_tool_spec_dict(spec: ToolSpec) -> dict[str, object]:
    """Serialize `ToolSpec` into a deterministic sorted JSON-compatible structure."""
    if not isinstance(spec, ToolSpec):
        raise TypeError("spec must be a ToolSpec.")
    if len(spec.fields) > MAX_TOOL_FIELDS:
        raise ValueError(f"ToolSpec cannot exceed MAX_TOOL_FIELDS={MAX_TOOL_FIELDS}.")
    fields_out: dict[str, object] = {}
    for fname in sorted(spec.fields.keys()):
        fspec: FieldSpec = spec.fields[fname]
        fields_out[fname] = {
            "allowed_hosts": sorted(fspec.allowed_hosts) if fspec.allowed_hosts is not None else None,
            "allowed_values": sorted(fspec.allowed_values) if fspec.allowed_values is not None else None,
            "field_type": fspec.field_type,
            "max_length": fspec.max_length,
            "max_value": fspec.max_value,
            "min_value": fspec.min_value,
            "required": fspec.required,
        }
    return {
        "fields": fields_out,
        "name": spec.name,
    }


def _is_schema_widened(prev_spec: ToolSpec, new_spec: ToolSpec) -> bool:
    """Return True if `new_spec` adds fields or relaxes any security constraint relative to `prev_spec`."""
    prev_fields = prev_spec.fields
    new_fields = new_spec.fields
    # Adding new argument surface requires a major-version breaking upgrade
    if not set(new_fields.keys()).issubset(set(prev_fields.keys())):
        return True
    for fname, old_f in prev_fields.items():
        new_f = new_fields.get(fname)
        if new_f is None:
            # Dropping a previously required field relaxes required input surface
            if old_f.required:
                return True
            continue
        if new_f.field_type != old_f.field_type:
            return True
        if old_f.required and not new_f.required:
            return True
        if new_f.max_length > old_f.max_length:
            return True
        if old_f.min_value is not None and (new_f.min_value is None or new_f.min_value < old_f.min_value):
            return True
        if old_f.max_value is not None and (new_f.max_value is None or new_f.max_value > old_f.max_value):
            return True
        if old_f.allowed_values is not None and (
            new_f.allowed_values is None or not new_f.allowed_values.issubset(old_f.allowed_values)
        ):
            return True
        if old_f.allowed_hosts is not None and (
            new_f.allowed_hosts is None or not new_f.allowed_hosts.issubset(old_f.allowed_hosts)
        ):
            return True
    return False


def compute_tool_supply_chain_sha256(
    *,
    spec: ToolSpec,
    semver: str,
    publisher_id: str,
    required_scope: str,
    blast_radius_tier: BlastRadiusTier,
    max_cost_micros: int,
    description: str,
    handler: Callable[..., object],
) -> tuple[str, str, str]:
    """Return `(manifest_sha256, schema_sha256, handler_code_sha256)` for a governed tool."""
    _validate_tool_name(spec.name)
    parse_strict_semver(semver)
    _validate_id(publisher_id, "publisher_id")
    _validate_clean_str(required_scope, "required_scope", max_len=64)
    if not isinstance(blast_radius_tier, BlastRadiusTier):
        raise TypeError("blast_radius_tier must be a BlastRadiusTier.")
    if not _is_strict_int(max_cost_micros) or max_cost_micros < 0 or max_cost_micros > 10_000_000:
        raise ValueError("max_cost_micros must be an integer in [0, 10_000_000].")
    if (
        not isinstance(description, str)
        or not description.strip()
        or len(description) > MAX_DESCRIPTION_CHARS
        or "\x00" in description
    ):
        raise ValueError(f"description must be a non-empty string <= {MAX_DESCRIPTION_CHARS} chars.")
    description.encode("utf-8")

    schema_doc = canonicalize_tool_spec_dict(spec)
    schema_json = json.dumps(schema_doc, separators=(",", ":"), sort_keys=True, allow_nan=False)
    schema_sha = hashlib.sha256(schema_json.encode("utf-8")).hexdigest()
    code_sha = compute_callable_code_sha256(handler)

    fields = (
        "vsk-tool-supplychain-v1",
        spec.name,
        semver,
        publisher_id.lower(),
        required_scope,
        blast_radius_tier.value,
        str(max_cost_micros),
        schema_sha,
        code_sha,
        description,
    )
    framed = "|".join(f"{len(f)}:{f}" for f in fields).encode("utf-8")
    return hashlib.sha256(framed).hexdigest(), schema_sha, code_sha


@dataclass(frozen=True)
class ToolAttestationCeremonyHandle:
    """Challenge handle issued before `BUILDER` and `INDEPENDENT_VERIFIER` sign a tool manifest."""

    ceremony_id: str
    tenant_id: str
    tool_name: str
    semver: str
    manifest_sha256: str
    context_sha256: str
    challenge_nonce: str
    expires_at: float


@dataclass(frozen=True)
class PinnedToolSupplyChainManifest:
    """Immutable attested supply-chain record pinned for a governed tool."""

    tenant_id: str
    tool_name: str
    semver: str
    semver_tuple: tuple[int, int, int]
    publisher_id: str
    required_scope: str
    blast_radius_tier: BlastRadiusTier
    max_cost_micros: int
    description: str
    pinned_spec: ToolSpec
    schema_sha256: str
    handler_code_sha256: str
    manifest_sha256: str
    attested_by_agents: tuple[str, ...]
    audit_seq: int
    sealed_attestation_proof: str


def sign_tool_supply_chain_attestation(
    *,
    credential: AgentSigningCredential,
    ceremony_id: str,
    challenge_nonce: str,
    manifest_sha256: str,
    context_sha256: str,
    verdict: AttestationVerdict = AttestationVerdict.APPROVE,
) -> str:
    """Helper for `BUILDER` / `INDEPENDENT_VERIFIER` / `ADVERSARIAL_REDTEAM` to sign a tool supply-chain pin."""
    if not isinstance(credential, AgentSigningCredential):
        raise TypeError("credential must be an AgentSigningCredential.")
    _validate_ceremony_id(ceremony_id)
    return credential.sign_proposal_attestation(
        proposal_id=f"toolpin:{ceremony_id}",
        verdict=verdict,
        artifact_sha256=manifest_sha256,
        proof_bundle_sha256=context_sha256,
        challenge_nonce=challenge_nonce,
        evidence_summary=f"Tool supply-chain manifest pin attested ({verdict.value}).",
    )


class ToolSupplyChainAttestationRegistry:
    """Cryptographic tool-manifest pinning, SemVer anti-escalation, and pre-invocation rug-pull detector."""

    MAX_OPEN_CEREMONIES = 256
    MAX_PINNED_TOOLS_PER_TENANT = 128
    MAX_TRACKED_TENANTS = 256
    MAX_CONSUMED_PROOFS = 4_096
    OP_COST_MICROS = 2

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        identity_broker: AgentIdentityBroker,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine.")
        if not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield.")
        if not isinstance(identity_broker, AgentIdentityBroker):
            raise TypeError("identity_broker must be an AgentIdentityBroker.")
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if not isinstance(containment, SelfHealingCoordinator):
            raise TypeError("containment must be a SelfHealingCoordinator.")
        if not callable(clock):
            raise TypeError("clock must be callable.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._identity = identity_broker
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._clock = clock

        self._lock = threading.Lock()
        self._last_now: float = 0.0
        self._open_ceremonies: OrderedDict[tuple[str, str], ToolAttestationCeremonyHandle] = OrderedDict()
        # tenant_id -> dict[canonical_tool_name, PinnedToolSupplyChainManifest]
        self._pins: OrderedDict[str, dict[str, PinnedToolSupplyChainManifest]] = OrderedDict()
        self._global_revoked_publishers: set[str] = set()
        self._revoked_publishers_by_tenant: dict[str, set[str]] = {}
        self._registered_secrets: set[str] = set()
        self._consumed_proof_seqs: set[int] = set()
        self._evicted_proof_seq_watermark: int = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        """Register a runtime secret so it can never be smuggled inside tool descriptions or schema enums."""
        if not isinstance(secret_value, str) or len(secret_value) < 6 or "\x00" in secret_value:
            raise ValueError("secret_value must be a non-NUL string of >= 6 chars.")
        secret_value.encode("utf-8")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def has_tenant_pins(self, tenant_id: str) -> bool:
        """Return True iff `tenant_id` has registered at least one supply-chain tool pin."""
        with self._lock:
            return bool(self._pins.get(tenant_id))

    def revoke_publisher(self, publisher_id: str, *, tenant_id: str | None = None) -> None:
        """Revoke a tool publisher for a specific `tenant_id` (or globally across all tenants when `tenant_id=None`)."""
        _validate_id(publisher_id, "publisher_id")
        folded = publisher_id.lower()
        if tenant_id is not None:
            _validate_tenant_id(tenant_id, "tenant_id")
        with self._lock:
            if tenant_id is None:
                self._global_revoked_publishers.add(folded)
            else:
                self._revoked_publishers_by_tenant.setdefault(tenant_id, set()).add(folded)

    def is_publisher_revoked(self, publisher_id: str, *, tenant_id: str | None = None) -> bool:
        _validate_id(publisher_id, "publisher_id")
        folded = publisher_id.lower()
        with self._lock:
            if folded in self._global_revoked_publishers:
                return True
            if tenant_id is not None:
                return folded in self._revoked_publishers_by_tenant.get(tenant_id, set())
            return any(folded in s for s in self._revoked_publishers_by_tenant.values())

    def _is_pub_revoked_for_tenant_locked(self, tenant_id: str, publisher_id: str) -> bool:
        folded = publisher_id.lower()
        return folded in self._global_revoked_publishers or folded in self._revoked_publishers_by_tenant.get(
            tenant_id, set()
        )

    def _monotonic_now_locked(self) -> float:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or raw < 0:
            raise ValueError("Clock returned invalid timestamp.")
        now = float(raw)
        if now > self._last_now:
            self._last_now = now
        return self._last_now

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("ToolSupplyChainAttestationRegistry requires an ACTIVE key in CryptoAgileKeyRing.")

    def _prune_expired_ceremonies_locked(self, now: float) -> list[ToolAttestationCeremonyHandle]:
        expired = [k for k, h in self._open_ceremonies.items() if now >= h.expires_at]
        popped: list[ToolAttestationCeremonyHandle] = []
        for k in expired:
            popped.append(self._open_ceremonies.pop(k))
        return popped

    def _burn_handles(self, handles: Sequence[ToolAttestationCeremonyHandle]) -> None:
        for h in handles:
            try:
                self._identity.consume_challenge_nonce(
                    expected_challenge_nonce=h.challenge_nonce,
                    expected_proposal_id=f"toolpin:{h.ceremony_id}",
                )
            except AgentIdentityError:
                pass

    def _scan_spec_and_description(
        self,
        *,
        spec: ToolSpec,
        description: str,
        publisher_id: str,
        registered_secrets: Sequence[str],
    ) -> None:
        if any(ord(ch) < 0x20 and ch not in ("\n", "\t") or ord(ch) == 0x7F for ch in description):
            raise ToolSupplyChainError("ASCII control characters forbidden in tool description.")
        key_strings: list[str] = [spec.name]
        val_strings: list[str] = [description, publisher_id]
        for fname in sorted(spec.fields.keys()):
            key_strings.append(fname)
            fspec = spec.fields[fname]
            if fspec.allowed_values is not None:
                for av in sorted(fspec.allowed_values):
                    val_strings.append(av)
            if fspec.allowed_hosts is not None:
                for ah in sorted(fspec.allowed_hosts):
                    val_strings.append(ah)
        _scan_tool_metadata_buckets(
            (val_strings, key_strings, key_strings + val_strings),
            registered_secrets=registered_secrets,
        )

    def open_attestation_ceremony(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        ceremony_id: str,
        spec: ToolSpec,
        semver: str,
        publisher_id: str,
        required_scope: str,
        blast_radius_tier: BlastRadiusTier,
        max_cost_micros: int,
        description: str,
        handler: Callable[..., object],
        ttl_seconds: int = 180,
        auth_scope: str = "supplychain:attest",
    ) -> ToolAttestationCeremonyHandle:
        """Validate tool metadata/bytecode against worms & secrets and open a BFT pinning ceremony."""
        _validate_tenant_id(expected_tenant_id)
        _validate_ceremony_id(ceremony_id)
        _validate_clean_str(auth_scope, "auth_scope", max_len=64)
        if not _is_strict_int(ttl_seconds) or ttl_seconds < 1 or ttl_seconds > 900:
            raise ValueError("ttl_seconds must be an integer in [1, 900].")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=auth_scope,
        )
        if "|" in claims.tenant_id:
            raise ValueError("Authorized tenant_id cannot contain '|'.")
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                if self._is_pub_revoked_for_tenant_locked(claims.tenant_id, publisher_id):
                    raise ToolSupplyChainError(f"Tool publisher '{publisher_id}' is revoked for tenant.")
                secrets_snap = tuple(self._registered_secrets)

            manifest_sha, _, _ = compute_tool_supply_chain_sha256(
                spec=spec,
                semver=semver,
                publisher_id=publisher_id,
                required_scope=required_scope,
                blast_radius_tier=blast_radius_tier,
                max_cost_micros=max_cost_micros,
                description=description,
                handler=handler,
            )
            self._scan_spec_and_description(
                spec=spec,
                description=description,
                publisher_id=publisher_id,
                registered_secrets=secrets_snap,
            )

            ctx_fields = ("vsk-toolpin-ctx-v1", claims.tenant_id, ceremony_id, spec.name, semver)
            ctx_sha = hashlib.sha256("|".join(f"{len(f)}:{f}" for f in ctx_fields).encode("utf-8")).hexdigest()
            ckey = (claims.tenant_id, ceremony_id)

            pruned: list[ToolAttestationCeremonyHandle] = []
            with self._lock:
                now = self._monotonic_now_locked()
                pruned = self._prune_expired_ceremonies_locked(now)
                if ckey in self._open_ceremonies:
                    self._burn_handles(pruned)
                    raise ValueError(f"Tool attestation ceremony '{ceremony_id}' already exists for tenant.")
                if len(self._open_ceremonies) >= self.MAX_OPEN_CEREMONIES:
                    self._burn_handles(pruned)
                    raise ToolSupplyChainError(f"Maximum open tool ceremonies ({self.MAX_OPEN_CEREMONIES}) reached.")
                nonce = self._identity.issue_challenge_nonce(
                    proposal_id=f"toolpin:{ceremony_id}",
                    ttl_seconds=ttl_seconds,
                )
                handle = ToolAttestationCeremonyHandle(
                    ceremony_id=ceremony_id,
                    tenant_id=claims.tenant_id,
                    tool_name=spec.name,
                    semver=semver,
                    manifest_sha256=manifest_sha,
                    context_sha256=ctx_sha,
                    challenge_nonce=nonce,
                    expires_at=now + float(ttl_seconds),
                )
                self._open_ceremonies[ckey] = handle
            self._burn_handles(pruned)
            settle(self.OP_COST_MICROS)
            return handle

    def attest_and_register_tool(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        ceremony_id: str,
        spec: ToolSpec,
        semver: str,
        publisher_id: str,
        required_scope: str,
        blast_radius_tier: BlastRadiusTier,
        max_cost_micros: int,
        description: str,
        handler: Callable[..., object],
        agent_attestations: Sequence[str],
        allow_major_breaking_upgrade: bool = False,
        auth_scope: str = "supplychain:attest",
    ) -> PinnedToolSupplyChainManifest:
        """Verify `BUILDER` + `INDEPENDENT_VERIFIER` quorum, enforce SemVer anti-escalation, and pin tool."""
        _validate_tenant_id(expected_tenant_id)
        _validate_ceremony_id(ceremony_id)
        _validate_clean_str(auth_scope, "auth_scope", max_len=64)
        if not isinstance(allow_major_breaking_upgrade, bool):
            raise TypeError("allow_major_breaking_upgrade must be a bool.")
        if not isinstance(agent_attestations, Sequence) or isinstance(agent_attestations, (str, bytes)):
            raise TypeError("agent_attestations must be a Sequence of asig1 strings.")
        if len(agent_attestations) < 2 or len(agent_attestations) > 16:
            raise ValueError("agent_attestations must contain between 2 and 16 signed attestations.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=auth_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            new_ver = parse_strict_semver(semver)
            manifest_sha, schema_sha, code_sha = compute_tool_supply_chain_sha256(
                spec=spec,
                semver=semver,
                publisher_id=publisher_id,
                required_scope=required_scope,
                blast_radius_tier=blast_radius_tier,
                max_cost_micros=max_cost_micros,
                description=description,
                handler=handler,
            )

            ckey = (claims.tenant_id, ceremony_id)
            pruned: list[ToolAttestationCeremonyHandle] = []
            with self._lock:
                now = self._monotonic_now_locked()
                pruned = self._prune_expired_ceremonies_locked(now)
                if self._is_pub_revoked_for_tenant_locked(claims.tenant_id, publisher_id):
                    self._burn_handles(pruned)
                    raise ToolSupplyChainError(f"Tool publisher '{publisher_id}' is revoked for tenant.")
                handle = self._open_ceremonies.pop(ckey, None)
                secrets_snap = tuple(self._registered_secrets)
            self._burn_handles(pruned)

            if handle is None:
                raise ToolSupplyChainError(f"Unknown, expired, or already-finalized tool ceremony '{ceremony_id}'.")

            if (
                handle.tool_name != spec.name
                or handle.semver != semver
                or not hmac.compare_digest(handle.manifest_sha256.encode("ascii"), manifest_sha.encode("ascii"))
            ):
                self._burn_handles((handle,))
                raise ToolRugPullDetectedError(
                    "Tool spec, description, or handler bytecode changed between open_attestation_ceremony and registration!"
                )

            try:
                self._scan_spec_and_description(
                    spec=spec,
                    description=description,
                    publisher_id=publisher_id,
                    registered_secrets=secrets_snap,
                )
            except Exception:
                self._burn_handles((handle,))
                raise

            approved_roles: set[SwarmRole] = set()
            approved_agents_by_canon: dict[str, str] = {}
            try:
                for raw_att in agent_attestations:
                    att = self._identity.verify_agent_attestation(
                        signed_attestation=raw_att,
                        expected_proposal_id=f"toolpin:{ceremony_id}",
                        expected_challenge_nonce=handle.challenge_nonce,
                        reject_consumed=True,
                    )
                    if not hmac.compare_digest(
                        att.artifact_sha256.encode("ascii"),
                        manifest_sha.encode("ascii"),
                    ) or not hmac.compare_digest(
                        att.proof_bundle_sha256.encode("ascii"),
                        handle.context_sha256.encode("ascii"),
                    ):
                        raise ToolSupplyChainError("Attestation digest does not match tool supply-chain manifest.")
                    if att.verdict == AttestationVerdict.REJECT:
                        raise ToolSupplyChainError(
                            f"Security veto from '{att.agent_id}' ({att.role.value}) blocked tool registration!"
                        )
                    if att.canonical_agent_id in approved_agents_by_canon:
                        continue
                    approved_agents_by_canon[att.canonical_agent_id] = att.agent_id
                    approved_roles.add(att.role)

                if SwarmRole.BUILDER not in approved_roles or SwarmRole.INDEPENDENT_VERIFIER not in approved_roles:
                    raise ToolSupplyChainError(
                        "Tool pinning requires distinct BUILDER and INDEPENDENT_VERIFIER HKDF attestations."
                    )
            except AgentIdentityError as exc:
                self._burn_handles((handle,))
                raise ToolSupplyChainError(f"Tool supply-chain attestation signature invalid: {exc}") from exc
            except Exception:
                self._burn_handles((handle,))
                raise

            try:
                self._identity.consume_challenge_nonce(
                    expected_challenge_nonce=handle.challenge_nonce,
                    expected_proposal_id=f"toolpin:{ceremony_id}",
                )
            except AgentIdentityError as exc:
                raise ToolSupplyChainError(f"Tool ceremony challenge_nonce already consumed: {exc}") from exc

            canon_tool = spec.name.lower()

            with self._lock:
                t_map = self._pins.get(claims.tenant_id)
                if t_map is None:
                    if len(self._pins) >= self.MAX_TRACKED_TENANTS:
                        raise ToolSupplyChainError(f"Maximum tracked tenants ({self.MAX_TRACKED_TENANTS}) reached.")
                    t_map = {}
                    self._pins[claims.tenant_id] = t_map

                prev_pin = t_map.get(canon_tool)
                if prev_pin is not None:
                    if new_ver <= prev_pin.semver_tuple:
                        raise ToolEscalationBlockedError(
                            f"SemVer downgrade/replay blocked for '{spec.name}': {semver} <= {prev_pin.semver}."
                        )
                    major_bumped = new_ver[0] > prev_pin.semver_tuple[0]
                    publisher_changed = prev_pin.publisher_id.lower() != publisher_id.lower()
                    scope_changed = prev_pin.required_scope != required_scope
                    tier_escalated = blast_radius_tier.rank > prev_pin.blast_radius_tier.rank
                    cost_escalated = max_cost_micros > prev_pin.max_cost_micros
                    schema_widened = _is_schema_widened(prev_pin.pinned_spec, spec)
                    if (
                        publisher_changed
                        or scope_changed
                        or tier_escalated
                        or cost_escalated
                        or schema_widened
                    ) and (not major_bumped or not allow_major_breaking_upgrade):
                        raise ToolEscalationBlockedError(
                            f"Minor/patch upgrade {prev_pin.semver} -> {semver} for '{spec.name}' attempted silent "
                            f"publisher/scope/blast-radius/cost/schema escalation without major bump + allow_major_breaking_upgrade=True!"
                        )
                elif len(t_map) >= self.MAX_PINNED_TOOLS_PER_TENANT:
                    raise ToolSupplyChainError(
                        f"Per-tenant pinned tool limit ({self.MAX_PINNED_TOOLS_PER_TENANT}) reached."
                    )

                attested_agents = tuple(
                    approved_agents_by_canon[c] for c in sorted(approved_agents_by_canon.keys())
                )
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="TOOL_SUPPLY_CHAIN_PINNED",
                    details={
                        "attested_by_agents": list(attested_agents),
                        "blast_radius_tier": blast_radius_tier.value,
                        "handler_code_sha256": code_sha,
                        "manifest_sha256": manifest_sha,
                        "max_cost_micros": max_cost_micros,
                        "publisher_id": publisher_id,
                        "required_scope": required_scope,
                        "schema_sha256": schema_sha,
                        "semver": semver,
                        "tool_name": spec.name,
                    },
                )
                proof_doc = {
                    "actor_subject": claims.subject,
                    "attested_by_agents": list(attested_agents),
                    "audit_entry_hash": entry.entry_hash,
                    "audit_seq": entry.seq,
                    "blast_radius_tier": blast_radius_tier.value,
                    "handler_code_sha256": code_sha,
                    "manifest_sha256": manifest_sha,
                    "max_cost_micros": max_cost_micros,
                    "publisher_id": publisher_id,
                    "required_scope": required_scope,
                    "schema_sha256": schema_sha,
                    "semver": semver,
                    "tenant_id": claims.tenant_id,
                    "tool_name": spec.name,
                }
                sealed = self._keyring.seal(
                    payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
                    purpose=TOOL_ATTESTATION_PROOF_PURPOSE,
                )
                pin = PinnedToolSupplyChainManifest(
                    tenant_id=claims.tenant_id,
                    tool_name=spec.name,
                    semver=semver,
                    semver_tuple=new_ver,
                    publisher_id=publisher_id,
                    required_scope=required_scope,
                    blast_radius_tier=blast_radius_tier,
                    max_cost_micros=max_cost_micros,
                    description=description,
                    pinned_spec=spec,
                    schema_sha256=schema_sha,
                    handler_code_sha256=code_sha,
                    manifest_sha256=manifest_sha,
                    attested_by_agents=attested_agents,
                    audit_seq=entry.seq,
                    sealed_attestation_proof=sealed,
                )
                t_map[canon_tool] = pin

            settle(self.OP_COST_MICROS)
            return pin

    def verify_registered_kernel_tool(
        self,
        *,
        tenant_id: str,
        actor_subject: str,
        spec: ToolSpec,
        required_scope: str,
        blast_radius_tier: BlastRadiusTier,
        max_cost_micros: int,
        description: str,
        handler: Callable[..., object],
        slash_publisher_on_mismatch: bool = True,
    ) -> PinnedToolSupplyChainManifest:
        """Internal kernel/orchestrator check over authoritative server-owned tool bindings (tenant-isolated slashing)."""
        _validate_tenant_id(tenant_id, "tenant_id")
        _validate_clean_str(actor_subject, "actor_subject", max_len=128)
        _validate_tool_name(spec.name)
        self._ensure_active_key()

        with self._lock:
            pin = self._pins.get(tenant_id, {}).get(spec.name.lower())
            secrets_snap = tuple(self._registered_secrets)
            pub_revoked = pin is not None and self._is_pub_revoked_for_tenant_locked(tenant_id, pin.publisher_id)

        if pin is None:
            raise ToolSupplyChainError(
                f"Tool '{spec.name}' has no attested supply-chain pin for tenant '{tenant_id}' (fail-closed)."
            )
        if pub_revoked:
            raise ToolSupplyChainError(
                f"Publisher '{pin.publisher_id}' for tool '{spec.name}' has been revoked for tenant '{tenant_id}'!"
            )

        try:
            live_manifest_sha, live_schema_sha, live_code_sha = compute_tool_supply_chain_sha256(
                spec=spec,
                semver=pin.semver,
                publisher_id=pin.publisher_id,
                required_scope=required_scope,
                blast_radius_tier=blast_radius_tier,
                max_cost_micros=max_cost_micros,
                description=description,
                handler=handler,
            )
            self._scan_spec_and_description(
                spec=spec,
                description=description,
                publisher_id=pin.publisher_id,
                registered_secrets=secrets_snap,
            )
        except Exception as exc:
            if slash_publisher_on_mismatch:
                self._revoke_and_flag_rug_pull(
                    tenant_id=tenant_id,
                    actor=actor_subject,
                    pin=pin,
                    reason=f"LiveMetadataOrPoisonViolation:{type(exc).__name__}",
                )
            raise ToolRugPullDetectedError(f"Live tool '{spec.name}' failed supply-chain integrity scan: {exc}") from exc

        if (
            not hmac.compare_digest(live_manifest_sha.encode("ascii"), pin.manifest_sha256.encode("ascii"))
            or not hmac.compare_digest(live_schema_sha.encode("ascii"), pin.schema_sha256.encode("ascii"))
            or not hmac.compare_digest(live_code_sha.encode("ascii"), pin.handler_code_sha256.encode("ascii"))
        ):
            if slash_publisher_on_mismatch:
                self._revoke_and_flag_rug_pull(
                    tenant_id=tenant_id,
                    actor=actor_subject,
                    pin=pin,
                    reason="ManifestOrBytecodeDigestDrift",
                )
            raise ToolRugPullDetectedError(
                f"Rug-pull detected on tool '{spec.name}' ({pin.semver}): live schema/description/bytecode "
                f"diverged from attested pin {pin.manifest_sha256[:16]}...!"
            )

        return pin

    def verify_live_tool_integrity(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        spec: ToolSpec,
        required_scope: str,
        blast_radius_tier: BlastRadiusTier,
        max_cost_micros: int,
        description: str,
        handler: Callable[..., object],
        slash_publisher_on_mismatch: bool = True,
        auth_scope: str = "supplychain:verify",
    ) -> PinnedToolSupplyChainManifest:
        """Privileged control-plane pre-invocation check (`supplychain:verify` scope prevents `gateway:invoke` framing!)."""
        _validate_tenant_id(expected_tenant_id)
        _validate_tool_name(spec.name)
        _validate_clean_str(auth_scope, "auth_scope", max_len=64)
        if not isinstance(slash_publisher_on_mismatch, bool):
            raise TypeError("slash_publisher_on_mismatch must be a bool.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=auth_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=1) as settle:
            pin = self.verify_registered_kernel_tool(
                tenant_id=claims.tenant_id,
                actor_subject=claims.subject,
                spec=spec,
                required_scope=required_scope,
                blast_radius_tier=blast_radius_tier,
                max_cost_micros=max_cost_micros,
                description=description,
                handler=handler,
                slash_publisher_on_mismatch=slash_publisher_on_mismatch,
            )
            settle(1)
            return pin

    def _revoke_and_flag_rug_pull(
        self,
        *,
        tenant_id: str,
        actor: str,
        pin: PinnedToolSupplyChainManifest,
        reason: str,
    ) -> None:
        with self._lock:
            self._revoked_publishers_by_tenant.setdefault(tenant_id, set()).add(pin.publisher_id.lower())
        self._audit.append(
            tenant_id=tenant_id,
            actor=actor,
            action="TOOL_SUPPLY_CHAIN_RUG_PULL_BLOCKED",
            details={
                "pinned_manifest_sha256": pin.manifest_sha256,
                "publisher_id": pin.publisher_id,
                "reason": reason[:160],
                "semver": pin.semver,
                "tool_name": pin.tool_name,
            },
        )
        self._containment.record_tenant_anomaly(
            tenant_id=tenant_id,
            reason=f"ToolRugPull:{pin.tool_name}:{reason[:48]}",
        )

    def verify_tool_attestation_proof(
        self,
        *,
        sealed_attestation_proof: str,
        expected_tenant_id: str,
        expected_tool_name: str,
        expected_manifest_sha256: str | None = None,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify ledger anchoring, full details_json claims, and single-use consumption of a tool supply-chain proof."""
        if not isinstance(sealed_attestation_proof, str) or not sealed_attestation_proof:
            raise ToolAttestationProofError("sealed_attestation_proof must be a non-empty string.")
        _validate_tenant_id(expected_tenant_id)
        _validate_tool_name(expected_tool_name)
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise ToolAttestationProofError(f"Kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw = self._keyring.open(
                envelope=sealed_attestation_proof,
                expected_purpose=TOOL_ATTESTATION_PROOF_PURPOSE,
            )
            text = raw.decode("utf-8")
            _precheck_json_nesting_depth(text, 10)
            doc = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise ToolAttestationProofError(f"Tool attestation proof envelope check failed: {exc}") from exc

        if not isinstance(doc, dict):
            raise ToolAttestationProofError("Malformed tool attestation proof JSON.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise ToolAttestationProofError("Tool attestation proof tenant_id mismatch.")
        if not hmac.compare_digest(str(doc.get("tool_name", "")).encode("utf-8"), expected_tool_name.encode("utf-8")):
            raise ToolAttestationProofError("Tool attestation proof tool_name mismatch.")
        if expected_manifest_sha256 is not None and not hmac.compare_digest(
            str(doc.get("manifest_sha256", "")).encode("ascii"),
            expected_manifest_sha256.encode("ascii"),
        ):
            raise ToolAttestationProofError("Tool attestation proof manifest_sha256 mismatch.")

        seq = doc.get("audit_seq")
        entry_hash = doc.get("audit_entry_hash")
        if not _is_strict_int(seq) or int(seq) <= 0 or not _is_hex64(entry_hash):
            raise ToolAttestationProofError("Tool attestation proof missing valid audit_seq or audit_entry_hash.")
        assert isinstance(entry_hash, str)

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise ToolAttestationProofError(f"Audit chain integrity failed: {exc}") from exc
        if int(seq) > len(entries):
            raise ToolAttestationProofError("Tool attestation proof audit_seq exceeds ledger length.")
        ledger_entry = entries[int(seq) - 1]
        if (
            ledger_entry.action != "TOOL_SUPPLY_CHAIN_PINNED"
            or not hmac.compare_digest(ledger_entry.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            or not hmac.compare_digest(
                ledger_entry.actor.encode("utf-8"),
                str(doc.get("actor_subject", "")).encode("utf-8"),
            )
            or not hmac.compare_digest(ledger_entry.entry_hash.encode("ascii"), entry_hash.encode("ascii"))
        ):
            raise ToolAttestationProofError("Tool attestation proof failed ledger hash/tenant/actor check.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 10)
            details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ValueError, json.JSONDecodeError) as exc:
            raise ToolAttestationProofError(f"Corrupted tool supply-chain audit details_json: {exc}") from exc

        if (
            not isinstance(details, dict)
            or details.get("tool_name") != expected_tool_name
            or details.get("semver") != doc.get("semver")
            or details.get("publisher_id") != doc.get("publisher_id")
            or details.get("required_scope") != doc.get("required_scope")
            or details.get("blast_radius_tier") != doc.get("blast_radius_tier")
            or details.get("max_cost_micros") != doc.get("max_cost_micros")
            or details.get("manifest_sha256") != doc.get("manifest_sha256")
            or details.get("schema_sha256") != doc.get("schema_sha256")
            or details.get("handler_code_sha256") != doc.get("handler_code_sha256")
            or details.get("attested_by_agents") != doc.get("attested_by_agents")
        ):
            raise ToolAttestationProofError("Tool attestation proof claims diverge from live audit details_json!")

        with self._lock:
            if int(seq) <= self._evicted_proof_seq_watermark or int(seq) in self._consumed_proof_seqs:
                raise ToolAttestationProofError(f"Replay detected for tool attestation proof at seq={seq}.")
            if consume_once:
                self._consumed_proof_seqs.add(int(seq))
                if len(self._consumed_proof_seqs) > self.MAX_CONSUMED_PROOFS:
                    lowest = min(self._consumed_proof_seqs)
                    self._consumed_proof_seqs.remove(lowest)
                    self._evicted_proof_seq_watermark = max(self._evicted_proof_seq_watermark, lowest)

        return MappingProxyType(doc)
