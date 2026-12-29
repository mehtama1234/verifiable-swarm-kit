"""Zero-Leakage Confidential Context Tokenization & Policy-Gated Sink Detokenization.

Prevents untrusted LLM prompts, sub-agent reasoning loops, and shared memory cells
from ever observing raw confidential tenant values (credentials, PII, financial
accounts, or regulated PHI):
1. Format-Aware Blinded Handle Tokenization (`tokenize_context`):
   - Matches exact dot paths, suffix dot paths (including inside lists-of-objects),
     and leaf field names, replacing classified values with opaque capability handles:
     `{{HANDLE:ctx1:<tenant_tag>:<cls_code>:<handle_id>:<mac_tag>}}`.
   - Uses RFC 5869 HKDF-SHA512 domain-separated subkeys and per-session random
     256-bit salts allocated strictly *after* quota admission (`max_handles_per_tenant`
     & `max_sessions_per_tenant`).
2. Policy-Gated Late-Binding Detokenization (`detokenize_for_approved_sink`):
   - Authenticates caller capability & tenant via `PolicyEngine` *before* touching
     vault state (zero unauthenticated handle-existence oracle).
   - Verifies handle MAC, exact `tenant_id` & `session_id` binding, non-expiry,
     non-revocation, and explicit `target_sink_tool in allowed_sinks` allowlisting.
   - Blocks case-insensitive/partial `{{handle` smuggling in values or mapping keys.
3. Multi-Encoding & Multi-Chunk Sink Output Scrubbing (`scrub_sink_output`):
   - Re-tokenizes active (unexpired, unrevoked) same-session plaintexts back to their
     handle while redacting expired, pruned (via bounded per-tenant historical scrub
     ring), or cross-session secrets to `[REDACTED_CONFIDENTIAL]` without creating
     cross-tenant low-entropy PIN oracles.
   - Scrubs both mapping keys and string leaves across fixed-point percent-unquoting,
     NFKC/Cf-stripped projections, exact `(0, 2, 3)` 3-offset Base64 slices + Base64
     token decoding (including 4-byte PINs & multi-line MIME Base64), 0/1-nibble hex,
     and multi-chunk split outputs across list/dict items.
"""

from __future__ import annotations

import base64
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import math
import re
import secrets
import threading
import time
from types import MappingProxyType
from typing import Callable
import unicodedata
import urllib.parse

from src.guards.wallet_shield import KillSwitchTrippedError, WalletShield
from src.resilience.containment import SelfHealingCoordinator
from src.security.policy import PolicyEngine
from src.telemetry.audit_chain import TamperEvidentAuditLog


_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_FIELD_PATH_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}(?:\.[A-Za-z0-9_-]{1,64}){0,15}$")
_HANDLE_FULL_RE = re.compile(
    r"\{\{HANDLE:ctx1:([0-9a-f]{16}):(SECRET|PII|FIN|PHI):([0-9a-f]{24}):([0-9a-f]{32})\}\}"
)
_HANDLE_ANY_PREFIX_RE = re.compile(r"\{\{\s*handle", re.IGNORECASE)
_B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{6,}={0,2}")
_HEX_CANDIDATE_RE = re.compile(r"[0-9A-Fa-f]{8,}")
_WS_RE = re.compile(r"\s+")
_FORBIDDEN_KEYS = frozenset({"__proto__", "constructor", "prototype"})


class ConfidentialContextError(PermissionError):
    """Base fail-closed error for confidential context operations."""


class ConfidentialContextViolationError(ConfidentialContextError):
    """Raised on cross-tenant, cross-session, cross-sink, expired, or forged handle access."""


class ConfidentialContextQuotaError(ConfidentialContextError):
    """Raised when per-tenant confidential vault handle, session, or payload quotas are exceeded."""


class DataClassification(str, Enum):
    SECRET_CREDENTIAL = "SECRET"
    PII_IDENTIFIER = "PII"
    FINANCIAL_ACCOUNT = "FIN"
    REGULATED_PHI = "PHI"


def _hkdf_sha512(master_secret: bytes, purpose: str) -> bytes:
    salt = b"verifiable-swarm-kit-confidential-ctx-hkdf-v1"
    prk = hmac.new(salt, master_secret, hashlib.sha512).digest()
    info = f"{len(purpose)}:{purpose}".encode("ascii") + b"\x01"
    return hmac.new(prk, info, hashlib.sha512).digest()


def _validate_clean_str(value: object, label: str, *, max_len: int = 128) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise ValueError(f"{label} must be a non-empty string <= {max_len} chars.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{label} cannot contain ASCII control characters.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{label} contains invalid UTF-8 surrogates.") from exc
    return value


def _validate_dict_key(key: object) -> str:
    if not isinstance(key, str) or not key or len(key) > 128:
        raise ValueError("Payload mapping keys must be non-empty strings <= 128 chars.")
    if key in _FORBIDDEN_KEYS or (key.startswith("__") and key.endswith("__")):
        raise ValueError(f"Forbidden prototype/dunder key in confidential payload: {key!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in key):
        raise ValueError("Payload mapping keys cannot contain ASCII control characters.")
    try:
        key.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("Payload mapping key contains invalid UTF-8 surrogates.") from exc
    return key


def _deep_freeze(value: object, *, depth: int, max_depth: int) -> object:
    if depth > max_depth:
        raise ConfidentialContextQuotaError(f"Payload nesting depth exceeds maximum {max_depth}.")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float (NaN/Infinity) is forbidden in governed payloads.")
        return value
    if isinstance(value, str):
        if "\x00" in value:
            raise ValueError("NUL byte is forbidden in governed string values.")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("String value contains invalid UTF-8 surrogates.") from exc
        return value
    if isinstance(value, Mapping):
        frozen_dict: dict[str, object] = {}
        for k, v in value.items():
            clean_k = _validate_dict_key(k)
            frozen_dict[clean_k] = _deep_freeze(v, depth=depth + 1, max_depth=max_depth)
        return MappingProxyType(frozen_dict)
    if isinstance(value, (list, tuple)):
        return tuple(_deep_freeze(item, depth=depth + 1, max_depth=max_depth) for item in value)
    raise TypeError(f"Unsupported value type in confidential payload: {type(value).__name__}")


def _unquote_fixed_point(text: str, *, max_passes: int = 6) -> tuple[str, ...]:
    forms: list[str] = [text]
    cur = text
    for _ in range(max_passes):
        if "%" not in cur:
            break
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        forms.append(nxt)
        cur = nxt
    return tuple(forms)


def _strip_cf_and_nfkc(text: str) -> str:
    norm = unicodedata.normalize("NFKC", text)
    return "".join(
        ch for ch in norm if unicodedata.category(ch) != "Cf" and ord(ch) >= 0x20 and ord(ch) != 0x7F
    )


def _b64_invariants(secret_bytes: bytes) -> tuple[str, ...]:
    """Compute exact bit-aligned 3-offset Base64 invariant slices (for secrets >= 5 bytes)."""
    results: set[str] = set()
    full_b64 = base64.b64encode(secret_bytes).decode("ascii").rstrip("=")
    if len(full_b64) >= 6:
        results.add(full_b64)
        results.add(base64.urlsafe_b64encode(secret_bytes).decode("ascii").rstrip("="))
    start_offsets = (0, 2, 3)
    sec_len = len(secret_bytes)
    for offset in (0, 1, 2):
        padded = (b"\x00" * offset) + secret_bytes
        enc = base64.b64encode(padded).decode("ascii")
        url_enc = base64.urlsafe_b64encode(padded).decode("ascii")
        start_c = start_offsets[offset]
        end_c = (4 * (offset + sec_len)) // 3
        core = enc[start_c:end_c]
        url_core = url_enc[start_c:end_c]
        if len(core) >= 6:
            results.add(core)
        if len(url_core) >= 6:
            results.add(url_core)
    return tuple(sorted(results, key=len, reverse=True))


def _hex_invariants(secret_bytes: bytes) -> tuple[str, ...]:
    """Compute full + 1-nibble-shifted hex substrings for secrets."""
    full_hex = secret_bytes.hex()
    variants: set[str] = set()
    if len(full_hex) >= 8:
        variants.add(full_hex)
    if len(full_hex) >= 8:
        shifted = full_hex[1:-1]
        if len(shifted) >= 6:
            variants.add(shifted)
    return tuple(sorted(variants, key=len, reverse=True))


def _decoded_b64_contains_secret(compact_no_ws: str, secret_bytes_list: Sequence[bytes]) -> bool:
    """Decode candidate Base64 tokens (handling 4-byte PINs at offsets 0/1/2 & MIME wrapping)."""
    if not secret_bytes_list:
        return False
    for match in _B64_CANDIDATE_RE.finditer(compact_no_ws):
        tok = match.group(0).replace("-", "+").replace("_", "/")
        for trim_start in (0, 1, 2, 3):
            sub = tok[trim_start:]
            if len(sub) < 6:
                continue
            rem = len(sub) % 4
            if rem == 1:
                sub = sub[:-1]
            elif rem in (2, 3):
                sub = sub + ("=" * (4 - rem))
            try:
                decoded = base64.b64decode(sub, validate=False)
            except Exception:
                continue
            if not decoded:
                continue
            for sec_b in secret_bytes_list:
                if sec_b in decoded:
                    return True
    return False


@dataclass(frozen=True)
class ConfidentialFieldPolicy:
    """Declares classification, TTL, and approved detokenization sinks for a field."""

    field_path: str
    classification: DataClassification
    allowed_sinks: frozenset[str]
    ttl_seconds: int = 300

    def __post_init__(self) -> None:
        if not isinstance(self.field_path, str) or not _FIELD_PATH_RE.match(self.field_path):
            raise ValueError("field_path must match dot-separated ^[A-Za-z0-9_-]{1,64}$ segments.")
        if not isinstance(self.classification, DataClassification):
            raise TypeError("classification must be a DataClassification.")
        if isinstance(self.allowed_sinks, (set, list, tuple, frozenset)):
            normalized = frozenset(self.allowed_sinks)
        else:
            raise TypeError("allowed_sinks must be a non-empty collection of sink tool names.")
        if not normalized:
            raise ValueError("allowed_sinks cannot be empty.")
        for sink in normalized:
            if not isinstance(sink, str) or not _TOOL_NAME_RE.match(sink):
                raise ValueError(f"Invalid sink tool name in allowed_sinks: {sink!r}")
        object.__setattr__(self, "allowed_sinks", normalized)
        if (
            not isinstance(self.ttl_seconds, int)
            or isinstance(self.ttl_seconds, bool)
            or self.ttl_seconds < 1
            or self.ttl_seconds > 900
        ):
            raise ValueError("ttl_seconds must be an integer in [1, 900].")


@dataclass
class _VaultRecord:
    handle: str
    handle_id: str
    tenant_id: str
    session_id: str
    classification: DataClassification
    allowed_sinks: frozenset[str]
    plaintext: str
    expires_at: float
    revoked: bool = False


@dataclass(frozen=True)
class TokenizedContextResult:
    """Immutable result of tokenizing a tenant payload for zero-leakage swarm reasoning."""

    tenant_id: str
    session_id: str
    redacted_payload: Mapping[str, object]
    issued_handles: tuple[str, ...]
    classification_counts: Mapping[str, int]


class ConfidentialContextBroker:
    """Zero-leakage confidential context vault & sink-bound detokenization broker."""

    MIN_CONFIDENTIAL_VALUE_LEN = 4
    RETIRED_SCRUB_RING_PER_TENANT = 512

    def __init__(
        self,
        *,
        vault_root_secret: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        clock: Callable[[], float] = time.time,
        max_handles_per_tenant: int = 512,
        max_sessions_per_tenant: int = 128,
        max_tracked_tenants: int = 256,
        max_payload_depth: int = 24,
        max_secret_len: int = 4096,
    ) -> None:
        if not isinstance(vault_root_secret, (bytes, bytearray)) or len(vault_root_secret) < 64:
            raise ValueError("vault_root_secret must be at least 64 random bytes.")
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine.")
        if not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if not isinstance(containment, SelfHealingCoordinator):
            raise TypeError("containment must be a SelfHealingCoordinator.")
        if not callable(clock):
            raise TypeError("clock must be callable.")
        for name, val in (
            ("max_handles_per_tenant", max_handles_per_tenant),
            ("max_sessions_per_tenant", max_sessions_per_tenant),
            ("max_tracked_tenants", max_tracked_tenants),
            ("max_payload_depth", max_payload_depth),
            ("max_secret_len", max_secret_len),
        ):
            if not isinstance(val, int) or isinstance(val, bool) or val < 1:
                raise ValueError(f"{name} must be a positive integer.")

        root_copy = bytes(vault_root_secret)
        self._tenant_tag_key = _hkdf_sha512(root_copy, "ctx:tenant-tag-v1")
        self._handle_id_key = _hkdf_sha512(root_copy, "ctx:handle-id-v1")
        self._handle_mac_key = _hkdf_sha512(root_copy, "ctx:handle-mac-v1")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._audit = audit_log
        self._containment = containment
        self._clock = clock
        self._max_handles_per_tenant = max_handles_per_tenant
        self._max_sessions_per_tenant = max_sessions_per_tenant
        self._max_tracked_tenants = max_tracked_tenants
        self._max_payload_depth = max_payload_depth
        self._max_secret_len = max_secret_len

        self._lock = threading.Lock()
        self._last_now: float = 0.0
        self._tenant_records: dict[str, dict[str, _VaultRecord]] = {}
        self._session_salts: dict[tuple[str, str], bytes] = {}
        self._tenant_retired_plaintexts: dict[str, deque[str]] = {}
        self._registered_global_secrets: set[str] = set()

    def _monotonic_now(self) -> float:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw):
            raise ValueError("Clock returned non-finite timestamp.")
        val = float(raw)
        if val < 0.0:
            raise ValueError("Clock timestamp must be non-negative.")
        if val > self._last_now:
            self._last_now = val
        return self._last_now

    def _retire_plaintext_locked(self, tenant_id: str, plaintext: str) -> None:
        ring = self._tenant_retired_plaintexts.get(tenant_id)
        if ring is None:
            if len(self._tenant_retired_plaintexts) >= self._max_tracked_tenants:
                oldest_tid = next(iter(self._tenant_retired_plaintexts))
                del self._tenant_retired_plaintexts[oldest_tid]
            ring = deque(maxlen=self.RETIRED_SCRUB_RING_PER_TENANT)
            self._tenant_retired_plaintexts[tenant_id] = ring
        if plaintext not in ring:
            ring.append(plaintext)

    def register_sensitive_value(self, secret_value: str) -> None:
        """Register a static runtime secret for defense-in-depth multi-encoding output scrubbing."""
        if not isinstance(secret_value, str) or len(secret_value) < 6:
            raise ValueError("Registered runtime secret must be a string of at least 6 characters.")
        if "\x00" in secret_value:
            raise ValueError("Registered runtime secret cannot contain NUL bytes.")
        secret_value.encode("utf-8")
        with self._lock:
            self._registered_global_secrets.add(secret_value)

    def _compute_tenant_tag(self, tenant_id: str) -> str:
        return hmac.new(self._tenant_tag_key, tenant_id.encode("utf-8"), hashlib.sha256).hexdigest()[:16]

    def _compute_handle_mac(
        self,
        *,
        tenant_tag: str,
        cls_code: str,
        handle_id: str,
    ) -> str:
        parts = (tenant_tag, cls_code, handle_id)
        framed = "|".join(f"{len(p)}:{p}" for p in parts).encode("ascii")
        return hmac.new(self._handle_mac_key, framed, hashlib.sha512).hexdigest()[:32]

    def _prune_expired_locked(self, now: float, *, target_tenant: str | None = None) -> None:
        tenants = [target_tenant] if target_tenant is not None else list(self._tenant_records.keys())
        for tid in tenants:
            bucket = self._tenant_records.get(tid)
            if bucket is None:
                continue
            expired_keys = [h for h, rec in bucket.items() if rec.revoked or now > rec.expires_at]
            for h in expired_keys:
                rec = bucket.pop(h)
                self._retire_plaintext_locked(tid, rec.plaintext)
            active_sessions = {rec.session_id for rec in bucket.values()}
            for pair in [p for p in self._session_salts if p[0] == tid and p[1] not in active_sessions]:
                del self._session_salts[pair]
            if not bucket:
                del self._tenant_records[tid]

    def _mint_or_reuse_handle_locked(
        self,
        *,
        tenant_id: str,
        session_id: str,
        policy: ConfidentialFieldPolicy,
        plaintext: str,
        now: float,
    ) -> str:
        self._prune_expired_locked(now, target_tenant=tenant_id)
        if tenant_id not in self._tenant_records:
            self._prune_expired_locked(now, target_tenant=None)
            if len(self._tenant_records) >= self._max_tracked_tenants:
                raise ConfidentialContextQuotaError(
                    f"Maximum tracked confidential tenants ({self._max_tracked_tenants}) reached."
                )
            self._tenant_records[tenant_id] = {}

        bucket = self._tenant_records[tenant_id]
        salt_key = (tenant_id, session_id)
        existing_salt = self._session_salts.get(salt_key)

        if existing_salt is not None:
            sinks_joined = ",".join(sorted(policy.allowed_sinks))
            id_fields = (
                tenant_id,
                session_id,
                policy.classification.value,
                sinks_joined,
                plaintext,
            )
            framed_id = existing_salt + b"|" + "|".join(f"{len(f)}:{f}" for f in id_fields).encode("utf-8")
            handle_id = hmac.new(self._handle_id_key, framed_id, hashlib.sha512).hexdigest()[:24]
            tenant_tag = self._compute_tenant_tag(tenant_id)
            cls_code = policy.classification.value
            mac_tag = self._compute_handle_mac(tenant_tag=tenant_tag, cls_code=cls_code, handle_id=handle_id)
            candidate_handle = f"{{{{HANDLE:ctx1:{tenant_tag}:{cls_code}:{handle_id}:{mac_tag}}}}}"
            existing = bucket.get(candidate_handle)
            new_expiry = now + float(policy.ttl_seconds)
            if existing is not None and not existing.revoked and now <= existing.expires_at:
                existing.expires_at = max(existing.expires_at, new_expiry)
                return candidate_handle

        # Enforce handle & session quotas BEFORE allocating new session salts or vault records!
        if len(bucket) >= self._max_handles_per_tenant:
            raise ConfidentialContextQuotaError(
                f"Per-tenant confidential handle quota ({self._max_handles_per_tenant}) exceeded for '{tenant_id}'."
            )

        if existing_salt is None:
            tenant_session_count = sum(1 for pair in self._session_salts if pair[0] == tenant_id)
            if tenant_session_count >= self._max_sessions_per_tenant:
                raise ConfidentialContextQuotaError(
                    f"Per-tenant confidential session quota ({self._max_sessions_per_tenant}) exceeded for '{tenant_id}'."
                )
            existing_salt = secrets.token_bytes(32)
            self._session_salts[salt_key] = existing_salt

        sinks_joined = ",".join(sorted(policy.allowed_sinks))
        id_fields = (
            tenant_id,
            session_id,
            policy.classification.value,
            sinks_joined,
            plaintext,
        )
        framed_id = existing_salt + b"|" + "|".join(f"{len(f)}:{f}" for f in id_fields).encode("utf-8")
        handle_id = hmac.new(self._handle_id_key, framed_id, hashlib.sha512).hexdigest()[:24]
        tenant_tag = self._compute_tenant_tag(tenant_id)
        cls_code = policy.classification.value
        mac_tag = self._compute_handle_mac(tenant_tag=tenant_tag, cls_code=cls_code, handle_id=handle_id)
        handle_str = f"{{{{HANDLE:ctx1:{tenant_tag}:{cls_code}:{handle_id}:{mac_tag}}}}}"
        new_expiry = now + float(policy.ttl_seconds)

        bucket[handle_str] = _VaultRecord(
            handle=handle_str,
            handle_id=handle_id,
            tenant_id=tenant_id,
            session_id=session_id,
            classification=policy.classification,
            allowed_sinks=policy.allowed_sinks,
            plaintext=plaintext,
            expires_at=new_expiry,
            revoked=False,
        )
        return handle_str

    @staticmethod
    def _match_field_policy(
        child_path: str,
        leaf_key: str,
        dotted_policies: Sequence[tuple[str, ConfidentialFieldPolicy]],
        leaf_policies: Mapping[str, ConfidentialFieldPolicy],
    ) -> ConfidentialFieldPolicy | None:
        for dotted_path, fp in dotted_policies:
            if child_path == dotted_path or child_path.endswith("." + dotted_path):
                return fp
        return leaf_policies.get(leaf_key)

    def tokenize_context(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        payload: Mapping[str, object],
        field_policies: Sequence[ConfidentialFieldPolicy],
        required_scope: str = "context:tokenize",
    ) -> TokenizedContextResult:
        """Tokenize classified fields into zero-leakage opaque capability handles."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        if not isinstance(session_id, str) or not _SESSION_ID_RE.match(session_id):
            raise ValueError("session_id must match ^[A-Za-z0-9._:-]{1,128}$.")
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(payload, Mapping):
            raise TypeError("payload must be a mapping.")
        if (
            not isinstance(field_policies, Sequence)
            or isinstance(field_policies, (str, bytes))
            or len(field_policies) == 0
        ):
            raise ValueError("field_policies must be a non-empty sequence of ConfidentialFieldPolicy.")

        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        seen_paths: set[str] = set()
        dotted_list: list[tuple[str, ConfidentialFieldPolicy]] = []
        leaf_policies: dict[str, ConfidentialFieldPolicy] = {}
        for fp in field_policies:
            if not isinstance(fp, ConfidentialFieldPolicy):
                raise TypeError("All field_policies items must be ConfidentialFieldPolicy instances.")
            if fp.field_path in seen_paths:
                raise ValueError(f"Duplicate ConfidentialFieldPolicy for '{fp.field_path}'.")
            seen_paths.add(fp.field_path)
            if "." in fp.field_path:
                dotted_list.append((fp.field_path, fp))
            else:
                leaf_policies[fp.field_path] = fp
        # Match most-specific (longest) dotted suffix first
        dotted_list.sort(key=lambda item: len(item[0]), reverse=True)

        _deep_freeze(payload, depth=0, max_depth=self._max_payload_depth)

        issued_handles: list[str] = []
        cls_counts: dict[str, int] = {}

        with self._lock:
            now = self._monotonic_now()

            def _transform(node: object, current_path: str, depth: int) -> object:
                if depth > self._max_payload_depth:
                    raise ConfidentialContextQuotaError(
                        f"Payload nesting depth exceeds maximum {self._max_payload_depth}."
                    )
                if isinstance(node, Mapping):
                    out: dict[str, object] = {}
                    for k, v in node.items():
                        clean_k = _validate_dict_key(k)
                        if _HANDLE_ANY_PREFIX_RE.search(clean_k):
                            raise ValueError("Mapping keys cannot contain '{{HANDLE' markers.")
                        child_path = f"{current_path}.{clean_k}" if current_path else clean_k
                        matched_policy = self._match_field_policy(
                            child_path,
                            clean_k,
                            dotted_list,
                            leaf_policies,
                        )
                        if matched_policy is not None:
                            if not isinstance(v, str):
                                raise ValueError(
                                    f"Classified field '{child_path}' must hold a string value, got {type(v).__name__}."
                                )
                            if len(v) < self.MIN_CONFIDENTIAL_VALUE_LEN or len(v) > self._max_secret_len:
                                raise ValueError(
                                    f"Classified field '{child_path}' length must be in "
                                    f"[{self.MIN_CONFIDENTIAL_VALUE_LEN}, {self._max_secret_len}]."
                                )
                            if "\x00" in v or _HANDLE_ANY_PREFIX_RE.search(v):
                                raise ValueError(
                                    f"Classified field '{child_path}' contains forbidden NUL or nested HANDLE marker."
                                )
                            handle = self._mint_or_reuse_handle_locked(
                                tenant_id=claims.tenant_id,
                                session_id=session_id,
                                policy=matched_policy,
                                plaintext=v,
                                now=now,
                            )
                            issued_handles.append(handle)
                            code = matched_policy.classification.value
                            cls_counts[code] = cls_counts.get(code, 0) + 1
                            out[clean_k] = handle
                        else:
                            out[clean_k] = _transform(v, child_path, depth + 1)
                    return MappingProxyType(out)
                if isinstance(node, (list, tuple)):
                    return tuple(_transform(item, current_path, depth + 1) for item in node)
                return node

            redacted = _transform(payload, "", 0)

        assert isinstance(redacted, Mapping)
        self._audit.append(
            tenant_id=claims.tenant_id,
            actor=claims.subject,
            action="CONFIDENTIAL_CONTEXT_TOKENIZED",
            details={
                "classification_counts": cls_counts,
                "handle_count": len(issued_handles),
                "session_id": session_id,
            },
        )
        return TokenizedContextResult(
            tenant_id=claims.tenant_id,
            session_id=session_id,
            redacted_payload=redacted,
            issued_handles=tuple(issued_handles),
            classification_counts=MappingProxyType(cls_counts),
        )

    def _record_violation(
        self,
        *,
        tenant_id: str,
        actor: str,
        session_id: str,
        target_sink_tool: str,
        reason: str,
    ) -> None:
        self._audit.append(
            tenant_id=tenant_id,
            actor=actor,
            action="CONFIDENTIAL_DETOKENIZE_BLOCKED",
            details={
                "reason": reason,
                "session_id": session_id,
                "target_sink_tool": target_sink_tool,
            },
        )
        self._containment.record_tenant_anomaly(
            tenant_id=tenant_id,
            reason=f"ConfidentialContextViolation:{reason}",
        )

    def detokenize_for_approved_sink(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        target_sink_tool: str,
        arguments: Mapping[str, object],
        required_scope: str = "context:detokenize",
    ) -> Mapping[str, object]:
        """Detokenize opaque handles ONLY for an authorized, schema-approved sink tool."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        if not isinstance(session_id, str) or not _SESSION_ID_RE.match(session_id):
            raise ValueError("session_id must match ^[A-Za-z0-9._:-]{1,128}$.")
        if not isinstance(target_sink_tool, str) or not _TOOL_NAME_RE.match(target_sink_tool):
            raise ValueError("target_sink_tool must match ^[A-Za-z0-9._:-]{1,64}$.")
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(arguments, Mapping):
            raise TypeError("arguments must be a mapping.")

        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        _deep_freeze(arguments, depth=0, max_depth=self._max_payload_depth)
        expected_tenant_tag = self._compute_tenant_tag(claims.tenant_id)
        resolved_handle_ids: list[str] = []

        with self._lock:
            now = self._monotonic_now()
            tenant_bucket = self._tenant_records.get(claims.tenant_id, {})

            def _resolve_str(text: str) -> str:
                any_prefix_matches = list(_HANDLE_ANY_PREFIX_RE.finditer(text))
                if not any_prefix_matches:
                    return text

                matches = list(_HANDLE_FULL_RE.finditer(text))
                if len(matches) != len(any_prefix_matches):
                    raise ConfidentialContextViolationError("MALFORMED_HANDLE_SYNTAX")

                pieces: list[str] = []
                cursor = 0
                for match in matches:
                    full_handle = match.group(0)
                    t_tag, cls_code, h_id, mac_hex = match.groups()
                    expected_mac = self._compute_handle_mac(
                        tenant_tag=t_tag,
                        cls_code=cls_code,
                        handle_id=h_id,
                    )
                    if not hmac.compare_digest(mac_hex.encode("ascii"), expected_mac.encode("ascii")):
                        raise ConfidentialContextViolationError("HANDLE_MAC_FORGERY")
                    if not hmac.compare_digest(t_tag.encode("ascii"), expected_tenant_tag.encode("ascii")):
                        raise ConfidentialContextViolationError("CROSS_TENANT_HANDLE_SUBSTITUTION")

                    rec = tenant_bucket.get(full_handle)
                    if rec is None:
                        raise ConfidentialContextViolationError("UNKNOWN_OR_PURGED_HANDLE")
                    if rec.revoked:
                        raise ConfidentialContextViolationError("REVOKED_HANDLE")
                    if now > rec.expires_at:
                        raise ConfidentialContextViolationError("EXPIRED_HANDLE")
                    if not hmac.compare_digest(
                        rec.session_id.encode("utf-8"),
                        session_id.encode("utf-8"),
                    ):
                        raise ConfidentialContextViolationError("CROSS_SESSION_HANDLE_REPLAY")
                    if target_sink_tool not in rec.allowed_sinks:
                        raise ConfidentialContextViolationError(
                            f"UNAUTHORIZED_SINK_TOOL:{target_sink_tool}"
                        )

                    pieces.append(text[cursor : match.start()])
                    pieces.append(rec.plaintext)
                    resolved_handle_ids.append(h_id)
                    cursor = match.end()
                pieces.append(text[cursor:])
                return "".join(pieces)

            def _resolve_node(node: object, depth: int) -> object:
                if depth > self._max_payload_depth:
                    raise ConfidentialContextQuotaError("Payload depth exceeded.")
                if isinstance(node, str):
                    return _resolve_str(node)
                if isinstance(node, Mapping):
                    out_map: dict[str, object] = {}
                    for k, v in node.items():
                        clean_k = _validate_dict_key(k)
                        if _HANDLE_ANY_PREFIX_RE.search(clean_k):
                            raise ConfidentialContextViolationError("HANDLE_SMUGGLED_IN_MAPPING_KEY")
                        out_map[clean_k] = _resolve_node(v, depth + 1)
                    return MappingProxyType(out_map)
                if isinstance(node, (list, tuple)):
                    return tuple(_resolve_node(item, depth + 1) for item in node)
                return node

            try:
                detokenized = _resolve_node(arguments, 0)
            except ConfidentialContextViolationError as exc:
                reason_code = str(exc)
            else:
                reason_code = ""

        if reason_code:
            self._record_violation(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                session_id=session_id,
                target_sink_tool=target_sink_tool,
                reason=reason_code,
            )
            raise ConfidentialContextViolationError(
                f"Confidential detokenization denied ({reason_code}) for sink '{target_sink_tool}'."
            )

        assert isinstance(detokenized, Mapping)
        if resolved_handle_ids:
            self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="CONFIDENTIAL_CONTEXT_DETOKENIZED_FOR_SINK",
                details={
                    "handle_count": len(resolved_handle_ids),
                    "session_id": session_id,
                    "target_sink_tool": target_sink_tool,
                },
            )
        return detokenized

    def scrub_sink_output(
        self,
        *,
        expected_tenant_id: str,
        session_id: str,
        raw_output: object,
    ) -> object:
        """Re-tokenize active session plaintexts and scrub encoded/split/expired secrets without cross-tenant oracles."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        if not isinstance(session_id, str) or not _SESSION_ID_RE.match(session_id):
            raise ValueError("session_id must match ^[A-Za-z0-9._:-]{1,128}$.")

        frozen = _deep_freeze(raw_output, depth=0, max_depth=self._max_payload_depth)

        with self._lock:
            now = self._monotonic_now()
            session_exact_to_handle: list[tuple[str, str]] = []
            # Scope vault plaintexts strictly to expected_tenant_id (+ global runtime secrets)
            # to eliminate cross-tenant low-entropy PIN scrubbing oracles!
            tenant_and_global_secrets: set[str] = set(self._registered_global_secrets)

            retired = self._tenant_retired_plaintexts.get(expected_tenant_id)
            if retired:
                tenant_and_global_secrets.update(retired)

            tenant_bucket = self._tenant_records.get(expected_tenant_id, {})
            for rec in tenant_bucket.values():
                tenant_and_global_secrets.add(rec.plaintext)
                if rec.session_id == session_id and not rec.revoked and now <= rec.expires_at:
                    session_exact_to_handle.append((rec.plaintext, rec.handle))

        if not tenant_and_global_secrets:
            return frozen

        session_exact_to_handle.sort(key=lambda pair: len(pair[0]), reverse=True)
        sorted_secrets = sorted(tenant_and_global_secrets, key=len, reverse=True)
        secret_bytes_list = tuple(s.encode("utf-8") for s in sorted_secrets)

        b64_markers: list[str] = []
        hex_markers: list[str] = []
        for sec_b in secret_bytes_list:
            b64_markers.extend(_b64_invariants(sec_b))
            hex_markers.extend(m.lower() for m in _hex_invariants(sec_b))

        scrub_events = 0
        residual_strings_for_multichunk: list[str] = []

        def _contains_any_secret_projection(candidate: str) -> bool:
            for form in _unquote_fixed_point(candidate):
                nfkc_clean = _strip_cf_and_nfkc(form)
                no_ws = _WS_RE.sub("", nfkc_clean)
                for sec in sorted_secrets:
                    if sec in form or sec in nfkc_clean or sec in no_ws:
                        return True
                for bm in b64_markers:
                    if bm in no_ws:
                        return True
                low_no_ws = no_ws.lower()
                for hm in hex_markers:
                    if hm in low_no_ws:
                        return True
                if _decoded_b64_contains_secret(no_ws, secret_bytes_list):
                    return True
                for hx_m in _HEX_CANDIDATE_RE.finditer(low_no_ws):
                    hx = hx_m.group(0)
                    for shift in (0, 1):
                        sub_h = hx[shift:]
                        if len(sub_h) % 2 == 1:
                            sub_h = sub_h[:-1]
                        if len(sub_h) < 8:
                            continue
                        try:
                            dec_h = bytes.fromhex(sub_h)
                        except ValueError:
                            continue
                        for sb in secret_bytes_list:
                            if sb in dec_h:
                                return True
            return False

        def _scrub_string(text: str, *, is_key: bool = False) -> str:
            nonlocal scrub_events
            updated = text
            if not is_key:
                for plain, handle in session_exact_to_handle:
                    if plain in updated:
                        updated = updated.replace(plain, handle)
                        scrub_events += 1
            for secret in sorted_secrets:
                if secret in updated:
                    replacement = "[REDACTED_CONFIDENTIAL_KEY]" if is_key else "[REDACTED_CONFIDENTIAL]"
                    updated = updated.replace(secret, replacement)
                    scrub_events += 1

            # Strip legitimately re-tokenized {{HANDLE:ctx1:...}} tags before scanning projections
            stripped_for_scan = _HANDLE_FULL_RE.sub("", updated)
            if _contains_any_secret_projection(stripped_for_scan):
                scrub_events += 1
                return "[REDACTED_CONFIDENTIAL_KEY]" if is_key else "[REDACTED_CONFIDENTIAL_ENCODED]"

            residual_strings_for_multichunk.append(stripped_for_scan)
            return updated

        def _walk(node: object, depth: int) -> object:
            if depth > self._max_payload_depth:
                raise ConfidentialContextQuotaError("Output depth exceeded.")
            if isinstance(node, str):
                return _scrub_string(node, is_key=False)
            if isinstance(node, Mapping):
                new_map: dict[str, object] = {}
                for idx, (k, v) in enumerate(node.items()):
                    clean_k = _scrub_string(k, is_key=True)
                    if clean_k in new_map:
                        clean_k = f"{clean_k}_{idx}"
                    new_map[clean_k] = _walk(v, depth + 1)
                return MappingProxyType(new_map)
            if isinstance(node, tuple):
                return tuple(_walk(item, depth + 1) for item in node)
            return node

        scrubbed = _walk(frozen, 0)

        # Multi-chunk split-exfiltration scan across joined residual keys & leaves
        if len(residual_strings_for_multichunk) > 1:
            joined_concat = "".join(residual_strings_for_multichunk)
            if _contains_any_secret_projection(joined_concat):
                scrub_events += 1

                def _redact_all_strings(node: object) -> object:
                    if isinstance(node, str):
                        return "[REDACTED_MULTICHUNK_CONFIDENTIAL]"
                    if isinstance(node, Mapping):
                        return MappingProxyType(
                            {
                                (f"redacted_key_{i}" if k != _scrub_string(k, is_key=True) else k): _redact_all_strings(v)
                                for i, (k, v) in enumerate(node.items())
                            }
                        )
                    if isinstance(node, tuple):
                        return tuple(_redact_all_strings(item) for item in node)
                    return node

                scrubbed = _redact_all_strings(scrubbed)

        if scrub_events > 0:
            self._audit.append(
                tenant_id=expected_tenant_id,
                actor="confidential-context-broker",
                action="CONFIDENTIAL_OUTPUT_SCRUBBED",
                details={
                    "scrub_count": scrub_events,
                    "session_id": session_id,
                },
            )
        return scrubbed

    def revoke_session_handles(self, *, tenant_id: str, session_id: str) -> int:
        """Immediately revoke all handles issued to `(tenant_id, session_id)`."""
        _validate_clean_str(tenant_id, "tenant_id", max_len=128)
        if not isinstance(session_id, str) or not _SESSION_ID_RE.match(session_id):
            raise ValueError("session_id must match ^[A-Za-z0-9._:-]{1,128}$.")
        revoked_count = 0
        with self._lock:
            bucket = self._tenant_records.get(tenant_id, {})
            for rec in bucket.values():
                if rec.session_id == session_id and not rec.revoked:
                    rec.revoked = True
                    self._retire_plaintext_locked(tenant_id, rec.plaintext)
                    revoked_count += 1
            self._session_salts.pop((tenant_id, session_id), None)
        if revoked_count > 0:
            self._audit.append(
                tenant_id=tenant_id,
                actor="confidential-context-broker",
                action="CONFIDENTIAL_SESSION_HANDLES_REVOKED",
                details={"revoked_count": revoked_count, "session_id": session_id},
            )
        return revoked_count

    def revoke_tenant_handles(self, tenant_id: str) -> int:
        """Immediately revoke all handles issued to `tenant_id`."""
        _validate_clean_str(tenant_id, "tenant_id", max_len=128)
        revoked_count = 0
        with self._lock:
            bucket = self._tenant_records.get(tenant_id, {})
            for rec in bucket.values():
                if not rec.revoked:
                    rec.revoked = True
                    self._retire_plaintext_locked(tenant_id, rec.plaintext)
                    revoked_count += 1
            for pair in [p for p in self._session_salts if p[0] == tenant_id]:
                del self._session_salts[pair]
        if revoked_count > 0:
            self._audit.append(
                tenant_id=tenant_id,
                actor="confidential-context-broker",
                action="CONFIDENTIAL_TENANT_HANDLES_REVOKED",
                details={"revoked_count": revoked_count},
            )
        return revoked_count
