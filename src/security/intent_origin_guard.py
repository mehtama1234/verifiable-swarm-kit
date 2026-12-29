"""Phase 18 (North Star 9.0): Cryptographic User-Intent Origin Binding & Goal-Hijack Guard.

Prevents indirect semantic goal hijacking, confused-deputy parameter tampering, sub-agent
intent amplification, negative-amount quota refunds, path-prefix traversal escapes, and
post-revocation mandate reuse:
1. Signed Root User-Intent Origin Mandates (`mint_root_intent_mandate`):
   - Mints an `HMAC-SHA512` `CryptoAgileKeyRing`-sealed, ledger-anchored user-intent
     mandate (`security:intent-mandate-envelope-v1`) binding `tenant_id`, `session_id`,
     `origin_principal` (enforcing Principal-vs-Executor Separation of Duties),
     `designated_agents`, `allowed_tools`, `max_invocations`, optional quantitative
     `value_arg_name` + `max_cumulative_value_micros`, `allow_unconstrained_args`, and
     typed `IntentParamConstraint` predicates (`EXACT_VALUE`, `ALLOWLIST_VALUES`,
     `INT_RANGE`, `PREFIX_MATCH`).
2. Algebraic Sub-Agent Intent Attenuation (`attenuate_intent_mandate`):
   - Proves mathematical subset inclusion `Accept(child) <= Accept(parent)` across tool sets,
     TTLs, invocation ceilings, quantitative value ceilings, closed-world argument flags,
     and parameter constraints (disjoint `bool` vs `int` typing, range inclusion, and
     traversal-free prefix narrowing).
   - Enforces shared ancestor quota accounting (preventing sibling fan-out amplification)
     and instantaneous ancestor-to-descendant cascade revocation (`revoke_intent_mandate`).
3. Pre-Execution Intent Authorization & Single-Use Proof (`authorize_tool_against_intent`,
   `verify_intent_compliance_proof` — `security:intent-origin-v1`).
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import json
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
from src.security.ai_firewall import FirewallBlockedError, _precheck_json_nesting_depth
from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError, KeyLifecycleError, KeyState
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


INTENT_MANDATE_ENVELOPE_PURPOSE = "security:intent-mandate-envelope-v1"
INTENT_COMPLIANCE_PROOF_PURPOSE = "security:intent-origin-v1"

MAX_TRACKED_TENANTS = 256
MAX_MANDATES_PER_TENANT = 512
MAX_REVOKED_MANDATES_PER_TENANT = 4_096
MAX_DELEGATION_DEPTH = 8
MAX_TOOLS_PER_MANDATE = 64
MAX_DESIGNATED_AGENTS = 64
MAX_CONSTRAINTS_PER_MANDATE = 64
MAX_ALLOWLIST_ITEMS = 64
MAX_ARG_TOTAL_CHARS = 65_536

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_PARAM_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_TENANT_KEY_ALIASES = frozenset(
    {
        "tenantid",
        "tid",
        "ownertenant",
        "ownertenantid",
        "sourcetenant",
        "sourcetenantid",
        "targettenant",
        "targettenantid",
    }
)
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class IntentOriginError(PermissionError):
    """Base fail-closed exception for cryptographic user-intent origin verification."""


class IntentGoalHijackError(IntentOriginError):
    """Raised when an invocation violates tool, argument, prefix, or cumulative value constraints."""


class IntentAttenuationViolationError(IntentOriginError):
    """Raised when a child intent mandate attempts to widen any authority of its parent mandate."""


class IntentMandateRevokedOrExpiredError(IntentOriginError):
    """Raised when an intent mandate or any of its ancestors is expired, revoked, or exhausted."""


class IntentComplianceProofError(IntentOriginError):
    """Raised when an intent mandate token or `security:intent-origin-v1` proof is forged or replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise IntentComplianceProofError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _validate_clean_str(value: object, label: str, *, max_len: int = 512, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or len(value) > max_len or (not allow_empty and not value):
        raise ValueError(f"{label} must be a {'string' if allow_empty else 'non-empty string'} <= {max_len} chars.")
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise ValueError(f"{label} contains forbidden control characters.")
        if unicodedata.category(ch) == "Cf":
            raise IntentOriginError(f"{label} contains forbidden Unicode format/BiDi character.")
    value.encode("utf-8")
    return value


def _validate_tenant_id(value: object, label: str = "expected_tenant_id") -> str:
    clean = _validate_clean_str(value, label, max_len=128)
    if "|" in clean:
        raise ValueError(f"{label} cannot contain '|'.")
    return clean


def _unquote_fixed_point(text: str, max_passes: int = 6) -> str:
    cur = text
    for _ in range(max_passes):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _typed_scalar_tag(val: object) -> tuple[str, bool | int | str]:
    """Disjoint type tag so Python `True == 1` / `False == 0` never collide in exact/allowlist checks."""
    if isinstance(val, bool):
        return ("bool", val)
    if _is_strict_int(val):
        assert isinstance(val, int)
        return ("int", val)
    if isinstance(val, str):
        _validate_clean_str(val, "constraint scalar", max_len=512, allow_empty=True)
        return ("str", val)
    raise TypeError("Constraint scalar values must be bool, strict int, or clean str (floats forbidden).")


def _validate_safe_prefix_or_target(text: str, *, is_prefix: bool) -> str:
    label = "prefix" if is_prefix else "prefix-matched argument"
    clean = _validate_clean_str(text, label, max_len=512)
    if unicodedata.normalize("NFKC", clean) != clean:
        raise IntentGoalHijackError(f"Non-NFKC compatibility/fullwidth characters forbidden in {label}.")
    unq = _unquote_fixed_point(clean)
    if unicodedata.normalize("NFKC", unq) != unq:
        raise IntentGoalHijackError(f"URL-encoded non-NFKC characters forbidden in {label}.")
    for probe in (clean, unq):
        if "\\" in probe:
            raise IntentGoalHijackError(f"Backslash path separator forbidden in {label}.")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch) == "Cf" for ch in probe):
            raise IntentGoalHijackError(f"Encoded control or Unicode Cf character forbidden in {label}.")
        if "/" in probe:
            parts = probe.split("/")
            # Leading '/' produces parts[0] == '', trailing '/' produces parts[-1] == ''; interior '' is '//' collapse.
            for idx, seg in enumerate(parts):
                if seg in (".", ".."):
                    raise IntentGoalHijackError(f"Relative dot-segment traversal forbidden in {label}.")
                if seg == "" and 0 < idx < (len(parts) - 1):
                    raise IntentGoalHijackError(f"Empty '//' path-collapse segment forbidden in {label}.")
        elif ".." in probe:
            raise IntentGoalHijackError(f"'..' traversal sequence forbidden in {label}.")
    if clean != unq and ("/" in unq or ".." in unq):
        raise IntentGoalHijackError(f"URL-encoded slash or dot traversal forbidden in {label}.")
    return clean


def _prefix_matches_safely(prefix: str, candidate: str) -> bool:
    _validate_safe_prefix_or_target(prefix, is_prefix=True)
    clean_cand = _validate_safe_prefix_or_target(candidate, is_prefix=False)
    if not clean_cand.startswith(prefix):
        return False
    # Unconditionally enforce '/' segment boundary on path-like prefixes lacking trailing '/' or ':'
    # so '/dir/app' NEVER matches sibling leaf '/dir/apple' or '/dir/apple/x' (preserving transitivity!).
    if "/" in prefix and not prefix.endswith(("/", ":")) and len(clean_cand) > len(prefix):
        if clean_cand[len(prefix)] != "/":
            return False
    return True


def _b64_invariants(raw: bytes) -> tuple[str, ...]:
    out: list[str] = []
    for pad in (b"", b"X", b"XX"):
        enc = base64.b64encode(pad + raw).decode("ascii")
        s = 0 if len(pad) == 0 else 4
        e = len(enc) - (4 if len(enc) % 4 != 0 or enc.endswith("=") else 0)
        core = enc[s:e]
        if len(core) >= 8:
            out.append(core)
            out.append(core.replace("+", "-").replace("/", "_"))
    return tuple(dict.fromkeys(out))


def _scan_intent_buckets(
    buckets: Sequence[Sequence[str]],
    *,
    registered_secrets: Sequence[str],
    context_label: str,
) -> None:
    secret_bytes_list = [s.encode("utf-8") for s in registered_secrets]
    for strings in buckets:
        if not strings:
            continue
        seq_list = list(strings)
        orderings = [seq_list, list(reversed(seq_list)), sorted(seq_list)]
        blobs: list[str] = []
        for ord_seq in orderings:
            blobs.append(" ".join(ord_seq))
            blobs.append("".join(ord_seq))

        for candidate_blob in dict.fromkeys(blobs):
            if any(unicodedata.category(ch) == "Cf" for ch in candidate_blob):
                raise IntentOriginError(f"Unicode format/BiDi character blocked in {context_label}.")
            unq = _unquote_fixed_point(candidate_blob)
            if any(unicodedata.category(ch) == "Cf" for ch in unq):
                raise IntentOriginError(f"URL-encoded Unicode format/BiDi character blocked in {context_label}.")
            nfkc = unicodedata.normalize("NFKC", unq)
            if (
                _detect_prompt_poisoning(candidate_blob) is not None
                or _detect_prompt_poisoning(unq) is not None
                or _detect_prompt_poisoning(nfkc) is not None
            ):
                raise IntentOriginError(f"Prompt-injection worm blocked in {context_label}.")

            no_ws = _WS_RE.sub("", nfkc)
            low_no_ws = no_ws.lower()
            hex_collapsed = _NON_HEX_RE.sub("", low_no_ws)
            b64_collapsed = _NON_B64_RE.sub("", no_ws)

            for spat in _HIGH_CONF_SECRET_PATTERNS:
                if spat.search(nfkc):
                    raise IntentOriginError(f"Credential pattern blocked in {context_label}.")
            for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                if sec in candidate_blob or sec in unq or sec in nfkc or sec in no_ws:
                    raise IntentOriginError(f"Registered runtime secret blocked in {context_label}.")
                sec_hex = sec_b.hex()
                if len(sec_hex) >= 10 and (
                    sec_hex in low_no_ws
                    or sec_hex[1:-1] in low_no_ws
                    or sec_hex in hex_collapsed
                    or sec_hex[1:-1] in hex_collapsed
                ):
                    raise IntentOriginError(f"Hex-encoded runtime secret blocked in {context_label}.")
                for bm in _b64_invariants(sec_b):
                    if bm in no_ws or bm in b64_collapsed:
                        raise IntentOriginError(f"Base64-encoded runtime secret blocked in {context_label}.")

            b64_candidates = [m.group(0) for m in _B64_TOKEN_RE.finditer(no_ws)]
            if len(b64_collapsed) >= 12:
                if len(b64_collapsed) <= 8_192:
                    b64_candidates.append(b64_collapsed)
                else:
                    for offset in range(0, len(b64_collapsed), 4_096):
                        b64_candidates.append(b64_collapsed[offset : offset + 8_192])

            for cand in b64_candidates:
                tok = cand.replace("-", "+").replace("_", "/")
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
                            raise IntentOriginError(f"Decoded Base64 runtime secret blocked in {context_label}.")
                    dec_text = dec.decode("utf-8", errors="ignore")
                    if dec_text:
                        for spat in _HIGH_CONF_SECRET_PATTERNS:
                            if spat.search(dec_text):
                                raise IntentOriginError(f"Decoded Base64 credential pattern blocked in {context_label}.")
                        if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                            raise IntentOriginError(f"Decoded Base64 prompt worm blocked in {context_label}.")


def _collect_and_freeze_args(
    value: object,
    *,
    expected_tenant_id: str,
    key_bucket: list[str],
    val_bucket: list[str],
    kv_bucket: list[str],
    char_counter: list[int],
    depth: int = 0,
) -> object:
    if depth > 24:
        raise IntentOriginError("Argument nesting depth exceeds maximum bound (24).")
    if value is None or isinstance(value, bool):
        return value
    if _is_strict_int(value):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float forbidden in intent arguments.")
        return value
    if isinstance(value, str):
        _validate_clean_str(value, "argument string", max_len=8_192, allow_empty=True)
        char_counter[0] += len(value)
        if char_counter[0] > MAX_ARG_TOTAL_CHARS:
            raise IntentOriginError(f"Total argument characters exceed {MAX_ARG_TOTAL_CHARS}.")
        val_bucket.append(value)
        kv_bucket.append(value)
        return value
    if isinstance(value, (list, tuple)):
        if len(value) > 256:
            raise IntentOriginError("List argument exceeds 256 elements.")
        return tuple(
            _collect_and_freeze_args(
                item,
                expected_tenant_id=expected_tenant_id,
                key_bucket=key_bucket,
                val_bucket=val_bucket,
                kv_bucket=kv_bucket,
                char_counter=char_counter,
                depth=depth + 1,
            )
            for item in value
        )
    if isinstance(value, Mapping):
        if len(value) > 128:
            raise IntentOriginError("Mapping argument exceeds 128 keys.")
        frozen_dict: dict[str, object] = {}
        for k in sorted(value.keys(), key=lambda x: str(x)):
            if not isinstance(k, str):
                raise TypeError("Argument mapping keys must be strings.")
            _validate_clean_str(k, "argument key", max_len=128)
            char_counter[0] += len(k)
            if char_counter[0] > MAX_ARG_TOTAL_CHARS:
                raise IntentOriginError(f"Total argument characters exceed {MAX_ARG_TOTAL_CHARS}.")
            key_bucket.append(k)
            kv_bucket.append(k)
            raw_v = value[k]
            norm_k = re.sub(r"[^a-z0-9]", "", k.lower())
            if norm_k in _TENANT_KEY_ALIASES or norm_k.endswith(("tenantid", "tenant")):
                if not isinstance(raw_v, str) or raw_v != expected_tenant_id:
                    raise IntentGoalHijackError(
                        f"Cross-tenant or non-string tenant alias '{k}' rejected in intent arguments."
                    )
            frozen_dict[k] = _collect_and_freeze_args(
                raw_v,
                expected_tenant_id=expected_tenant_id,
                key_bucket=key_bucket,
                val_bucket=val_bucket,
                kv_bucket=kv_bucket,
                char_counter=char_counter,
                depth=depth + 1,
            )
        return MappingProxyType(frozen_dict)
    raise TypeError(f"Unsupported argument value type: {type(value).__name__}")


class IntentConstraintKind(Enum):
    EXACT_VALUE = "EXACT_VALUE"
    ALLOWLIST_VALUES = "ALLOWLIST_VALUES"
    INT_RANGE = "INT_RANGE"
    PREFIX_MATCH = "PREFIX_MATCH"


@dataclass(frozen=True)
class IntentParamConstraint:
    """Typed algebraic constraint over a single tool parameter."""

    param_name: str
    kind: IntentConstraintKind
    required: bool = True
    exact_value: bool | int | str | None = None
    allowed_values: tuple[bool | int | str, ...] = ()
    min_int: int | None = None
    max_int: int | None = None
    prefix: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.param_name, str) or not _PARAM_NAME_RE.match(self.param_name):
            raise ValueError("param_name must match ^[A-Za-z_][A-Za-z0-9_.-]{0,63}$.")
        if not isinstance(self.kind, IntentConstraintKind):
            raise TypeError("kind must be an IntentConstraintKind.")
        if not isinstance(self.required, bool):
            raise TypeError("required must be a bool.")

        if self.kind == IntentConstraintKind.EXACT_VALUE:
            if self.exact_value is None:
                raise ValueError("EXACT_VALUE constraint requires exact_value.")
            _typed_scalar_tag(self.exact_value)
            if self.allowed_values or self.min_int is not None or self.max_int is not None or self.prefix is not None:
                raise ValueError("EXACT_VALUE constraint cannot set other predicate fields.")
        elif self.kind == IntentConstraintKind.ALLOWLIST_VALUES:
            if not isinstance(self.allowed_values, tuple):
                object.__setattr__(self, "allowed_values", tuple(self.allowed_values))
            if not self.allowed_values or len(self.allowed_values) > MAX_ALLOWLIST_ITEMS:
                raise ValueError(f"ALLOWLIST_VALUES must have 1..{MAX_ALLOWLIST_ITEMS} items.")
            for item in self.allowed_values:
                _typed_scalar_tag(item)
            if self.exact_value is not None or self.min_int is not None or self.max_int is not None or self.prefix is not None:
                raise ValueError("ALLOWLIST_VALUES constraint cannot set other predicate fields.")
        elif self.kind == IntentConstraintKind.INT_RANGE:
            if not _is_strict_int(self.min_int) or not _is_strict_int(self.max_int):
                raise ValueError("INT_RANGE requires strict integer min_int and max_int.")
            assert isinstance(self.min_int, int) and isinstance(self.max_int, int)
            if self.min_int > self.max_int:
                raise ValueError("INT_RANGE min_int cannot exceed max_int.")
            if self.exact_value is not None or self.allowed_values or self.prefix is not None:
                raise ValueError("INT_RANGE constraint cannot set other predicate fields.")
        elif self.kind == IntentConstraintKind.PREFIX_MATCH:
            if not isinstance(self.prefix, str) or not self.prefix:
                raise ValueError("PREFIX_MATCH requires a non-empty prefix string.")
            _validate_safe_prefix_or_target(self.prefix, is_prefix=True)
            if self.exact_value is not None or self.allowed_values or self.min_int is not None or self.max_int is not None:
                raise ValueError("PREFIX_MATCH constraint cannot set other predicate fields.")

    def matches_value(self, actual: object) -> bool:
        if self.kind == IntentConstraintKind.EXACT_VALUE:
            try:
                actual_tag = _typed_scalar_tag(actual)
            except (TypeError, ValueError, IntentOriginError):
                return False
            return actual_tag == _typed_scalar_tag(self.exact_value)

        if self.kind == IntentConstraintKind.ALLOWLIST_VALUES:
            try:
                actual_tag = _typed_scalar_tag(actual)
            except (TypeError, ValueError, IntentOriginError):
                return False
            allowed_tags = {_typed_scalar_tag(x) for x in self.allowed_values}
            return actual_tag in allowed_tags

        if self.kind == IntentConstraintKind.INT_RANGE:
            if not _is_strict_int(actual):
                return False
            assert isinstance(actual, int) and isinstance(self.min_int, int) and isinstance(self.max_int, int)
            return self.min_int <= actual <= self.max_int

        if self.kind == IntentConstraintKind.PREFIX_MATCH:
            if not isinstance(actual, str) or self.prefix is None:
                return False
            return _prefix_matches_safely(self.prefix, actual)

        return False

    def to_canonical_dict(self) -> dict[str, object]:
        return {
            "allowed_values": [list(_typed_scalar_tag(x)) for x in self.allowed_values],
            "exact_value": None if self.exact_value is None else list(_typed_scalar_tag(self.exact_value)),
            "kind": self.kind.value,
            "max_int": self.max_int,
            "min_int": self.min_int,
            "param_name": self.param_name,
            "prefix": self.prefix,
            "required": self.required,
        }


def is_constraint_narrower_or_equal(
    parent_c: IntentParamConstraint,
    child_c: IntentParamConstraint,
) -> tuple[bool, str]:
    """Prove mathematically that `Accept(child_c) <= Accept(parent_c)`."""
    if parent_c.param_name != child_c.param_name:
        return False, "Parameter names do not match."
    if parent_c.required and not child_c.required:
        return False, f"Child cannot relax required=True to required=False on '{parent_c.param_name}'."

    pk = parent_c.kind
    ck = child_c.kind

    if pk == IntentConstraintKind.EXACT_VALUE:
        if ck == IntentConstraintKind.EXACT_VALUE and _typed_scalar_tag(child_c.exact_value) == _typed_scalar_tag(parent_c.exact_value):
            return True, "ok"
        if ck == IntentConstraintKind.ALLOWLIST_VALUES:
            p_tag = _typed_scalar_tag(parent_c.exact_value)
            c_tags = {_typed_scalar_tag(v) for v in child_c.allowed_values}
            if c_tags == {p_tag}:
                return True, "ok"
        return False, f"Child cannot widen EXACT_VALUE on '{parent_c.param_name}'."

    if pk == IntentConstraintKind.ALLOWLIST_VALUES:
        p_tags = {_typed_scalar_tag(v) for v in parent_c.allowed_values}
        if ck == IntentConstraintKind.EXACT_VALUE:
            if _typed_scalar_tag(child_c.exact_value) in p_tags:
                return True, "ok"
            return False, f"Child EXACT_VALUE not in parent ALLOWLIST_VALUES on '{parent_c.param_name}'."
        if ck == IntentConstraintKind.ALLOWLIST_VALUES:
            c_tags = {_typed_scalar_tag(v) for v in child_c.allowed_values}
            if c_tags.issubset(p_tags):
                return True, "ok"
            return False, f"Child ALLOWLIST_VALUES not a subset of parent on '{parent_c.param_name}'."
        return False, f"Child kind {ck.value} cannot narrow ALLOWLIST_VALUES on '{parent_c.param_name}'."

    if pk == IntentConstraintKind.INT_RANGE:
        assert isinstance(parent_c.min_int, int) and isinstance(parent_c.max_int, int)
        if ck == IntentConstraintKind.INT_RANGE:
            assert isinstance(child_c.min_int, int) and isinstance(child_c.max_int, int)
            if child_c.min_int >= parent_c.min_int and child_c.max_int <= parent_c.max_int:
                return True, "ok"
            return False, f"Child INT_RANGE [{child_c.min_int}, {child_c.max_int}] widens parent [{parent_c.min_int}, {parent_c.max_int}]."
        if ck == IntentConstraintKind.EXACT_VALUE:
            if _is_strict_int(child_c.exact_value):
                assert isinstance(child_c.exact_value, int)
                if parent_c.min_int <= child_c.exact_value <= parent_c.max_int:
                    return True, "ok"
            return False, f"Child EXACT_VALUE outside parent INT_RANGE on '{parent_c.param_name}'."
        if ck == IntentConstraintKind.ALLOWLIST_VALUES:
            if all(_is_strict_int(v) and parent_c.min_int <= int(v) <= parent_c.max_int for v in child_c.allowed_values):
                return True, "ok"
            return False, f"Child ALLOWLIST_VALUES outside parent INT_RANGE on '{parent_c.param_name}'."
        return False, f"Child kind {ck.value} cannot narrow INT_RANGE on '{parent_c.param_name}'."

    if pk == IntentConstraintKind.PREFIX_MATCH:
        assert isinstance(parent_c.prefix, str)
        if ck == IntentConstraintKind.PREFIX_MATCH:
            assert isinstance(child_c.prefix, str)
            try:
                if _prefix_matches_safely(parent_c.prefix, child_c.prefix):
                    return True, "ok"
            except IntentOriginError as exc:
                return False, str(exc)
            return False, f"Child prefix '{child_c.prefix}' does not safely narrow parent prefix '{parent_c.prefix}'."
        if ck == IntentConstraintKind.EXACT_VALUE:
            try:
                if isinstance(child_c.exact_value, str) and _prefix_matches_safely(parent_c.prefix, child_c.exact_value):
                    return True, "ok"
            except IntentOriginError as exc:
                return False, str(exc)
            return False, f"Child EXACT_VALUE does not satisfy parent PREFIX_MATCH on '{parent_c.param_name}'."
        if ck == IntentConstraintKind.ALLOWLIST_VALUES:
            try:
                if all(isinstance(v, str) and _prefix_matches_safely(parent_c.prefix, v) for v in child_c.allowed_values):
                    return True, "ok"
            except IntentOriginError as exc:
                return False, str(exc)
            return False, f"Child ALLOWLIST_VALUES does not satisfy parent PREFIX_MATCH on '{parent_c.param_name}'."

    return False, f"Unsupported constraint narrowing {pk.value} -> {ck.value}."


@dataclass(frozen=True)
class SignedIntentMandate:
    """Immutable view of a cryptographically signed root or attenuated user-intent mandate."""

    mandate_id: str
    parent_mandate_id: str | None
    root_mandate_id: str
    delegation_depth: int
    tenant_id: str
    session_id: str
    origin_principal: str
    issuer_subject: str
    designated_agents: frozenset[str]
    allowed_tools: frozenset[str]
    constraints: tuple[IntentParamConstraint, ...]
    constraints_sha256: str
    allow_unconstrained_args: bool
    value_arg_name: str | None
    max_invocations: int
    max_cumulative_value_micros: int | None
    issued_at_ms: int
    expires_at_ms: int
    audit_seq: int
    sealed_mandate_token: str


@dataclass(frozen=True)
class IntentAuthorizationOutcome:
    """Verified pre-execution user-intent compliance decision & single-use proof."""

    mandate_id: str
    root_mandate_id: str
    tenant_id: str
    session_id: str
    origin_principal: str
    executing_agent: str
    tool_name: str
    arguments_sha256: str
    remaining_invocations: int
    remaining_value_micros: int | None
    audit_seq: int
    sealed_intent_proof: str


class _MutableMandateNode:
    def __init__(self, mandate: SignedIntentMandate) -> None:
        self.mandate = mandate
        self.constraint_map: dict[str, IntentParamConstraint] = {c.param_name: c for c in mandate.constraints}
        self.used_invocations: int = 0
        self.pending_invocations: int = 0
        self.used_value_micros: int = 0
        self.pending_value_micros: int = 0
        self.revoked: bool = False
        self.child_ids: set[str] = set()


class CryptographicIntentOriginGuard:
    """Enforces signed user-intent origin mandates, monotonic attenuation, and goal-hijack rejection."""

    OP_COST_MICROS = 25

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine.")
        if not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield.")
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
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._clock = clock

        self._lock = threading.Lock()
        self._last_now_ms: int = 0
        self._registered_secrets: list[str] = []
        self._mandates: OrderedDict[str, OrderedDict[str, _MutableMandateNode]] = OrderedDict()
        self._revoked_ids: OrderedDict[str, OrderedDict[str, int]] = OrderedDict()
        self._retired_ids: OrderedDict[str, OrderedDict[str, int]] = OrderedDict()
        self._pending_reservations: OrderedDict[str, dict[str, object]] = OrderedDict()
        self._consumed_proof_seqs: OrderedDict[int, int] = OrderedDict()
        self._evicted_proof_seq_watermark: int = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        if not isinstance(secret_value, str) or len(secret_value) < 6:
            raise ValueError("secret_value must be a string with at least 6 characters.")
        with self._lock:
            if secret_value not in self._registered_secrets:
                self._registered_secrets.append(secret_value)

    def _monotonic_now_ms_locked(self) -> int:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or raw < 0:
            raise ValueError("Clock returned invalid timestamp.")
        now_ms = int(float(raw) * 1000)
        if now_ms > self._last_now_ms:
            self._last_now_ms = now_ms
        return self._last_now_ms

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("CryptographicIntentOriginGuard requires an ACTIVE key in CryptoAgileKeyRing.")

    def has_tenant_mandates(self, tenant_id: str) -> bool:
        clean_tid = _validate_tenant_id(tenant_id)
        with self._lock:
            t_map = self._mandates.get(clean_tid)
            return bool(t_map)

    @staticmethod
    def _normalize_and_hash_constraints(
        constraints: Sequence[IntentParamConstraint],
        *,
        secrets_snap: Sequence[str],
    ) -> tuple[tuple[IntentParamConstraint, ...], str]:
        if not isinstance(constraints, Sequence) or isinstance(constraints, (str, bytes)):
            raise TypeError("constraints must be a sequence of IntentParamConstraint.")
        if len(constraints) > MAX_CONSTRAINTS_PER_MANDATE:
            raise ValueError(f"constraints cannot exceed {MAX_CONSTRAINTS_PER_MANDATE} entries.")
        seen: set[str] = set()
        key_bucket: list[str] = []
        val_bucket: list[str] = []
        kv_bucket: list[str] = []
        items: list[IntentParamConstraint] = []
        for c in constraints:
            if not isinstance(c, IntentParamConstraint):
                raise TypeError("Each constraint must be an IntentParamConstraint.")
            if c.param_name in seen:
                raise ValueError(f"Duplicate constraint for parameter '{c.param_name}'.")
            seen.add(c.param_name)
            key_bucket.append(c.param_name)
            kv_bucket.append(c.param_name)
            if isinstance(c.exact_value, str):
                val_bucket.append(c.exact_value)
                kv_bucket.append(c.exact_value)
            for av in c.allowed_values:
                if isinstance(av, str):
                    val_bucket.append(av)
                    kv_bucket.append(av)
            if isinstance(c.prefix, str):
                val_bucket.append(c.prefix)
                kv_bucket.append(c.prefix)
            items.append(c)

        _scan_intent_buckets(
            (key_bucket, val_bucket, key_bucket + val_bucket, kv_bucket),
            registered_secrets=secrets_snap,
            context_label="intent parameter constraints",
        )
        sorted_items = tuple(sorted(items, key=lambda x: x.param_name))
        canon_bytes = json.dumps(
            [x.to_canonical_dict() for x in sorted_items],
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
        return sorted_items, hashlib.sha256(canon_bytes).hexdigest()

    def _reclaim_inactive_leaves_locked(
        self,
        tenant_id: str,
        t_map: OrderedDict[str, _MutableMandateNode],
        now_ms: int,
    ) -> None:
        """Evict only revoked or TTL-expired leaf mandates with no live children (never unexpired exhausted leaves!)."""
        ret_map = self._retired_ids.get(tenant_id)
        if ret_map is None:
            ret_map = OrderedDict()
            self._retired_ids[tenant_id] = ret_map

        made_progress = True
        while len(t_map) >= MAX_MANDATES_PER_TENANT and made_progress:
            made_progress = False
            for mid, node in list(t_map.items()):
                if node.child_ids or node.pending_invocations > 0:
                    continue
                is_dead = node.revoked or now_ms >= node.mandate.expires_at_ms
                if is_dead:
                    t_map.pop(mid, None)
                    if mid not in ret_map and len(ret_map) >= MAX_REVOKED_MANDATES_PER_TENANT:
                        ret_map.popitem(last=False)
                    ret_map[mid] = node.mandate.expires_at_ms
                    p_id = node.mandate.parent_mandate_id
                    if p_id is not None and p_id in t_map:
                        t_map[p_id].child_ids.discard(mid)
                    made_progress = True
                    if len(t_map) < MAX_MANDATES_PER_TENANT:
                        break

    def _seal_mandate_locked(
        self,
        *,
        mandate_id: str,
        parent_mandate_id: str | None,
        root_mandate_id: str,
        delegation_depth: int,
        tenant_id: str,
        session_id: str,
        origin_principal: str,
        issuer_subject: str,
        designated_agents: frozenset[str],
        allowed_tools: frozenset[str],
        constraints: tuple[IntentParamConstraint, ...],
        constraints_sha256: str,
        allow_unconstrained_args: bool,
        value_arg_name: str | None,
        max_invocations: int,
        max_cumulative_value_micros: int | None,
        issued_at_ms: int,
        expires_at_ms: int,
        audit_seq: int,
    ) -> SignedIntentMandate:
        envelope_payload = {
            "allow_unconstrained_args": allow_unconstrained_args,
            "allowed_tools": sorted(allowed_tools),
            "audit_seq": audit_seq,
            "constraints_sha256": constraints_sha256,
            "delegation_depth": delegation_depth,
            "designated_agents": sorted(designated_agents),
            "expires_at_ms": expires_at_ms,
            "issued_at_ms": issued_at_ms,
            "issuer_subject": issuer_subject,
            "mandate_id": mandate_id,
            "max_cumulative_value_micros": max_cumulative_value_micros,
            "max_invocations": max_invocations,
            "origin_principal": origin_principal,
            "parent_mandate_id": parent_mandate_id,
            "root_mandate_id": root_mandate_id,
            "session_id": session_id,
            "tenant_id": tenant_id,
            "value_arg_name": value_arg_name,
        }
        sealed_tok = self._keyring.seal(
            purpose=INTENT_MANDATE_ENVELOPE_PURPOSE,
            payload=json.dumps(
                envelope_payload,
                separators=(",", ":"),
                sort_keys=True,
                allow_nan=False,
            ).encode("utf-8"),
        )
        return SignedIntentMandate(
            mandate_id=mandate_id,
            parent_mandate_id=parent_mandate_id,
            root_mandate_id=root_mandate_id,
            delegation_depth=delegation_depth,
            tenant_id=tenant_id,
            session_id=session_id,
            origin_principal=origin_principal,
            issuer_subject=issuer_subject,
            designated_agents=designated_agents,
            allowed_tools=allowed_tools,
            constraints=constraints,
            constraints_sha256=constraints_sha256,
            allow_unconstrained_args=allow_unconstrained_args,
            value_arg_name=value_arg_name,
            max_invocations=max_invocations,
            max_cumulative_value_micros=max_cumulative_value_micros,
            issued_at_ms=issued_at_ms,
            expires_at_ms=expires_at_ms,
            audit_seq=audit_seq,
            sealed_mandate_token=sealed_tok,
        )

    def _verify_sealed_mandate_token(
        self,
        sealed_mandate_token: str,
        *,
        expected_tenant_id: str,
    ) -> dict[str, object]:
        if not isinstance(sealed_mandate_token, str) or not sealed_mandate_token or len(sealed_mandate_token) > 16_384:
            raise IntentComplianceProofError("sealed_mandate_token must be a non-empty bounded string.")
        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_mandate_token,
                expected_purpose=INTENT_MANDATE_ENVELOPE_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 32)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, ValueError, UnicodeDecodeError) as exc:
            raise IntentComplianceProofError(f"Invalid or forged intent mandate token: {exc}") from exc
        if not isinstance(doc, dict) or doc.get("tenant_id") != expected_tenant_id:
            raise IntentComplianceProofError("Intent mandate token tenant mismatch.")
        return doc

    def mint_root_intent_mandate(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        mandate_id: str,
        session_id: str,
        designated_agents: Sequence[str] | frozenset[str],
        allowed_tools: Sequence[str] | frozenset[str],
        constraints: Sequence[IntentParamConstraint],
        ttl_ms: int,
        max_invocations: int = 1,
        allow_unconstrained_args: bool = False,
        value_arg_name: str | None = None,
        max_cumulative_value_micros: int | None = None,
        require_principal_separation: bool = True,
    ) -> SignedIntentMandate:
        """Mint a root user-intent origin mandate anchored to `TamperEvidentAuditLog`."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(mandate_id, "mandate_id")
        _validate_clean_str(session_id, "session_id", max_len=128)
        if not isinstance(allow_unconstrained_args, bool) or not isinstance(require_principal_separation, bool):
            raise TypeError("allow_unconstrained_args and require_principal_separation must be bools.")
        if not _is_strict_int(ttl_ms) or ttl_ms <= 0 or ttl_ms > 86_400_000:
            raise ValueError("ttl_ms must be a strict integer in 1..86_400_000.")
        if not _is_strict_int(max_invocations) or max_invocations <= 0 or max_invocations > 10_000:
            raise ValueError("max_invocations must be a strict integer in 1..10_000.")

        if max_cumulative_value_micros is not None:
            if not _is_strict_int(max_cumulative_value_micros) or max_cumulative_value_micros < 0:
                raise ValueError("max_cumulative_value_micros must be a non-negative strict integer.")
            if not isinstance(value_arg_name, str) or not _PARAM_NAME_RE.match(value_arg_name):
                raise ValueError("value_arg_name is required when max_cumulative_value_micros is specified.")
        elif value_arg_name is not None:
            raise ValueError("value_arg_name cannot be set without max_cumulative_value_micros.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="intent:mint",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        if isinstance(designated_agents, (str, bytes)) or not designated_agents:
            raise ValueError("designated_agents must be a non-empty collection of agent IDs.")
        clean_agents = frozenset(_validate_id(a, "designated_agent") for a in designated_agents)
        if not clean_agents or len(clean_agents) > MAX_DESIGNATED_AGENTS:
            raise ValueError(f"designated_agents must contain 1..{MAX_DESIGNATED_AGENTS} valid agent IDs.")
        if require_principal_separation and any(a.lower() == claims.subject.lower() for a in clean_agents):
            raise IntentOriginError(
                f"Principal-Executor Separation of Duties violation: origin principal '{claims.subject}' "
                f"cannot self-authorize as an executing agent in designated_agents!"
            )

        if isinstance(allowed_tools, (str, bytes)) or not allowed_tools:
            raise ValueError("allowed_tools must be a non-empty collection of tool names.")
        clean_tools = frozenset(_validate_clean_str(t, "tool_name", max_len=128) for t in allowed_tools)
        if not clean_tools or len(clean_tools) > MAX_TOOLS_PER_MANDATE:
            raise ValueError(f"allowed_tools must contain 1..{MAX_TOOLS_PER_MANDATE} tool names.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_intent_buckets(
                ([claims.subject, mandate_id, session_id] + sorted(clean_agents) + sorted(clean_tools),),
                registered_secrets=secrets_snap,
                context_label="root intent mandate metadata",
            )
            norm_constraints, c_sha = self._normalize_and_hash_constraints(
                constraints,
                secrets_snap=secrets_snap,
            )
            if not allow_unconstrained_args and value_arg_name is not None:
                if all(c.param_name != value_arg_name for c in norm_constraints):
                    raise ValueError(
                        f"Closed-argument mandate (allow_unconstrained_args=False) must include a constraint for "
                        f"value_arg_name='{value_arg_name}'."
                    )

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                rev_map = self._revoked_ids.get(claims.tenant_id)
                ret_map = self._retired_ids.get(claims.tenant_id)
                if (rev_map is not None and mandate_id in rev_map) or (ret_map is not None and mandate_id in ret_map):
                    raise IntentOriginError(
                        f"Mandate ID '{mandate_id}' was previously revoked or retired and cannot be reused."
                    )

                t_map = self._mandates.get(claims.tenant_id)
                if t_map is None:
                    if len(self._mandates) >= MAX_TRACKED_TENANTS:
                        raise IntentOriginError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                    t_map = OrderedDict()
                    self._mandates[claims.tenant_id] = t_map
                else:
                    if mandate_id in t_map:
                        raise IntentOriginError(f"Duplicate mandate_id '{mandate_id}' rejected.")
                    if len(t_map) >= MAX_MANDATES_PER_TENANT:
                        self._reclaim_inactive_leaves_locked(claims.tenant_id, t_map, now_ms)
                    if (rev_map is not None and mandate_id in rev_map) or (
                        self._retired_ids.get(claims.tenant_id) is not None
                        and mandate_id in self._retired_ids[claims.tenant_id]
                    ):
                        raise IntentOriginError(f"Mandate ID '{mandate_id}' was retired and cannot be reused.")
                    if len(t_map) >= MAX_MANDATES_PER_TENANT:
                        raise IntentOriginError(f"Per-tenant active mandate limit ({MAX_MANDATES_PER_TENANT}) reached.")

                expires_at_ms = now_ms + ttl_ms
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="INTENT_ROOT_MANDATE_MINTED",
                    details={
                        "allow_unconstrained_args": allow_unconstrained_args,
                        "allowed_tools": sorted(clean_tools),
                        "constraints_sha256": c_sha,
                        "designated_agents": sorted(clean_agents),
                        "expires_at_ms": expires_at_ms,
                        "mandate_id": mandate_id,
                        "max_cumulative_value_micros": max_cumulative_value_micros,
                        "max_invocations": max_invocations,
                        "origin_principal": claims.subject,
                        "session_id": session_id,
                        "value_arg_name": value_arg_name,
                    },
                )
                signed = self._seal_mandate_locked(
                    mandate_id=mandate_id,
                    parent_mandate_id=None,
                    root_mandate_id=mandate_id,
                    delegation_depth=0,
                    tenant_id=claims.tenant_id,
                    session_id=session_id,
                    origin_principal=claims.subject,
                    issuer_subject=claims.subject,
                    designated_agents=clean_agents,
                    allowed_tools=clean_tools,
                    constraints=norm_constraints,
                    constraints_sha256=c_sha,
                    allow_unconstrained_args=allow_unconstrained_args,
                    value_arg_name=value_arg_name,
                    max_invocations=max_invocations,
                    max_cumulative_value_micros=max_cumulative_value_micros,
                    issued_at_ms=now_ms,
                    expires_at_ms=expires_at_ms,
                    audit_seq=entry.seq,
                )
                t_map[mandate_id] = _MutableMandateNode(signed)
            settle(self.OP_COST_MICROS)
            return signed

    def attenuate_intent_mandate(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        parent_sealed_mandate_token: str,
        child_mandate_id: str,
        designated_agents: Sequence[str] | frozenset[str],
        allowed_tools: Sequence[str] | frozenset[str],
        constraints: Sequence[IntentParamConstraint],
        ttl_ms: int,
        max_invocations: int,
        allow_unconstrained_args: bool = False,
        value_arg_name: str | None = None,
        max_cumulative_value_micros: int | None = None,
    ) -> SignedIntentMandate:
        """Delegate a strictly narrower child mandate (`Accept(child) <= Accept(parent)`)."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(child_mandate_id, "child_mandate_id")
        if not isinstance(allow_unconstrained_args, bool):
            raise TypeError("allow_unconstrained_args must be a bool.")
        if not _is_strict_int(ttl_ms) or ttl_ms <= 0 or ttl_ms > 86_400_000:
            raise ValueError("ttl_ms must be a strict integer in 1..86_400_000.")
        if not _is_strict_int(max_invocations) or max_invocations <= 0 or max_invocations > 10_000:
            raise ValueError("max_invocations must be a strict integer in 1..10_000.")
        if max_cumulative_value_micros is not None:
            if not _is_strict_int(max_cumulative_value_micros) or max_cumulative_value_micros < 0:
                raise ValueError("max_cumulative_value_micros must be a non-negative strict integer.")
            if not isinstance(value_arg_name, str) or not _PARAM_NAME_RE.match(value_arg_name):
                raise ValueError("value_arg_name is required when max_cumulative_value_micros is specified.")
        elif value_arg_name is not None:
            raise ValueError("value_arg_name cannot be set without max_cumulative_value_micros.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="intent:delegate",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        parent_doc = self._verify_sealed_mandate_token(
            parent_sealed_mandate_token,
            expected_tenant_id=claims.tenant_id,
        )
        parent_id = str(parent_doc["mandate_id"])

        if isinstance(designated_agents, (str, bytes)) or not designated_agents:
            raise ValueError("designated_agents must be a non-empty collection of agent IDs.")
        clean_agents = frozenset(_validate_id(a, "designated_agent") for a in designated_agents)
        if not clean_agents or len(clean_agents) > MAX_DESIGNATED_AGENTS:
            raise ValueError(f"designated_agents must contain 1..{MAX_DESIGNATED_AGENTS} valid agent IDs.")

        if isinstance(allowed_tools, (str, bytes)) or not allowed_tools:
            raise ValueError("allowed_tools must be a non-empty collection of tool names.")
        clean_tools = frozenset(_validate_clean_str(t, "tool_name", max_len=128) for t in allowed_tools)

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_intent_buckets(
                ([claims.subject, child_mandate_id] + sorted(clean_agents) + sorted(clean_tools),),
                registered_secrets=secrets_snap,
                context_label="attenuated child intent mandate",
            )
            norm_constraints, c_sha = self._normalize_and_hash_constraints(
                constraints,
                secrets_snap=secrets_snap,
            )
            child_cmap = {c.param_name: c for c in norm_constraints}

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                t_map = self._mandates.get(claims.tenant_id)
                if t_map is None or parent_id not in t_map:
                    raise IntentMandateRevokedOrExpiredError(f"Parent mandate '{parent_id}' not found or inactive.")
                rev_map = self._revoked_ids.get(claims.tenant_id)
                ret_map = self._retired_ids.get(claims.tenant_id)
                if (rev_map is not None and child_mandate_id in rev_map) or (
                    ret_map is not None and child_mandate_id in ret_map
                ):
                    raise IntentOriginError(
                        f"Child mandate ID '{child_mandate_id}' was previously revoked or retired."
                    )
                if child_mandate_id in t_map:
                    raise IntentOriginError(f"Duplicate child_mandate_id '{child_mandate_id}' rejected.")

                parent_node = t_map[parent_id]
                p_m = parent_node.mandate
                if p_m.constraints_sha256 != parent_doc.get("constraints_sha256") or p_m.audit_seq != parent_doc.get("audit_seq"):
                    raise IntentComplianceProofError("Parent mandate token lineage mismatch.")

                # Caller must either be the origin_principal or one of parent's designated_agents!
                if claims.subject != p_m.origin_principal and claims.subject not in p_m.designated_agents:
                    raise IntentAttenuationViolationError(
                        f"Subject '{claims.subject}' is not authorized to delegate parent mandate '{parent_id}'."
                    )

                # Walk full ancestor chain to check liveness, depth, remaining invocations & value budget!
                lineage: list[_MutableMandateNode] = []
                cur: _MutableMandateNode | None = parent_node
                while cur is not None:
                    if cur.revoked:
                        raise IntentMandateRevokedOrExpiredError(
                            f"Ancestor mandate '{cur.mandate.mandate_id}' is revoked."
                        )
                    if now_ms >= cur.mandate.expires_at_ms:
                        raise IntentMandateRevokedOrExpiredError(
                            f"Ancestor mandate '{cur.mandate.mandate_id}' has expired."
                        )
                    if (cur.used_invocations + cur.pending_invocations) >= cur.mandate.max_invocations:
                        raise IntentMandateRevokedOrExpiredError(
                            f"Ancestor mandate '{cur.mandate.mandate_id}' has 0 remaining invocations."
                        )
                    lineage.append(cur)
                    nxt_pid = cur.mandate.parent_mandate_id
                    cur = None if nxt_pid is None else t_map.get(nxt_pid)

                new_depth = p_m.delegation_depth + 1
                if new_depth > MAX_DELEGATION_DEPTH:
                    raise IntentAttenuationViolationError(
                        f"Intent delegation depth ({new_depth}) exceeds MAX_DELEGATION_DEPTH={MAX_DELEGATION_DEPTH}."
                    )

                # 1. Tool subset check
                if not clean_tools.issubset(p_m.allowed_tools):
                    widened = sorted(clean_tools - p_m.allowed_tools)
                    raise IntentAttenuationViolationError(
                        f"Child mandate cannot widen allowed_tools beyond parent '{parent_id}': {widened}"
                    )

                # 2. Principal separation preserved: origin_principal can never be smuggled into executing agents
                if any(a.lower() == p_m.origin_principal.lower() for a in clean_agents):
                    raise IntentAttenuationViolationError(
                        f"Child mandate cannot grant execution authority back to origin_principal '{p_m.origin_principal}'."
                    )

                # 3. Closed-world unconstrained argument flag cannot widen False -> True
                if not p_m.allow_unconstrained_args and allow_unconstrained_args:
                    raise IntentAttenuationViolationError(
                        "Child mandate cannot widen allow_unconstrained_args from False to True."
                    )

                # 4. Invocation & TTL ceilings cannot exceed any ancestor's remaining quota/expiry
                min_anc_rem_inv = min(
                    n.mandate.max_invocations - (n.used_invocations + n.pending_invocations) for n in lineage
                )
                if max_invocations > min_anc_rem_inv:
                    raise IntentAttenuationViolationError(
                        f"Child max_invocations ({max_invocations}) exceeds ancestor remaining invocations ({min_anc_rem_inv})."
                    )
                min_anc_exp = min(n.mandate.expires_at_ms for n in lineage)
                child_expires_ms = now_ms + ttl_ms
                if child_expires_ms > min_anc_exp:
                    raise IntentAttenuationViolationError(
                        f"Child expires_at_ms ({child_expires_ms}) exceeds parent expires_at_ms ({min_anc_exp})."
                    )

                # 5. Quantitative value ceiling check
                if p_m.max_cumulative_value_micros is not None:
                    if max_cumulative_value_micros is None or value_arg_name != p_m.value_arg_name:
                        raise IntentAttenuationViolationError(
                            f"Child mandate must preserve parent value_arg_name='{p_m.value_arg_name}' and quantitative ceiling."
                        )
                    min_anc_rem_val = min(
                        int(n.mandate.max_cumulative_value_micros) - (n.used_value_micros + n.pending_value_micros)
                        for n in lineage
                        if n.mandate.max_cumulative_value_micros is not None
                    )
                    if max_cumulative_value_micros > min_anc_rem_val:
                        raise IntentAttenuationViolationError(
                            f"Child max_cumulative_value_micros ({max_cumulative_value_micros}) exceeds ancestor "
                            f"remaining budget ({min_anc_rem_val})."
                        )
                elif not allow_unconstrained_args and value_arg_name is not None and value_arg_name not in child_cmap:
                    raise IntentAttenuationViolationError(
                        f"Closed-argument child mandate must constrain value_arg_name='{value_arg_name}'."
                    )

                # 6. Algebraic parameter constraint narrowing proof
                for p_param, p_c in parent_node.constraint_map.items():
                    c_c = child_cmap.get(p_param)
                    if c_c is None:
                        raise IntentAttenuationViolationError(
                            f"Child mandate omitted parent parameter constraint '{p_param}'."
                        )
                    ok, reason = is_constraint_narrower_or_equal(p_c, c_c)
                    if not ok:
                        raise IntentAttenuationViolationError(reason)

                if not p_m.allow_unconstrained_args:
                    extra_child_params = set(child_cmap.keys()) - set(parent_node.constraint_map.keys())
                    if extra_child_params:
                        raise IntentAttenuationViolationError(
                            f"Closed-argument parent mandate forbids introducing new parameters: {sorted(extra_child_params)}"
                        )

                if len(t_map) >= MAX_MANDATES_PER_TENANT:
                    self._reclaim_inactive_leaves_locked(claims.tenant_id, t_map, now_ms)
                if parent_id not in t_map:
                    raise IntentMandateRevokedOrExpiredError(f"Parent mandate '{parent_id}' expired during attenuation.")
                if (
                    self._retired_ids.get(claims.tenant_id) is not None
                    and child_mandate_id in self._retired_ids[claims.tenant_id]
                ):
                    raise IntentOriginError(f"Child mandate ID '{child_mandate_id}' was retired and cannot be reused.")
                if len(t_map) >= MAX_MANDATES_PER_TENANT:
                    raise IntentOriginError(f"Per-tenant active mandate limit ({MAX_MANDATES_PER_TENANT}) reached.")

                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="INTENT_CHILD_MANDATE_ATTENUATED",
                    details={
                        "allow_unconstrained_args": allow_unconstrained_args,
                        "allowed_tools": sorted(clean_tools),
                        "child_mandate_id": child_mandate_id,
                        "constraints_sha256": c_sha,
                        "delegation_depth": new_depth,
                        "designated_agents": sorted(clean_agents),
                        "expires_at_ms": child_expires_ms,
                        "max_cumulative_value_micros": max_cumulative_value_micros,
                        "max_invocations": max_invocations,
                        "origin_principal": p_m.origin_principal,
                        "parent_mandate_id": parent_id,
                        "root_mandate_id": p_m.root_mandate_id,
                        "session_id": p_m.session_id,
                        "value_arg_name": value_arg_name,
                    },
                )
                signed_child = self._seal_mandate_locked(
                    mandate_id=child_mandate_id,
                    parent_mandate_id=parent_id,
                    root_mandate_id=p_m.root_mandate_id,
                    delegation_depth=new_depth,
                    tenant_id=claims.tenant_id,
                    session_id=p_m.session_id,
                    origin_principal=p_m.origin_principal,
                    issuer_subject=claims.subject,
                    designated_agents=clean_agents,
                    allowed_tools=clean_tools,
                    constraints=norm_constraints,
                    constraints_sha256=c_sha,
                    allow_unconstrained_args=allow_unconstrained_args,
                    value_arg_name=value_arg_name,
                    max_invocations=max_invocations,
                    max_cumulative_value_micros=max_cumulative_value_micros,
                    issued_at_ms=now_ms,
                    expires_at_ms=child_expires_ms,
                    audit_seq=entry.seq,
                )
                t_map[child_mandate_id] = _MutableMandateNode(signed_child)
                parent_node.child_ids.add(child_mandate_id)
            settle(self.OP_COST_MICROS)
            return signed_child

    def revoke_intent_mandate(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        mandate_id: str,
        reason: str = "User intent revoked",
    ) -> tuple[str, ...]:
        """Cascade-revoke `mandate_id` and every descendant child mandate in `expected_tenant_id`."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(mandate_id, "mandate_id")
        clean_reason = _validate_clean_str(reason, "reason", max_len=256)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="intent:revoke",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_intent_buckets(
                ([claims.subject, mandate_id, clean_reason],),
                registered_secrets=secrets_snap,
                context_label="intent revocation reason",
            )

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                t_map = self._mandates.get(claims.tenant_id)
                if t_map is None or mandate_id not in t_map:
                    raise IntentOriginError(f"Mandate '{mandate_id}' not found in tenant '{claims.tenant_id}'.")

                target_node = t_map[mandate_id]
                # Enforce revocation ownership: caller MUST be origin_principal, target issuer, or an ancestor issuer/delegator!
                strict_ancestors: list[_MutableMandateNode] = []
                anc_pid = target_node.mandate.parent_mandate_id
                while anc_pid is not None and anc_pid in t_map:
                    anc_n = t_map[anc_pid]
                    strict_ancestors.append(anc_n)
                    anc_pid = anc_n.mandate.parent_mandate_id

                authorized_revoker = (
                    claims.subject == target_node.mandate.origin_principal
                    or claims.subject == target_node.mandate.issuer_subject
                    or any(
                        claims.subject == anc.mandate.issuer_subject or claims.subject in anc.mandate.designated_agents
                        for anc in strict_ancestors
                    )
                )
                if not authorized_revoker:
                    raise IntentOriginError(
                        f"Subject '{claims.subject}' is not authorized to revoke mandate '{mandate_id}' "
                        f"(owned by origin_principal '{target_node.mandate.origin_principal}')."
                    )

                rev_map = self._revoked_ids.get(claims.tenant_id)
                if rev_map is None:
                    rev_map = OrderedDict()
                    self._revoked_ids[claims.tenant_id] = rev_map

                # BFS cascade across all descendants
                queue = [mandate_id]
                cascaded: list[str] = []
                seen: set[str] = set()
                while queue:
                    cur_id = queue.pop(0)
                    if cur_id in seen:
                        continue
                    seen.add(cur_id)
                    node = t_map.get(cur_id)
                    if node is None:
                        continue
                    node.revoked = True
                    cascaded.append(cur_id)
                    if cur_id not in rev_map and len(rev_map) >= MAX_REVOKED_MANDATES_PER_TENANT:
                        rev_map.popitem(last=False)
                    rev_map[cur_id] = now_ms
                    for cid in sorted(node.child_ids):
                        queue.append(cid)

                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="INTENT_MANDATE_CASCADE_REVOKED",
                    details={
                        "cascaded_mandate_ids": cascaded,
                        "reason": clean_reason,
                        "target_mandate_id": mandate_id,
                    },
                )
            settle(self.OP_COST_MICROS)
            return tuple(cascaded)

    @staticmethod
    def _thaw_for_json(value: object, *, depth: int = 0) -> object:
        if depth > 24:
            raise IntentOriginError("Argument nesting depth exceeds maximum bound (24).")
        if isinstance(value, Mapping):
            return {
                str(k): CryptographicIntentOriginGuard._thaw_for_json(v, depth=depth + 1)
                for k, v in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [CryptographicIntentOriginGuard._thaw_for_json(v, depth=depth + 1) for v in value]
        return value

    def precheck_tool_against_intent(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        sealed_mandate_token: str,
        tool_name: str,
        arguments: Mapping[str, object],
    ) -> None:
        """Non-destructively validate tool & arguments against a signed user-intent mandate without consuming quota."""
        self._authorize_tool_against_intent_impl(
            capability_token=capability_token,
            expected_tenant_id=expected_tenant_id,
            session_id=session_id,
            sealed_mandate_token=sealed_mandate_token,
            tool_name=tool_name,
            arguments=arguments,
            mode="precheck",
        )

    def reserve_intent_invocation(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        sealed_mandate_token: str,
        tool_name: str,
        arguments: Mapping[str, object],
    ) -> str:
        """Two-phase Step A: validate tool & arguments and atomically hold pending lineage quota."""
        res = self._authorize_tool_against_intent_impl(
            capability_token=capability_token,
            expected_tenant_id=expected_tenant_id,
            session_id=session_id,
            sealed_mandate_token=sealed_mandate_token,
            tool_name=tool_name,
            arguments=arguments,
            mode="reserve",
        )
        assert isinstance(res, str)
        return res

    def abort_intent_reservation(self, reservation_id: str) -> None:
        """Two-phase Rollback: release held pending lineage quota when downstream pre-handler/handler fails."""
        if not isinstance(reservation_id, str) or not reservation_id:
            return
        with self._lock:
            rec = self._pending_reservations.pop(reservation_id, None)
            if rec is None:
                return
            t_map = self._mandates.get(str(rec["tenant_id"]))
            if t_map is None:
                return
            call_val = int(rec["call_val"])
            for anc_id in rec["lineage_ids"]:  # type: ignore[union-attr]
                node = t_map.get(str(anc_id))
                if node is not None:
                    node.pending_invocations = max(0, node.pending_invocations - 1)
                    if node.mandate.max_cumulative_value_micros is not None:
                        node.pending_value_micros = max(0, node.pending_value_micros - call_val)

    def commit_intent_reservation(self, reservation_id: str) -> IntentAuthorizationOutcome:
        """Two-phase Step B: convert held lineage quota to committed usage and mint `security:intent-origin-v1` proof."""
        if not isinstance(reservation_id, str) or not reservation_id:
            raise IntentOriginError("Invalid intent reservation_id.")
        self._ensure_active_key()

        with self._lock:
            rec = self._pending_reservations.pop(reservation_id, None)
            if rec is None:
                raise IntentOriginError("Unknown or already settled intent reservation_id.")

            tenant_id = str(rec["tenant_id"])
            mandate_id = str(rec["mandate_id"])
            root_mandate_id = str(rec["root_mandate_id"])
            origin_principal = str(rec["origin_principal"])
            executing_agent = str(rec["executing_agent"])
            session_id = str(rec["session_id"])
            tool_name = str(rec["tool_name"])
            args_sha256 = str(rec["args_sha256"])
            call_val = int(rec["call_val"])
            has_val_cap = bool(rec["has_val_cap"])
            lineage_ids: tuple[str, ...] = tuple(rec["lineage_ids"])  # type: ignore[arg-type]

            t_map = self._mandates.get(tenant_id)
            if t_map is None:
                raise IntentMandateRevokedOrExpiredError(f"Tenant '{tenant_id}' mandate table inactive.")

            lineage: list[_MutableMandateNode] = []
            for anc_id in lineage_ids:
                anc_n = t_map.get(anc_id)
                if anc_n is None:
                    raise IntentMandateRevokedOrExpiredError(f"Ancestor mandate '{anc_id}' missing on commit.")
                lineage.append(anc_n)

            # Release pending hold first so any revocation exception below leaves zero stuck pending counts!
            for anc_n in lineage:
                anc_n.pending_invocations = max(0, anc_n.pending_invocations - 1)
                if anc_n.mandate.max_cumulative_value_micros is not None:
                    anc_n.pending_value_micros = max(0, anc_n.pending_value_micros - call_val)

            for anc_n in lineage:
                if anc_n.revoked:
                    raise IntentMandateRevokedOrExpiredError(
                        f"Intent mandate '{anc_n.mandate.mandate_id}' was revoked prior to commit."
                    )

            now_ms = self._monotonic_now_ms_locked()
            issued_at_ms = int(rec["reserved_at_ms"])
            for anc_n in lineage:
                anc_n.used_invocations += 1
                if anc_n.mandate.max_cumulative_value_micros is not None:
                    anc_n.used_value_micros += call_val

            rem_inv = min(
                n.mandate.max_invocations - (n.used_invocations + n.pending_invocations) for n in lineage
            )
            rem_val: int | None = None
            if has_val_cap:
                rem_val = min(
                    int(n.mandate.max_cumulative_value_micros) - (n.used_value_micros + n.pending_value_micros)
                    for n in lineage
                    if n.mandate.max_cumulative_value_micros is not None
                )

            proof_nonce = secrets.token_hex(16)
            entry = self._audit.append(
                tenant_id=tenant_id,
                actor=executing_agent,
                action="INTENT_ORIGIN_TOOL_AUTHORIZED",
                details={
                    "arguments_sha256": args_sha256,
                    "charged_value_micros": call_val if has_val_cap else None,
                    "executing_agent": executing_agent,
                    "mandate_id": mandate_id,
                    "origin_principal": origin_principal,
                    "proof_nonce": proof_nonce,
                    "remaining_invocations": rem_inv,
                    "remaining_value_micros": rem_val,
                    "root_mandate_id": root_mandate_id,
                    "session_id": session_id,
                    "tool_name": tool_name,
                },
            )
            proof_payload = {
                "arguments_sha256": args_sha256,
                "audit_entry_hash": entry.entry_hash,
                "audit_seq": entry.seq,
                "executing_agent": executing_agent,
                "issued_at_ms": issued_at_ms,
                "mandate_id": mandate_id,
                "origin_principal": origin_principal,
                "proof_nonce": proof_nonce,
                "remaining_invocations": rem_inv,
                "remaining_value_micros": rem_val,
                "root_mandate_id": root_mandate_id,
                "session_id": session_id,
                "tenant_id": tenant_id,
                "tool_name": tool_name,
            }
            sealed_proof = self._keyring.seal(
                purpose=INTENT_COMPLIANCE_PROOF_PURPOSE,
                payload=json.dumps(
                    proof_payload,
                    separators=(",", ":"),
                    sort_keys=True,
                    allow_nan=False,
                ).encode("utf-8"),
            )
            _ = now_ms

        return IntentAuthorizationOutcome(
            mandate_id=mandate_id,
            root_mandate_id=root_mandate_id,
            tenant_id=tenant_id,
            session_id=session_id,
            origin_principal=origin_principal,
            executing_agent=executing_agent,
            tool_name=tool_name,
            arguments_sha256=args_sha256,
            remaining_invocations=rem_inv,
            remaining_value_micros=rem_val,
            audit_seq=entry.seq,
            sealed_intent_proof=sealed_proof,
        )

    def authorize_tool_against_intent(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        sealed_mandate_token: str,
        tool_name: str,
        arguments: Mapping[str, object],
    ) -> IntentAuthorizationOutcome:
        """Verify tool & arguments against signed user-intent mandate, deduct lineage quota, and mint proof."""
        outcome = self._authorize_tool_against_intent_impl(
            capability_token=capability_token,
            expected_tenant_id=expected_tenant_id,
            session_id=session_id,
            sealed_mandate_token=sealed_mandate_token,
            tool_name=tool_name,
            arguments=arguments,
            mode="commit",
        )
        assert isinstance(outcome, IntentAuthorizationOutcome)
        return outcome

    def _authorize_tool_against_intent_impl(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        sealed_mandate_token: str,
        tool_name: str,
        arguments: Mapping[str, object],
        mode: str,
    ) -> IntentAuthorizationOutcome | str | None:
        _validate_tenant_id(expected_tenant_id)
        _validate_clean_str(session_id, "session_id", max_len=128)
        _validate_clean_str(tool_name, "tool_name", max_len=128)
        if not isinstance(arguments, Mapping):
            raise TypeError("arguments must be a Mapping.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="gateway:invoke",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        mandate_doc = self._verify_sealed_mandate_token(
            sealed_mandate_token,
            expected_tenant_id=claims.tenant_id,
        )
        mandate_id = str(mandate_doc["mandate_id"])

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)

            key_bucket: list[str] = [claims.subject, session_id, tool_name]
            val_bucket: list[str] = []
            kv_bucket: list[str] = []
            char_counter = [0]
            _collect_and_freeze_args(
                arguments,
                expected_tenant_id=claims.tenant_id,
                key_bucket=key_bucket,
                val_bucket=val_bucket,
                kv_bucket=kv_bucket,
                char_counter=char_counter,
            )
            _scan_intent_buckets(
                (key_bucket, val_bucket, key_bucket + val_bucket, kv_bucket),
                registered_secrets=secrets_snap,
                context_label="intent tool arguments",
            )
            raw_args_json = json.dumps(
                self._thaw_for_json(arguments),
                separators=(",", ":"),
                sort_keys=True,
                allow_nan=False,
            )
            args_sha256 = hashlib.sha256(raw_args_json.encode("utf-8")).hexdigest()

            try:
                with self._lock:
                    now_ms = self._monotonic_now_ms_locked()
                    t_map = self._mandates.get(claims.tenant_id)
                    if t_map is None or mandate_id not in t_map:
                        raise IntentMandateRevokedOrExpiredError(f"Intent mandate '{mandate_id}' is unknown or evicted.")
                    node = t_map[mandate_id]
                    m = node.mandate
                    if m.constraints_sha256 != mandate_doc.get("constraints_sha256") or m.audit_seq != mandate_doc.get("audit_seq"):
                        raise IntentComplianceProofError("Intent mandate token integrity mismatch.")

                    # Collect full lineage [node, parent, ..., root]
                    lineage: list[_MutableMandateNode] = []
                    cur: _MutableMandateNode | None = node
                    while cur is not None:
                        if cur.revoked:
                            raise IntentMandateRevokedOrExpiredError(
                                f"Intent mandate '{cur.mandate.mandate_id}' is revoked."
                            )
                        if now_ms >= cur.mandate.expires_at_ms:
                            raise IntentMandateRevokedOrExpiredError(
                                f"Intent mandate '{cur.mandate.mandate_id}' expired at {cur.mandate.expires_at_ms}."
                            )
                        lineage.append(cur)
                        pid = cur.mandate.parent_mandate_id
                        if pid is not None and pid not in t_map:
                            raise IntentMandateRevokedOrExpiredError(
                                f"Broken ancestor mandate lineage at '{pid}'."
                            )
                        cur = None if pid is None else t_map.get(pid)

                    # Verify session, designated executor, tool allowlist
                    if session_id != m.session_id:
                        raise IntentGoalHijackError(
                            f"Session hijack blocked: mandate '{mandate_id}' bound to session '{m.session_id}', got '{session_id}'."
                        )
                    if claims.subject not in m.designated_agents:
                        raise IntentGoalHijackError(
                            f"Agent '{claims.subject}' is not a designated executor for mandate '{mandate_id}'."
                        )
                    if tool_name not in m.allowed_tools:
                        raise IntentGoalHijackError(
                            f"Goal hijack blocked: tool '{tool_name}' is outside mandate allowed_tools {sorted(m.allowed_tools)}."
                        )

                    # Verify closed-world extra arguments and all typed parameter constraints across full lineage!
                    for anc_node in lineage:
                        anc_m = anc_node.mandate
                        if not anc_m.allow_unconstrained_args:
                            extra_keys = set(arguments.keys()) - set(anc_node.constraint_map.keys())
                            if extra_keys:
                                raise IntentGoalHijackError(
                                    f"Closed-argument mandate '{anc_m.mandate_id}' rejected unconstrained arguments: {sorted(extra_keys)}."
                                )
                        for p_name, c_spec in anc_node.constraint_map.items():
                            if p_name not in arguments:
                                if c_spec.required:
                                    raise IntentGoalHijackError(
                                        f"Missing mandatory intent-constrained argument '{p_name}'."
                                    )
                                continue
                            if not c_spec.matches_value(arguments[p_name]):
                                raise IntentGoalHijackError(
                                    f"Goal hijack blocked: argument '{p_name}' violated {c_spec.kind.value} constraint "
                                    f"on mandate '{anc_m.mandate_id}'."
                                )

                    # Verify invocation quotas (used + pending) across full lineage BEFORE mutating any node
                    for anc_node in lineage:
                        if (anc_node.used_invocations + anc_node.pending_invocations) >= anc_node.mandate.max_invocations:
                            raise IntentMandateRevokedOrExpiredError(
                                f"Mandate '{anc_node.mandate.mandate_id}' invocation limit ({anc_node.mandate.max_invocations}) exhausted."
                            )

                    # Verify quantitative value ceiling across full lineage (strict non-negative integer!)
                    call_val = 0
                    has_val_cap = any(n.mandate.max_cumulative_value_micros is not None for n in lineage)
                    if has_val_cap:
                        val_key = next(
                            n.mandate.value_arg_name for n in lineage if n.mandate.value_arg_name is not None
                        )
                        assert val_key is not None
                        if val_key not in arguments:
                            raise IntentGoalHijackError(
                                f"Quantitative value argument '{val_key}' missing from tool arguments."
                            )
                        raw_amt = arguments[val_key]
                        if not _is_strict_int(raw_amt) or int(raw_amt) < 0:
                            raise IntentGoalHijackError(
                                f"Quantitative value argument '{val_key}' must be a non-negative strict integer."
                            )
                        call_val = int(raw_amt)
                        for anc_node in lineage:
                            cap = anc_node.mandate.max_cumulative_value_micros
                            if cap is not None and (
                                anc_node.used_value_micros + anc_node.pending_value_micros + call_val
                            ) > cap:
                                raise IntentGoalHijackError(
                                    f"Cumulative value ceiling breached on mandate '{anc_node.mandate.mandate_id}': "
                                    f"{anc_node.used_value_micros + anc_node.pending_value_micros} + {call_val} > {cap}."
                                )

                    if mode == "precheck":
                        settle(0)
                        return None

                    if mode == "reserve":
                        if len(self._pending_reservations) >= 4_096:
                            raise IntentOriginError("Maximum pending intent reservations (4096) reached.")
                        res_id = secrets.token_hex(16)
                        for anc_node in lineage:
                            anc_node.pending_invocations += 1
                            if anc_node.mandate.max_cumulative_value_micros is not None:
                                anc_node.pending_value_micros += call_val
                        self._pending_reservations[res_id] = {
                            "args_sha256": args_sha256,
                            "call_val": call_val,
                            "executing_agent": claims.subject,
                            "has_val_cap": has_val_cap,
                            "lineage_ids": tuple(n.mandate.mandate_id for n in lineage),
                            "mandate_id": mandate_id,
                            "origin_principal": m.origin_principal,
                            "reserved_at_ms": now_ms,
                            "root_mandate_id": m.root_mandate_id,
                            "session_id": session_id,
                            "tenant_id": claims.tenant_id,
                            "tool_name": tool_name,
                        }
                        settle(self.OP_COST_MICROS)
                        return res_id

                    # mode == "commit": Commit invocation & value usage atomically across ALL lineage nodes!
                    for anc_node in lineage:
                        anc_node.used_invocations += 1
                        if anc_node.mandate.max_cumulative_value_micros is not None:
                            anc_node.used_value_micros += call_val

                    rem_inv = min(
                        n.mandate.max_invocations - (n.used_invocations + n.pending_invocations) for n in lineage
                    )
                    rem_val: int | None = None
                    if has_val_cap:
                        rem_val = min(
                            int(n.mandate.max_cumulative_value_micros) - (n.used_value_micros + n.pending_value_micros)
                            for n in lineage
                            if n.mandate.max_cumulative_value_micros is not None
                        )

                    proof_nonce = secrets.token_hex(16)

                    entry = self._audit.append(
                        tenant_id=claims.tenant_id,
                        actor=claims.subject,
                        action="INTENT_ORIGIN_TOOL_AUTHORIZED",
                        details={
                            "arguments_sha256": args_sha256,
                            "charged_value_micros": call_val if has_val_cap else None,
                            "executing_agent": claims.subject,
                            "mandate_id": mandate_id,
                            "origin_principal": m.origin_principal,
                            "proof_nonce": proof_nonce,
                            "remaining_invocations": rem_inv,
                            "remaining_value_micros": rem_val,
                            "root_mandate_id": m.root_mandate_id,
                            "session_id": session_id,
                            "tool_name": tool_name,
                        },
                    )
                    proof_payload = {
                        "arguments_sha256": args_sha256,
                        "audit_entry_hash": entry.entry_hash,
                        "audit_seq": entry.seq,
                        "executing_agent": claims.subject,
                        "issued_at_ms": now_ms,
                        "mandate_id": mandate_id,
                        "origin_principal": m.origin_principal,
                        "proof_nonce": proof_nonce,
                        "remaining_invocations": rem_inv,
                        "remaining_value_micros": rem_val,
                        "root_mandate_id": m.root_mandate_id,
                        "session_id": session_id,
                        "tenant_id": claims.tenant_id,
                        "tool_name": tool_name,
                    }
                    sealed_proof = self._keyring.seal(
                        purpose=INTENT_COMPLIANCE_PROOF_PURPOSE,
                        payload=json.dumps(
                            proof_payload,
                            separators=(",", ":"),
                            sort_keys=True,
                            allow_nan=False,
                        ).encode("utf-8"),
                    )
            except IntentGoalHijackError as exc:
                self._containment.record_tenant_anomaly(
                    claims.tenant_id,
                    f"IntentGoalHijack:{tool_name}:{type(exc).__name__}",
                )
                raise

            settle(self.OP_COST_MICROS)
            return IntentAuthorizationOutcome(
                mandate_id=mandate_id,
                root_mandate_id=m.root_mandate_id,
                tenant_id=claims.tenant_id,
                session_id=session_id,
                origin_principal=m.origin_principal,
                executing_agent=claims.subject,
                tool_name=tool_name,
                arguments_sha256=args_sha256,
                remaining_invocations=rem_inv,
                remaining_value_micros=rem_val,
                audit_seq=entry.seq,
                sealed_intent_proof=sealed_proof,
            )

    def verify_intent_compliance_proof(
        self,
        *,
        sealed_intent_proof: str,
        expected_tenant_id: str,
        expected_session_id: str,
        expected_tool_name: str,
        expected_arguments: Mapping[str, object],
        expected_executing_agent: str | None = None,
        enforce_live_mandate_ttl: bool = True,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `security:intent-origin-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_clean_str(expected_session_id, "expected_session_id", max_len=128)
        _validate_clean_str(expected_tool_name, "expected_tool_name", max_len=128)
        if not isinstance(expected_arguments, Mapping):
            raise TypeError("expected_arguments must be a Mapping.")
        if expected_executing_agent is not None:
            _validate_id(expected_executing_agent, "expected_executing_agent")
        if not isinstance(enforce_live_mandate_ttl, bool) or not isinstance(consume_once, bool):
            raise TypeError("enforce_live_mandate_ttl and consume_once must be bools.")
        if not isinstance(sealed_intent_proof, str) or not sealed_intent_proof or len(sealed_intent_proof) > 16_384:
            raise IntentComplianceProofError("sealed_intent_proof must be a non-empty bounded string.")

        self._ensure_active_key()
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_intent_proof,
                expected_purpose=INTENT_COMPLIANCE_PROOF_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 32)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, ValueError, UnicodeDecodeError) as exc:
            raise IntentComplianceProofError(f"Invalid or forged intent compliance proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise IntentComplianceProofError("Intent compliance proof payload must be a JSON object.")

        expected_args_sha = hashlib.sha256(
            json.dumps(
                self._thaw_for_json(expected_arguments),
                separators=(",", ":"),
                sort_keys=True,
                allow_nan=False,
            ).encode("utf-8")
        ).hexdigest()

        if doc.get("tenant_id") != expected_tenant_id:
            raise IntentComplianceProofError("Intent compliance proof tenant_id mismatch.")
        if doc.get("session_id") != expected_session_id:
            raise IntentComplianceProofError("Intent compliance proof session_id mismatch.")
        if doc.get("tool_name") != expected_tool_name:
            raise IntentComplianceProofError("Intent compliance proof tool_name mismatch.")
        if not _is_hex64(doc.get("arguments_sha256")) or not hmac.compare_digest(
            str(doc.get("arguments_sha256")), expected_args_sha
        ):
            raise IntentComplianceProofError("Intent compliance proof arguments_sha256 mismatch.")
        if expected_executing_agent is not None and doc.get("executing_agent") != expected_executing_agent:
            raise IntentComplianceProofError("Intent compliance proof executing_agent mismatch.")

        audit_seq = doc.get("audit_seq")
        audit_hash = doc.get("audit_entry_hash")
        proof_nonce = doc.get("proof_nonce")
        mandate_id = doc.get("mandate_id")
        issued_at_ms = doc.get("issued_at_ms")
        if (
            not _is_strict_int(audit_seq)
            or int(audit_seq) <= 0
            or not _is_hex64(audit_hash)
            or not _is_strict_int(issued_at_ms)
        ):
            raise IntentComplianceProofError("Intent compliance proof missing valid audit anchor or issued_at_ms.")
        if not isinstance(proof_nonce, str) or len(proof_nonce) < 16 or not isinstance(mandate_id, str):
            raise IntentComplianceProofError("Intent compliance proof missing nonce or mandate_id.")

        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise IntentComplianceProofError(f"Audit ledger tamper detected during intent proof check: {exc}") from exc
        idx = int(audit_seq) - 1
        if idx < 0 or idx >= len(entries):
            raise IntentComplianceProofError("Intent compliance proof audit_seq not present in ledger.")
        ledger_entry = entries[idx]
        if (
            ledger_entry.seq != int(audit_seq)
            or not hmac.compare_digest(ledger_entry.entry_hash, str(audit_hash))
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.actor != doc.get("executing_agent")
            or ledger_entry.action != "INTENT_ORIGIN_TOOL_AUTHORIZED"
        ):
            raise IntentComplianceProofError("Intent compliance proof does not match ledger entry header.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 32)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ValueError) as exc:
            raise IntentComplianceProofError(f"Invalid anchored ledger details on intent proof: {exc}") from exc
        if (
            ledger_details.get("mandate_id") != mandate_id
            or ledger_details.get("root_mandate_id") != doc.get("root_mandate_id")
            or ledger_details.get("origin_principal") != doc.get("origin_principal")
            or ledger_details.get("session_id") != expected_session_id
            or ledger_details.get("executing_agent") != doc.get("executing_agent")
            or ledger_details.get("proof_nonce") != proof_nonce
            or ledger_details.get("arguments_sha256") != expected_args_sha
            or ledger_details.get("tool_name") != expected_tool_name
        ):
            raise IntentComplianceProofError("Intent compliance proof details do not match anchored ledger payload.")

        seq_int = int(audit_seq)
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            rev_map = self._revoked_ids.get(expected_tenant_id)
            if rev_map is not None and (mandate_id in rev_map or str(doc.get("root_mandate_id")) in rev_map):
                raise IntentMandateRevokedOrExpiredError(
                    f"Intent mandate '{mandate_id}' or its root was revoked after proof issuance."
                )
            t_map = self._mandates.get(expected_tenant_id)
            if t_map is not None and mandate_id in t_map:
                cur: _MutableMandateNode | None = t_map[mandate_id]
                while cur is not None:
                    if cur.revoked or int(issued_at_ms) >= cur.mandate.expires_at_ms:
                        raise IntentMandateRevokedOrExpiredError(
                            f"Intent mandate '{cur.mandate.mandate_id}' is revoked or expired."
                        )
                    if enforce_live_mandate_ttl and now_ms >= cur.mandate.expires_at_ms:
                        raise IntentMandateRevokedOrExpiredError(
                            f"Intent mandate '{cur.mandate.mandate_id}' expired at {cur.mandate.expires_at_ms}."
                        )
                    pid = cur.mandate.parent_mandate_id
                    cur = None if pid is None else t_map.get(pid)
            else:
                ret_map = self._retired_ids.get(expected_tenant_id)
                ret_exp = None if ret_map is None else ret_map.get(mandate_id)
                if ret_exp is None or enforce_live_mandate_ttl or int(issued_at_ms) >= ret_exp:
                    raise IntentMandateRevokedOrExpiredError(f"Intent mandate '{mandate_id}' is no longer active.")

            if seq_int <= self._evicted_proof_seq_watermark or seq_int in self._consumed_proof_seqs:
                raise IntentComplianceProofError("Replay blocked: intent compliance proof already consumed.")
            if consume_once:
                if len(self._consumed_proof_seqs) >= 8_192:
                    evicted_seq, _ = self._consumed_proof_seqs.popitem(last=False)
                    if evicted_seq > self._evicted_proof_seq_watermark:
                        self._evicted_proof_seq_watermark = evicted_seq
                self._consumed_proof_seqs[seq_int] = now_ms

        return MappingProxyType(dict(doc))
