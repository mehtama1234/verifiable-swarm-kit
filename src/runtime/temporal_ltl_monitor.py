"""Linear Temporal Logic (LTL) & Stateful Sequence Invariant Monitor.

Enforces multi-step session-level temporal safety and bounded-liveness properties
across autonomous swarm executions (closing multi-call TOCTOU and confused-deputy
protocol gaps that single-call postcondition verifiers cannot observe):
1. Four Formal Temporal Safety & Liveness Operators (`TemporalOperator`):
   - `REQUIRES_PRIOR` (`!target U prerequisite`): `target_action` cannot execute
     unless `anchor_action` already succeeded in the same `(tenant_id, session_id)`
     for the exact same `correlation_keys` tuple, within optional `window_seconds`,
     and optionally consuming the prerequisite 1-for-1 (`consume_prerequisite=True`
     so a single KYC check cannot authorize 50 wire transfers).
   - `FORBIDDEN_AFTER` (`G(trigger -> G !target)`): once `anchor_action` fires in
     a session (for matching `correlation_keys`, or session-wide when empty),
     `target_action` is permanently ratcheted off for that session.
   - `AT_MOST_ONCE` (`G(target -> X G !target)`): `target_action` may succeed at
     most once per `(tenant_id, session_id, correlation_tuple)`.
   - `OBLIGATES_WITHIN` (`G(trigger -> F_{<=window} fulfill)`): executing
     `anchor_action` creates a pending deadline obligation that MUST be fulfilled
     by `target_action` (with matching `correlation_keys`) within `window_seconds`
     and before `verify_session_quiescent(...)`.
2. Atomic Two-Phase In-Flight Reservation, Two-Tier Reclamation & Tombstoning:
   - `reserve_pre_step(...)` atomically locks in-flight `AT_MOST_ONCE` keys and
     reserves 1-for-1 `consume_prerequisite=True` credits *before* any tool handler,
     human receipt, or budget is touched; `abort_step_reservation(...)` rolls back
     reserved credits cleanly if pre-commit execution fails; and
     `commit_step_transition(...)` commits the transition and mints a single-use
     ledger-anchored `temporal:ltl-trace-proof-v1` receipt.
   - Preserves active ratchet/once-lock sessions across `IDLE_SESSION_TTL_MS` (30m)
     and reclaims quiescent sessions idle past `RATCHET_SESSION_RETENTION_TTL_MS`
     (24h) into a bounded tombstone ring that blocks session reopening.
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


TEMPORAL_TRACE_PROOF_PURPOSE = "temporal:ltl-trace-proof-v1"

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_SESSION_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_FORBIDDEN_KEYS = frozenset({"__proto__", "constructor", "prototype"})
_TENANT_KEY_ALIASES = frozenset(
    {
        "tenantid",
        "tid",
        "ownertenant",
        "ownertenantid",
        "sourcetenant",
        "sourcetenantid",
    }
)
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class TemporalMonitorError(PermissionError):
    """Base fail-closed error for Linear Temporal Logic runtime sequence monitoring."""


class TemporalInvariantViolationError(TemporalMonitorError):
    """Raised when an action violates an LTL safety rule or leaves an expired temporal obligation."""


class TemporalQuotaExceededError(TemporalMonitorError):
    """Raised when active session, rule, or obligation quotas are exceeded."""


class TemporalProofVerificationError(TemporalMonitorError):
    """Raised when a sealed `temporal:ltl-trace-proof-v1` receipt fails verification or is replayed."""


class TemporalOperator(str, Enum):
    REQUIRES_PRIOR = "REQUIRES_PRIOR"
    FORBIDDEN_AFTER = "FORBIDDEN_AFTER"
    AT_MOST_ONCE = "AT_MOST_ONCE"
    OBLIGATES_WITHIN = "OBLIGATES_WITHIN"


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key '{k}' in temporal envelope.")
        out[k] = v
    return out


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


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _validate_session_id(session_id: object) -> str:
    if not isinstance(session_id, str) or not _SESSION_RE.match(session_id):
        raise ValueError("session_id must match ^[A-Za-z0-9._:-]{1,128}$.")
    return session_id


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


def _scan_joined_string_buckets(
    buckets: Sequence[Sequence[str]],
    *,
    registered_secrets: Sequence[str],
) -> None:
    secret_bytes_list = tuple(s.encode("utf-8") for s in registered_secrets)
    for bucket in buckets:
        if not bucket:
            continue
        for probe in (" ".join(bucket), "".join(bucket)):
            unq = _unquote_fixed_point(probe)
            if any(unicodedata.category(ch) == "Cf" for ch in unq):
                raise TemporalMonitorError("Encoded Unicode format/BiDi character blocked by temporal monitor.")
            nfkc = unicodedata.normalize("NFKC", unq)
            poison = _detect_prompt_poisoning(unq) or _detect_prompt_poisoning(nfkc)
            if poison is not None:
                raise TemporalMonitorError(f"Multi-chunk or encoded prompt poisoning blocked ({poison}).")
            no_ws = _WS_RE.sub("", nfkc)
            low_no_ws = no_ws.lower()
            for spat in _HIGH_CONF_SECRET_PATTERNS:
                if spat.search(nfkc):
                    raise TemporalMonitorError("High-confidence credential pattern blocked by temporal monitor.")
            for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                if sec in unq or sec in nfkc or sec in no_ws:
                    raise TemporalMonitorError("Registered runtime secret blocked by temporal monitor.")
                sec_hex = sec_b.hex()
                if len(sec_hex) >= 10 and (sec_hex in low_no_ws or sec_hex[1:-1] in low_no_ws):
                    raise TemporalMonitorError("Hex-encoded runtime secret blocked by temporal monitor.")
                for bm in _b64_invariants(sec_b):
                    if bm in no_ws:
                        raise TemporalMonitorError("Base64-encoded runtime secret blocked by temporal monitor.")

            for b64_m in _B64_TOKEN_RE.finditer(no_ws):
                tok = b64_m.group(0).replace("-", "+").replace("_", "/")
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
                            raise TemporalMonitorError("Decoded Base64 runtime secret blocked by temporal monitor.")
                    dec_text = dec.decode("utf-8", errors="ignore")
                    if dec_text:
                        if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                            raise TemporalMonitorError("Decoded Base64 prompt worm blocked by temporal monitor.")
                        for spat in _HIGH_CONF_SECRET_PATTERNS:
                            if spat.search(dec_text):
                                raise TemporalMonitorError(
                                    "Decoded Base64 credential pattern blocked by temporal monitor."
                                )


def _scan_arguments_safety(
    arguments: Mapping[str, object],
    *,
    expected_tenant_id: str,
    registered_secrets: Sequence[str],
    depth: int = 0,
    key_strings: list[str] | None = None,
    value_strings: list[str] | None = None,
) -> Mapping[str, object]:
    if depth > 16:
        raise TemporalQuotaExceededError("Temporal step arguments exceed max nesting depth 16.")
    if not isinstance(arguments, Mapping):
        raise TypeError("arguments must be a Mapping.")
    k_bucket = [] if key_strings is None else key_strings
    v_bucket = [] if value_strings is None else value_strings
    clean_map: dict[str, object] = {}

    for k, v in arguments.items():
        if not isinstance(k, str) or not _KEY_RE.match(k):
            raise ValueError(f"Argument key {k!r} must match ^[A-Za-z0-9_.-]{{1,64}}$.")
        if k in _FORBIDDEN_KEYS or (k.startswith("__") and k.endswith("__")):
            raise ValueError(f"Forbidden argument key: {k!r}")
        k.encode("utf-8")
        k_bucket.append(k)

        norm_k = _NON_ALNUM_RE.sub("", k.lower())
        if norm_k in _TENANT_KEY_ALIASES:
            if not isinstance(v, str) or not hmac.compare_digest(
                v.encode("utf-8"),
                expected_tenant_id.encode("utf-8"),
            ):
                raise TemporalMonitorError(f"Cross-tenant or non-string tenant alias bleed in '{k}'.")

        clean_map[k] = _scan_value_node(
            v,
            expected_tenant_id=expected_tenant_id,
            registered_secrets=registered_secrets,
            depth=depth + 1,
            k_bucket=k_bucket,
            v_bucket=v_bucket,
        )

    if depth == 0:
        _scan_joined_string_buckets(
            (v_bucket, k_bucket, k_bucket + v_bucket),
            registered_secrets=registered_secrets,
        )
    return clean_map


def _scan_value_node(
    val: object,
    *,
    expected_tenant_id: str,
    registered_secrets: Sequence[str],
    depth: int,
    k_bucket: list[str],
    v_bucket: list[str],
) -> object:
    if depth > 16:
        raise TemporalQuotaExceededError("Temporal step arguments exceed max nesting depth 16.")
    if val is None or isinstance(val, (bool, int)):
        return val
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError("Non-finite float (NaN/Infinity) forbidden in temporal arguments.")
        return val
    if isinstance(val, str):
        if "\x00" in val:
            raise ValueError("NUL byte forbidden in temporal argument string.")
        val.encode("utf-8")
        if any(unicodedata.category(ch) == "Cf" for ch in val):
            raise TemporalMonitorError("Unicode format/BiDi control characters forbidden in temporal arguments.")
        poison = _detect_prompt_poisoning(val)
        if poison is not None:
            raise TemporalMonitorError(f"Prompt poisoning blocked in temporal arguments ({poison}).")
        v_bucket.append(val)
        return val
    if isinstance(val, Mapping):
        return _scan_arguments_safety(
            val,
            expected_tenant_id=expected_tenant_id,
            registered_secrets=registered_secrets,
            depth=depth,
            key_strings=k_bucket,
            value_strings=v_bucket,
        )
    if isinstance(val, (list, tuple)):
        if len(val) > 256:
            raise TemporalQuotaExceededError("Temporal argument list exceeds 256 items.")
        return [
            _scan_value_node(
                item,
                expected_tenant_id=expected_tenant_id,
                registered_secrets=registered_secrets,
                depth=depth + 1,
                k_bucket=k_bucket,
                v_bucket=v_bucket,
            )
            for item in val
        ]
    raise TypeError(f"Unsupported value type in temporal arguments: {type(val).__name__}")


def _extract_canonical_correlation_token(
    arguments: Mapping[str, object],
    correlation_keys: tuple[str, ...],
) -> str:
    """Serialize exact type-tagged correlation values so `1` vs `'1'` vs `True` never collide."""
    if not correlation_keys:
        return "__SESSION_GLOBAL__"
    binding_doc: dict[str, object] = {}
    for ck in correlation_keys:
        if ck not in arguments:
            raise TemporalInvariantViolationError(
                f"Missing required temporal correlation key '{ck}' in action arguments."
            )
        raw_v = arguments[ck]
        if not isinstance(raw_v, (str, int, bool)) or raw_v is None:
            raise TemporalInvariantViolationError(
                f"Temporal correlation key '{ck}' must bind a scalar str/int/bool value."
            )
        if isinstance(raw_v, str) and not raw_v:
            raise TemporalInvariantViolationError(
                f"Temporal correlation key '{ck}' cannot be an empty string."
            )
        binding_doc[ck] = [type(raw_v).__name__, raw_v]
    return json.dumps(binding_doc, separators=(",", ":"), sort_keys=True, allow_nan=False)


@dataclass(frozen=True)
class TemporalSafetyRule:
    """Declarative Linear Temporal Logic safety or bounded-liveness rule."""

    rule_id: str
    operator: TemporalOperator
    target_action: str
    anchor_action: str | None = None
    correlation_keys: tuple[str, ...] = ()
    window_seconds: int | None = None
    consume_prerequisite: bool = False

    def __post_init__(self) -> None:
        _validate_id(self.rule_id, "rule_id")
        if not isinstance(self.operator, TemporalOperator):
            raise TypeError("operator must be a TemporalOperator.")
        _validate_id(self.target_action, "target_action")
        if self.operator == TemporalOperator.AT_MOST_ONCE:
            if self.anchor_action is not None:
                raise ValueError("AT_MOST_ONCE rules must not set anchor_action.")
        else:
            if self.anchor_action is None:
                raise ValueError(f"{self.operator.value} rules require anchor_action.")
            _validate_id(self.anchor_action, "anchor_action")
            if self.anchor_action == self.target_action:
                raise ValueError("anchor_action and target_action must be distinct.")

        if not isinstance(self.correlation_keys, tuple) or len(self.correlation_keys) > 8:
            raise ValueError("correlation_keys must be a tuple of <= 8 key names.")
        seen_ck: set[str] = set()
        for ck in self.correlation_keys:
            if not isinstance(ck, str) or not _KEY_RE.match(ck):
                raise ValueError(f"Invalid correlation key name: {ck!r}")
            if ck in seen_ck:
                raise ValueError(f"Duplicate correlation key '{ck}'.")
            seen_ck.add(ck)
        object.__setattr__(self, "correlation_keys", tuple(sorted(self.correlation_keys)))

        if self.operator == TemporalOperator.OBLIGATES_WITHIN:
            if not _is_strict_int(self.window_seconds) or int(self.window_seconds) < 1 or int(self.window_seconds) > 3600:
                raise ValueError("OBLIGATES_WITHIN requires window_seconds in [1, 3600].")
        elif self.window_seconds is not None:
            if self.operator != TemporalOperator.REQUIRES_PRIOR:
                raise ValueError(f"window_seconds is not supported for {self.operator.value}.")
            if not _is_strict_int(self.window_seconds) or int(self.window_seconds) < 1 or int(self.window_seconds) > 3600:
                raise ValueError("REQUIRES_PRIOR window_seconds must be in [1, 3600].")

        if not isinstance(self.consume_prerequisite, bool):
            raise TypeError("consume_prerequisite must be a bool.")
        if self.consume_prerequisite and self.operator != TemporalOperator.REQUIRES_PRIOR:
            raise ValueError("consume_prerequisite=True is only valid for REQUIRES_PRIOR rules.")


@dataclass
class _PendingObligation:
    rule_id: str
    anchor_action: str
    target_action: str
    correlation_token: str
    opened_at_ms: int
    deadline_ms: int


@dataclass
class _InFlightStepReservation:
    reservation_id: str
    tenant_id: str
    session_id: str
    action_name: str
    reserved_once_keys: list[tuple[str, str]]
    # (rule_id, correlation_token, consumed_timestamp_ms)
    reserved_prereq_credits: list[tuple[str, str, int]]
    reserved_obligation_slots: int


@dataclass
class _SessionAutomatonState:
    tenant_id: str
    session_id: str
    step_count: int
    last_activity_ms: int
    trace_chain_hash: str
    available_prerequisites: dict[tuple[str, str], list[int]]
    active_ratchets: set[tuple[str, str]]
    executed_once_keys: set[tuple[str, str]]
    in_flight_once_keys: set[tuple[str, str]]
    in_flight_obligation_slots: int
    active_reservations: int
    pending_obligations: list[_PendingObligation]


@dataclass(frozen=True)
class TemporalTransitionReceipt:
    """Cryptographically sealed proof that a session action satisfied all LTL invariants."""

    tenant_id: str
    session_id: str
    action_name: str
    step_index: int
    trace_chain_hash: str
    fulfilled_obligation_rules: tuple[str, ...]
    opened_obligation_rules: tuple[str, ...]
    audit_seq: int
    sealed_trace_proof: str


class TemporalSequenceMonitor:
    """Stateful LTL / DFA sequence monitor enforcing multi-step temporal invariants per session."""

    MAX_RULES = 256
    MAX_TRACKED_TENANTS = 256
    MAX_SESSIONS_PER_TENANT = 256
    MAX_PENDING_OBLIGATIONS_PER_SESSION = 64
    MAX_PREREQ_CREDITS_PER_KEY = 64
    IDLE_SESSION_TTL_MS = 1_800_000  # 30 minutes for constraint-free idle sessions
    RATCHET_SESSION_RETENTION_TTL_MS = 86_400_000  # 24 hours before quiescent ratchet sessions tombstone
    MAX_SESSION_TOMBSTONES = 8_192
    MAX_CONSUMED_PROOFS = 8_192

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
        self._rules: OrderedDict[str, TemporalSafetyRule] = OrderedDict()
        self._sessions: OrderedDict[str, OrderedDict[str, _SessionAutomatonState]] = OrderedDict()
        self._reservations: dict[str, _InFlightStepReservation] = {}
        self._expired_session_tombstones: OrderedDict[tuple[str, str], int] = OrderedDict()
        self._registered_secrets: set[str] = set()
        self._consumed_proof_seqs: set[int] = set()
        self._evicted_proof_seq_watermark: int = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        """Register a runtime secret so it can never enter temporal correlation or proof metadata."""
        if not isinstance(secret_value, str) or len(secret_value) < 6 or "\x00" in secret_value:
            raise ValueError("secret_value must be a non-NUL string of >= 6 chars.")
        secret_value.encode("utf-8")
        with self._lock:
            self._registered_secrets.add(secret_value)

    @property
    def has_active_rules(self) -> bool:
        with self._lock:
            return bool(self._rules)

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
            raise KeyLifecycleError("TemporalSequenceMonitor requires an ACTIVE key in CryptoAgileKeyRing.")

    def register_rule(self, rule: TemporalSafetyRule) -> None:
        """Register an immutable LTL `TemporalSafetyRule` before session traffic begins."""
        if not isinstance(rule, TemporalSafetyRule):
            raise TypeError("rule must be a TemporalSafetyRule.")
        with self._lock:
            existing = self._rules.get(rule.rule_id)
            if existing is not None:
                if existing != rule:
                    raise ValueError(f"Conflicting TemporalSafetyRule already registered for '{rule.rule_id}'.")
                return
            if any(
                s.step_count > 0 or s.active_reservations > 0
                for t_map in self._sessions.values()
                for s in t_map.values()
            ):
                raise TemporalMonitorError(
                    "Cannot register new TemporalSafetyRule after sessions have already executed steps."
                )
            if len(self._rules) >= self.MAX_RULES:
                raise TemporalQuotaExceededError(f"Maximum temporal rules ({self.MAX_RULES}) exceeded.")
            self._rules[rule.rule_id] = rule

    def list_rules(self) -> tuple[TemporalSafetyRule, ...]:
        with self._lock:
            return tuple(self._rules.values())

    def has_rules_for_action(self, action_name: str) -> bool:
        with self._lock:
            return any(
                r.target_action == action_name or r.anchor_action == action_name
                for r in self._rules.values()
            )

    def _record_tombstone_locked(self, tenant_id: str, session_id: str, now_ms: int) -> None:
        key = (tenant_id, session_id)
        self._expired_session_tombstones[key] = now_ms
        self._expired_session_tombstones.move_to_end(key)
        while len(self._expired_session_tombstones) > self.MAX_SESSION_TOMBSTONES:
            self._expired_session_tombstones.popitem(last=False)

    def _try_reclaim_session_locked(
        self,
        t_map: OrderedDict[str, _SessionAutomatonState],
        s_id: str,
        s_obj: _SessionAutomatonState,
        now_ms: int,
    ) -> bool:
        """Reclaim clean idle sessions after 30m, or tombstoned quiescent ratchet sessions after 24h."""
        if s_obj.pending_obligations or s_obj.active_reservations > 0:
            return False
        idle_ms = now_ms - s_obj.last_activity_ms
        has_ratchets_or_once = bool(s_obj.active_ratchets or s_obj.executed_once_keys)
        if not has_ratchets_or_once and idle_ms >= self.IDLE_SESSION_TTL_MS:
            del t_map[s_id]
            return True
        if has_ratchets_or_once and idle_ms >= self.RATCHET_SESSION_RETENTION_TTL_MS:
            del t_map[s_id]
            self._record_tombstone_locked(s_obj.tenant_id, s_id, now_ms)
            return True
        return False

    def _get_or_create_session_locked(
        self,
        tenant_id: str,
        session_id: str,
        now_ms: int,
        *,
        create_if_missing: bool,
    ) -> _SessionAutomatonState | None:
        if (tenant_id, session_id) in self._expired_session_tombstones:
            raise TemporalInvariantViolationError(
                f"Session '{session_id}' expired and was tombstoned; open a fresh session_id."
            )
        t_map = self._sessions.get(tenant_id)
        if t_map is not None and session_id in t_map:
            return t_map[session_id]
        if not create_if_missing:
            return None

        if t_map is None:
            if len(self._sessions) >= self.MAX_TRACKED_TENANTS:
                evicted_tid: str | None = None
                for cand_tid, cand_sessions in list(self._sessions.items()):
                    for s_id, s_obj in list(cand_sessions.items()):
                        self._try_reclaim_session_locked(cand_sessions, s_id, s_obj, now_ms)
                    if not cand_sessions:
                        evicted_tid = cand_tid
                        break
                if evicted_tid is None:
                    raise TemporalQuotaExceededError(
                        f"Maximum tracked tenants ({self.MAX_TRACKED_TENANTS}) reached in TemporalSequenceMonitor."
                    )
                del self._sessions[evicted_tid]
            t_map = OrderedDict()
            self._sessions[tenant_id] = t_map

        if len(t_map) >= self.MAX_SESSIONS_PER_TENANT:
            for s_id, s_obj in list(t_map.items()):
                if self._try_reclaim_session_locked(t_map, s_id, s_obj, now_ms):
                    break
            if len(t_map) >= self.MAX_SESSIONS_PER_TENANT:
                raise TemporalQuotaExceededError(
                    f"Per-tenant active temporal session quota ({self.MAX_SESSIONS_PER_TENANT}) reached."
                )

        genesis = hashlib.sha256(f"ltl-genesis-v1|{tenant_id}|{session_id}".encode("utf-8")).hexdigest()
        sess = _SessionAutomatonState(
            tenant_id=tenant_id,
            session_id=session_id,
            step_count=0,
            last_activity_ms=now_ms,
            trace_chain_hash=genesis,
            available_prerequisites={},
            active_ratchets=set(),
            executed_once_keys=set(),
            in_flight_once_keys=set(),
            in_flight_obligation_slots=0,
            active_reservations=0,
            pending_obligations=[],
        )
        t_map[session_id] = sess
        return sess

    def _check_preconditions_locked(
        self,
        *,
        sess: _SessionAutomatonState | None,
        action_name: str,
        arguments: Mapping[str, object],
        rules_snapshot: Sequence[TemporalSafetyRule],
        now_ms: int,
    ) -> str | None:
        if sess is not None:
            for ob in sess.pending_obligations:
                if now_ms > ob.deadline_ms:
                    return (
                        f"Rule '{ob.rule_id}' (OBLIGATES_WITHIN): pending obligation from '{ob.anchor_action}' "
                        f"to execute '{ob.target_action}' expired at {ob.deadline_ms}ms (now={now_ms}ms)."
                    )

        pending_ob_adds = 0
        for rule in rules_snapshot:
            if rule.target_action == action_name:
                try:
                    corr_tok = _extract_canonical_correlation_token(arguments, rule.correlation_keys)
                except TemporalInvariantViolationError as exc:
                    return f"Rule '{rule.rule_id}': {exc}"

                key = (rule.rule_id, corr_tok)
                if rule.operator == TemporalOperator.AT_MOST_ONCE:
                    if sess is not None and (key in sess.executed_once_keys or key in sess.in_flight_once_keys):
                        return (
                            f"Rule '{rule.rule_id}' (AT_MOST_ONCE): action '{action_name}' already executed or "
                            f"in-flight for correlation={corr_tok} in session '{sess.session_id}'."
                        )

                elif rule.operator == TemporalOperator.FORBIDDEN_AFTER:
                    if sess is not None and key in sess.active_ratchets:
                        return (
                            f"Rule '{rule.rule_id}' (FORBIDDEN_AFTER): action '{action_name}' is permanently "
                            f"forbidden after '{rule.anchor_action}' in session '{sess.session_id}'."
                        )

                elif rule.operator == TemporalOperator.REQUIRES_PRIOR:
                    ts_list = [] if sess is None else sess.available_prerequisites.get(key, [])
                    if rule.window_seconds is not None:
                        min_ts = now_ms - (int(rule.window_seconds) * 1000)
                        valid_ts = [t for t in ts_list if t >= min_ts]
                    else:
                        valid_ts = list(ts_list)
                    if not valid_ts:
                        return (
                            f"Rule '{rule.rule_id}' (REQUIRES_PRIOR): action '{action_name}' requires prior "
                            f"'{rule.anchor_action}' with matching correlation={corr_tok}."
                        )

            if rule.anchor_action == action_name:
                if rule.correlation_keys:
                    try:
                        _extract_canonical_correlation_token(arguments, rule.correlation_keys)
                    except TemporalInvariantViolationError as exc:
                        return f"Rule '{rule.rule_id}' anchor '{action_name}': {exc}"
                if rule.operator == TemporalOperator.OBLIGATES_WITHIN:
                    pending_ob_adds += 1
                    cur_obs = (
                        0
                        if sess is None
                        else (len(sess.pending_obligations) + sess.in_flight_obligation_slots)
                    )
                    if cur_obs + pending_ob_adds > self.MAX_PENDING_OBLIGATIONS_PER_SESSION:
                        return (
                            f"Rule '{rule.rule_id}' (OBLIGATES_WITHIN): session reached max "
                            f"pending obligations ({self.MAX_PENDING_OBLIGATIONS_PER_SESSION})."
                        )

        return None

    def _record_violation_and_raise(
        self,
        *,
        tenant_id: str,
        actor: str,
        session_id: str,
        action_name: str,
        reason: str,
    ) -> None:
        self._audit.append(
            tenant_id=tenant_id,
            actor=actor,
            action="TEMPORAL_LTL_VIOLATION_BLOCKED",
            details={
                "action_name": action_name,
                "reason": reason[:240],
                "session_id": session_id,
            },
        )
        self._containment.record_tenant_anomaly(
            tenant_id=tenant_id,
            reason=f"TemporalLTLViolation:{action_name}",
        )
        raise TemporalInvariantViolationError(reason)

    def evaluate_pre_step(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        action_name: str,
        arguments: Mapping[str, object],
        required_scope: str = "gateway:invoke",
    ) -> None:
        """Non-mutating pre-execution gate verifying LTL preconditions."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_session_id(session_id)
        _validate_id(action_name, "action_name")
        _validate_clean_str(required_scope, "required_scope", max_len=64)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)

        _scan_arguments_safety(
            arguments,
            expected_tenant_id=claims.tenant_id,
            registered_secrets=secrets_snap,
        )

        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            rules_snap = tuple(self._rules.values())
            sess = self._get_or_create_session_locked(
                claims.tenant_id,
                session_id,
                now_ms,
                create_if_missing=False,
            )
            violation = self._check_preconditions_locked(
                sess=sess,
                action_name=action_name,
                arguments=arguments,
                rules_snapshot=rules_snap,
                now_ms=now_ms,
            )

        if violation is not None:
            self._record_violation_and_raise(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                session_id=session_id,
                action_name=action_name,
                reason=violation,
            )

    def reserve_pre_step(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        action_name: str,
        arguments: Mapping[str, object],
        required_scope: str = "gateway:invoke",
    ) -> str:
        """Atomically verify LTL preconditions AND lock in-flight `AT_MOST_ONCE` & `consume_prerequisite` credits."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_session_id(session_id)
        _validate_id(action_name, "action_name")
        _validate_clean_str(required_scope, "required_scope", max_len=64)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)

        _scan_arguments_safety(
            arguments,
            expected_tenant_id=claims.tenant_id,
            registered_secrets=secrets_snap,
        )

        violation: str | None = None
        res_id = ""
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            rules_snap = tuple(self._rules.values())
            existing_sess = self._get_or_create_session_locked(
                claims.tenant_id,
                session_id,
                now_ms,
                create_if_missing=False,
            )
            violation = self._check_preconditions_locked(
                sess=existing_sess,
                action_name=action_name,
                arguments=arguments,
                rules_snapshot=rules_snap,
                now_ms=now_ms,
            )
            if violation is None:
                sess = self._get_or_create_session_locked(
                    claims.tenant_id,
                    session_id,
                    now_ms,
                    create_if_missing=True,
                )
                assert sess is not None
                reserved_once: list[tuple[str, str]] = []
                reserved_credits: list[tuple[str, str, int]] = []
                reserved_ob_slots = 0

                for rule in rules_snap:
                    if rule.target_action == action_name:
                        corr_tok = _extract_canonical_correlation_token(arguments, rule.correlation_keys)
                        key = (rule.rule_id, corr_tok)
                        if rule.operator == TemporalOperator.AT_MOST_ONCE:
                            sess.in_flight_once_keys.add(key)
                            reserved_once.append(key)
                        elif rule.operator == TemporalOperator.REQUIRES_PRIOR and rule.consume_prerequisite:
                            ts_list = sess.available_prerequisites.get(key, [])
                            if rule.window_seconds is not None:
                                min_ts = now_ms - (int(rule.window_seconds) * 1000)
                                ts_list = [t for t in ts_list if t >= min_ts]
                            consumed_ts = ts_list.pop(0)
                            if ts_list:
                                sess.available_prerequisites[key] = ts_list
                            else:
                                sess.available_prerequisites.pop(key, None)
                            reserved_credits.append((rule.rule_id, corr_tok, consumed_ts))
                    if rule.anchor_action == action_name and rule.operator == TemporalOperator.OBLIGATES_WITHIN:
                        reserved_ob_slots += 1

                sess.in_flight_obligation_slots += reserved_ob_slots
                sess.active_reservations += 1
                res_id = f"ltlres-{secrets.token_hex(12)}"
                self._reservations[res_id] = _InFlightStepReservation(
                    reservation_id=res_id,
                    tenant_id=claims.tenant_id,
                    session_id=session_id,
                    action_name=action_name,
                    reserved_once_keys=reserved_once,
                    reserved_prereq_credits=reserved_credits,
                    reserved_obligation_slots=reserved_ob_slots,
                )

        if violation is not None:
            self._record_violation_and_raise(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                session_id=session_id,
                action_name=action_name,
                reason=violation,
            )
        return res_id

    def abort_step_reservation(self, reservation_id: str) -> None:
        """Roll back an un-committed pre-step reservation if handler or shadow verification failed."""
        if not isinstance(reservation_id, str) or not reservation_id:
            return
        with self._lock:
            res = self._reservations.pop(reservation_id, None)
            if res is None:
                return
            t_map = self._sessions.get(res.tenant_id)
            sess = None if t_map is None else t_map.get(res.session_id)
            if sess is None:
                return
            for key in res.reserved_once_keys:
                sess.in_flight_once_keys.discard(key)
            for rule_id, corr_tok, ts_val in res.reserved_prereq_credits:
                bucket = sess.available_prerequisites.setdefault((rule_id, corr_tok), [])
                bucket.append(ts_val)
                bucket.sort()
            sess.in_flight_obligation_slots = max(0, sess.in_flight_obligation_slots - res.reserved_obligation_slots)
            sess.active_reservations = max(0, sess.active_reservations - 1)

    def commit_step_transition(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        action_name: str,
        arguments: Mapping[str, object],
        reservation_id: str | None = None,
        required_scope: str = "gateway:invoke",
    ) -> TemporalTransitionReceipt:
        """Atomically finalize LTL transition, chain argument-committed trace digest, and seal a trace receipt."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_session_id(session_id)
        _validate_id(action_name, "action_name")
        _validate_clean_str(required_scope, "required_scope", max_len=64)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            if reservation_id is not None:
                self.abort_step_reservation(reservation_id)
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)

        clean_args = _scan_arguments_safety(
            arguments,
            expected_tenant_id=claims.tenant_id,
            registered_secrets=secrets_snap,
        )
        args_sha256 = hashlib.sha256(
            json.dumps(clean_args, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        ).hexdigest()

        fulfilled_rules: list[str] = []
        opened_rules: list[str] = []
        violation: str | None = None
        step_idx = 0
        new_trace_hash = ""
        entry = None

        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            rules_snap = tuple(self._rules.values())
            res_obj: _InFlightStepReservation | None = None
            if reservation_id is not None:
                res_obj = self._reservations.pop(reservation_id, None)
                if (
                    res_obj is None
                    or res_obj.tenant_id != claims.tenant_id
                    or res_obj.session_id != session_id
                    or res_obj.action_name != action_name
                ):
                    raise TemporalMonitorError("Invalid or mismatched temporal reservation_id.")

            existing_sess = self._get_or_create_session_locked(
                claims.tenant_id,
                session_id,
                now_ms,
                create_if_missing=False,
            )

            if res_obj is None:
                violation = self._check_preconditions_locked(
                    sess=existing_sess,
                    action_name=action_name,
                    arguments=arguments,
                    rules_snapshot=rules_snap,
                    now_ms=now_ms,
                )
            else:
                # Release in-flight reservation counters before committing permanent state
                assert existing_sess is not None
                for key in res_obj.reserved_once_keys:
                    existing_sess.in_flight_once_keys.discard(key)
                existing_sess.in_flight_obligation_slots = max(
                    0,
                    existing_sess.in_flight_obligation_slots - res_obj.reserved_obligation_slots,
                )
                existing_sess.active_reservations = max(0, existing_sess.active_reservations - 1)
                # Still check if a FORBIDDEN_AFTER ratchet or obligation deadline expired while handler ran
                for ob in existing_sess.pending_obligations:
                    if now_ms > ob.deadline_ms:
                        violation = (
                            f"Rule '{ob.rule_id}' (OBLIGATES_WITHIN): pending obligation expired at "
                            f"{ob.deadline_ms}ms (now={now_ms}ms)."
                        )
                        break
                if violation is None:
                    for rule in rules_snap:
                        if rule.target_action == action_name and rule.operator == TemporalOperator.FORBIDDEN_AFTER:
                            corr_tok = _extract_canonical_correlation_token(arguments, rule.correlation_keys)
                            if (rule.rule_id, corr_tok) in existing_sess.active_ratchets:
                                violation = (
                                    f"Rule '{rule.rule_id}' (FORBIDDEN_AFTER): action '{action_name}' ratcheted off."
                                )
                                break
                if violation is not None:
                    # Restore reserved prerequisite credits if aborted by concurrent ratchet/expiry
                    for r_id, c_tok, ts_v in res_obj.reserved_prereq_credits:
                        b = existing_sess.available_prerequisites.setdefault((r_id, c_tok), [])
                        b.append(ts_v)
                        b.sort()

            if violation is None:
                sess = self._get_or_create_session_locked(
                    claims.tenant_id,
                    session_id,
                    now_ms,
                    create_if_missing=True,
                )
                assert sess is not None

                already_consumed_rules = (
                    set()
                    if res_obj is None
                    else {(r_id, c_tok) for r_id, c_tok, _ in res_obj.reserved_prereq_credits}
                )

                for rule in rules_snap:
                    if rule.target_action == action_name:
                        corr_tok = _extract_canonical_correlation_token(arguments, rule.correlation_keys)
                        key = (rule.rule_id, corr_tok)
                        if rule.operator == TemporalOperator.AT_MOST_ONCE:
                            sess.executed_once_keys.add(key)
                        elif rule.operator == TemporalOperator.REQUIRES_PRIOR:
                            if key not in already_consumed_rules:
                                ts_list = sess.available_prerequisites.get(key, [])
                                if rule.window_seconds is not None:
                                    min_ts = now_ms - (int(rule.window_seconds) * 1000)
                                    ts_list = [t for t in ts_list if t >= min_ts]
                                if rule.consume_prerequisite and ts_list:
                                    ts_list = ts_list[1:]
                                if ts_list:
                                    sess.available_prerequisites[key] = ts_list
                                else:
                                    sess.available_prerequisites.pop(key, None)
                        elif rule.operator == TemporalOperator.OBLIGATES_WITHIN:
                            for idx, ob in enumerate(sess.pending_obligations):
                                if ob.rule_id == rule.rule_id and ob.correlation_token == corr_tok:
                                    sess.pending_obligations.pop(idx)
                                    fulfilled_rules.append(rule.rule_id)
                                    break

                for rule in rules_snap:
                    if rule.anchor_action == action_name:
                        corr_tok = _extract_canonical_correlation_token(arguments, rule.correlation_keys)
                        key = (rule.rule_id, corr_tok)
                        if rule.operator == TemporalOperator.REQUIRES_PRIOR:
                            bucket = sess.available_prerequisites.setdefault(key, [])
                            if len(bucket) >= self.MAX_PREREQ_CREDITS_PER_KEY:
                                bucket.pop(0)
                            bucket.append(now_ms)
                        elif rule.operator == TemporalOperator.FORBIDDEN_AFTER:
                            sess.active_ratchets.add(key)
                        elif rule.operator == TemporalOperator.OBLIGATES_WITHIN:
                            deadline = now_ms + (int(rule.window_seconds or 0) * 1000)
                            sess.pending_obligations.append(
                                _PendingObligation(
                                    rule_id=rule.rule_id,
                                    anchor_action=action_name,
                                    target_action=rule.target_action,
                                    correlation_token=corr_tok,
                                    opened_at_ms=now_ms,
                                    deadline_ms=deadline,
                                )
                            )
                            opened_rules.append(rule.rule_id)

                sess.step_count += 1
                sess.last_activity_ms = now_ms
                step_idx = sess.step_count
                fields = (
                    "ltl-step-v1",
                    sess.trace_chain_hash,
                    str(step_idx),
                    action_name,
                    str(now_ms),
                    args_sha256,
                )
                step_frame = "|".join(f"{len(f)}:{f}" for f in fields).encode("utf-8")
                new_trace_hash = hashlib.sha256(step_frame).hexdigest()
                sess.trace_chain_hash = new_trace_hash

                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="TEMPORAL_LTL_TRANSITION_COMMITTED",
                    details={
                        "action_name": action_name,
                        "args_sha256": args_sha256,
                        "fulfilled_obligations": sorted(fulfilled_rules),
                        "opened_obligations": sorted(opened_rules),
                        "session_id": session_id,
                        "step_index": step_idx,
                        "trace_chain_hash": new_trace_hash,
                    },
                )

        if violation is not None:
            self._record_violation_and_raise(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                session_id=session_id,
                action_name=action_name,
                reason=violation,
            )

        assert entry is not None
        proof_doc = {
            "action_name": action_name,
            "actor_subject": claims.subject,
            "args_sha256": args_sha256,
            "audit_entry_hash": entry.entry_hash,
            "audit_seq": entry.seq,
            "fulfilled_obligations": sorted(fulfilled_rules),
            "opened_obligations": sorted(opened_rules),
            "session_id": session_id,
            "step_index": step_idx,
            "tenant_id": claims.tenant_id,
            "trace_chain_hash": new_trace_hash,
        }
        sealed = self._keyring.seal(
            payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            purpose=TEMPORAL_TRACE_PROOF_PURPOSE,
        )
        return TemporalTransitionReceipt(
            tenant_id=claims.tenant_id,
            session_id=session_id,
            action_name=action_name,
            step_index=step_idx,
            trace_chain_hash=new_trace_hash,
            fulfilled_obligation_rules=tuple(sorted(fulfilled_rules)),
            opened_obligation_rules=tuple(sorted(opened_rules)),
            audit_seq=entry.seq,
            sealed_trace_proof=sealed,
        )

    def verify_session_quiescent(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        required_scope: str = "gateway:invoke",
    ) -> str:
        """Verify zero unfulfilled `OBLIGATES_WITHIN` obligations remain open at session close."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_session_id(session_id)
        _validate_clean_str(required_scope, "required_scope", max_len=64)

        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        unfulfilled_msg: str | None = None
        trace_hash = ""
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            sess = self._get_or_create_session_locked(
                claims.tenant_id,
                session_id,
                now_ms,
                create_if_missing=False,
            )
            if sess is None:
                trace_hash = hashlib.sha256(
                    f"ltl-genesis-v1|{claims.tenant_id}|{session_id}".encode("utf-8")
                ).hexdigest()
            elif sess.pending_obligations:
                first = sess.pending_obligations[0]
                unfulfilled_msg = (
                    f"Session '{session_id}' cannot close quiescently: pending obligation rule "
                    f"'{first.rule_id}' requires '{first.target_action}' after '{first.anchor_action}'."
                )
            else:
                trace_hash = sess.trace_chain_hash

        if unfulfilled_msg is not None:
            self._record_violation_and_raise(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                session_id=session_id,
                action_name="SESSION_FINALIZE_QUIESCENCE",
                reason=unfulfilled_msg,
            )
        return trace_hash

    def verify_trace_proof(
        self,
        *,
        sealed_trace_proof: str,
        expected_tenant_id: str,
        expected_session_id: str,
        expected_action_name: str,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify ledger anchoring, session/action/details binding, and single-use consumption of a trace proof."""
        if not isinstance(sealed_trace_proof, str) or not sealed_trace_proof:
            raise TemporalProofVerificationError("sealed_trace_proof must be a non-empty string.")
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_session_id(expected_session_id)
        _validate_id(expected_action_name, "expected_action_name")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise TemporalProofVerificationError(f"Kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw = self._keyring.open(
                envelope=sealed_trace_proof,
                expected_purpose=TEMPORAL_TRACE_PROOF_PURPOSE,
            )
            text = raw.decode("utf-8")
            _precheck_json_nesting_depth(text, 10)
            doc = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise TemporalProofVerificationError(f"Temporal trace proof verification failed: {exc}") from exc

        if not isinstance(doc, dict):
            raise TemporalProofVerificationError("Malformed temporal trace proof JSON.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise TemporalProofVerificationError("Temporal trace proof tenant_id mismatch.")
        if not hmac.compare_digest(
            str(doc.get("session_id", "")).encode("utf-8"),
            expected_session_id.encode("utf-8"),
        ):
            raise TemporalProofVerificationError("Temporal trace proof session_id mismatch.")
        if not hmac.compare_digest(
            str(doc.get("action_name", "")).encode("utf-8"),
            expected_action_name.encode("utf-8"),
        ):
            raise TemporalProofVerificationError("Temporal trace proof action_name mismatch.")

        seq = doc.get("audit_seq")
        entry_hash = doc.get("audit_entry_hash")
        if not _is_strict_int(seq) or int(seq) <= 0 or not isinstance(entry_hash, str) or len(entry_hash) != 64:
            raise TemporalProofVerificationError("Temporal trace proof missing valid audit_seq or audit_entry_hash.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise TemporalProofVerificationError(f"Audit chain integrity failed: {exc}") from exc
        if int(seq) > len(entries):
            raise TemporalProofVerificationError("Temporal trace proof audit_seq exceeds ledger length.")
        ledger_entry = entries[int(seq) - 1]
        if (
            ledger_entry.action != "TEMPORAL_LTL_TRANSITION_COMMITTED"
            or not hmac.compare_digest(ledger_entry.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            or not hmac.compare_digest(ledger_entry.entry_hash.encode("ascii"), entry_hash.encode("ascii"))
        ):
            raise TemporalProofVerificationError("Temporal trace proof audit_entry_hash/tenant mismatch against ledger.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 10)
            details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ValueError, json.JSONDecodeError) as exc:
            raise TemporalProofVerificationError(f"Corrupted temporal audit details_json: {exc}") from exc

        if (
            not isinstance(details, dict)
            or details.get("session_id") != expected_session_id
            or details.get("action_name") != expected_action_name
            or details.get("step_index") != doc.get("step_index")
            or details.get("trace_chain_hash") != doc.get("trace_chain_hash")
        ):
            raise TemporalProofVerificationError("Temporal trace proof claims diverge from live audit details_json!")

        with self._lock:
            if int(seq) <= self._evicted_proof_seq_watermark or int(seq) in self._consumed_proof_seqs:
                raise TemporalProofVerificationError(f"Replay detected for temporal trace proof at seq={seq}.")
            if consume_once:
                self._consumed_proof_seqs.add(int(seq))
                if len(self._consumed_proof_seqs) > self.MAX_CONSUMED_PROOFS:
                    lowest = min(self._consumed_proof_seqs)
                    self._consumed_proof_seqs.remove(lowest)
                    self._evicted_proof_seq_watermark = max(self._evicted_proof_seq_watermark, lowest)

        return MappingProxyType(doc)
