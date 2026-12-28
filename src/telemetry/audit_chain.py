"""Tamper-Evident Audit Hash Chain & Canary Honey-Token Tripwires.

Defends against patient/persistent attackers performing silent reconnaissance
or attempting to erase/alter audit logs after privilege escalation.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import threading
import time
from typing import Callable

from src.guards.wallet_shield import WalletShield
from src.security.policy import PolicyEngine


GENESIS_PREV_HASH = "0" * 64
_HEX_DIGITS = frozenset("0123456789abcdef")


class AuditTamperError(RuntimeError):
    """Raised when cryptographic audit chain verification detects tampering."""


class CanaryTripwireError(PermissionError):
    """Raised when a honey-token or canary resource is touched."""


def _validate_utf8_nonempty(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field_name} must be a non-empty string.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{field_name} contains invalid UTF-8 surrogates.") from exc
    return value


def _is_canonical_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_DIGITS for ch in value)


def _canonical_details_json(details: Mapping[str, object]) -> str:
    if not isinstance(details, Mapping):
        raise TypeError("details must be a mapping.")
    # Enforce strict JSON serialization (rejects NaN/Infinity and non-JSON objects)
    serialized = json.dumps(
        dict(details),
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    )
    try:
        serialized.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("details contains invalid UTF-8 surrogates.") from exc
    return serialized


def _compute_entry_hash(
    *,
    hmac_key: bytes,
    seq: int,
    timestamp_ms: int,
    tenant_id: str,
    actor: str,
    action: str,
    details_json: str,
    prev_hash: str,
) -> str:
    # Length-prefixed canonical framing prevents field-boundary ambiguity/collisions
    fields = [
        str(seq),
        str(timestamp_ms),
        tenant_id,
        actor,
        action,
        details_json,
        prev_hash,
    ]
    framed = "|".join(f"{len(f)}:{f}" for f in fields).encode("utf-8")
    return hmac.new(hmac_key, framed, hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    timestamp_ms: int
    tenant_id: str
    actor: str
    action: str
    details_json: str
    prev_hash: str
    entry_hash: str


class TamperEvidentAuditLog:
    """Append-only HMAC-SHA256 hash-chained audit sink.

    Every entry commits to the previous entry's MAC (`prev_hash`) and monotonic
    sequence number (`seq`). Deleting, reordering, inserting, or mutating any
    historical entry breaks `verify_integrity()`.
    """

    def __init__(
        self,
        integrity_key: bytes,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(integrity_key, (bytes, bytearray)) or len(integrity_key) < 32:
            raise ValueError("integrity_key must be at least 32 random bytes.")
        # Defensive immutable copy prevents post-init caller bytearray mutation
        self._key = bytes(integrity_key)
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: list[AuditEntry] = []
        self._last_ts_ms: int = 0

    def _read_monotonic_timestamp_ms(self) -> int:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw):
            raise ValueError("Clock returned non-finite timestamp.")
        ts_ms = int(raw * 1000)
        if ts_ms < 0:
            raise ValueError("Clock timestamp must be non-negative.")
        return max(ts_ms, self._last_ts_ms)

    def append(
        self,
        *,
        tenant_id: str,
        actor: str,
        action: str,
        details: Mapping[str, object] | None = None,
    ) -> AuditEntry:
        # Validate UTF-8 encodability BEFORE locking or advancing _last_ts_ms
        _validate_utf8_nonempty(tenant_id, "tenant_id")
        _validate_utf8_nonempty(actor, "actor")
        _validate_utf8_nonempty(action, "action")
        details_json = _canonical_details_json({} if details is None else details)

        with self._lock:
            seq = len(self._entries) + 1
            prev_hash = self._entries[-1].entry_hash if self._entries else GENESIS_PREV_HASH
            ts_ms = self._read_monotonic_timestamp_ms()
            digest = _compute_entry_hash(
                hmac_key=self._key,
                seq=seq,
                timestamp_ms=ts_ms,
                tenant_id=tenant_id,
                actor=actor,
                action=action,
                details_json=details_json,
                prev_hash=prev_hash,
            )
            entry = AuditEntry(
                seq=seq,
                timestamp_ms=ts_ms,
                tenant_id=tenant_id,
                actor=actor,
                action=action,
                details_json=details_json,
                prev_hash=prev_hash,
                entry_hash=digest,
            )
            self._entries.append(entry)
            self._last_ts_ms = ts_ms
            return entry

    def snapshot(self) -> tuple[AuditEntry, ...]:
        """Return an immutable snapshot of all audit entries."""
        with self._lock:
            return tuple(self._entries)

    def head_hash(self) -> str:
        with self._lock:
            return self._entries[-1].entry_hash if self._entries else GENESIS_PREV_HASH

    def verify_integrity(
        self,
        entries: tuple[AuditEntry, ...] | list[AuditEntry] | None = None,
        *,
        expected_count: int | None = None,
        expected_head_hash: str | None = None,
    ) -> bool:
        """Cryptographically verify sequence continuity, monotonic timestamps, and HMAC chain."""
        if expected_count is not None and (
            not isinstance(expected_count, int) or isinstance(expected_count, bool) or expected_count < 0
        ):
            raise ValueError("expected_count must be a non-negative integer.")
        if expected_head_hash is not None:
            if not isinstance(expected_head_hash, str):
                raise ValueError("expected_head_hash must be a string.")
            if not _is_canonical_sha256_hex(expected_head_hash):
                raise AuditTamperError("expected_head_hash is not canonical 64-char lowercase hex.")

        chain = self.snapshot() if entries is None else tuple(entries)

        if expected_count is not None and len(chain) != expected_count:
            raise AuditTamperError(
                f"Audit truncation/insertion detected: expected {expected_count} entries, found {len(chain)}."
            )

        prev_hash = GENESIS_PREV_HASH
        prev_ts_ms = 0
        for idx, entry in enumerate(chain, start=1):
            if not isinstance(entry, AuditEntry):
                raise AuditTamperError(f"Invalid entry type at index {idx}.")
            if (
                not isinstance(entry.seq, int)
                or isinstance(entry.seq, bool)
                or entry.seq != idx
            ):
                raise AuditTamperError(f"Sequence gap or reordering at index {idx} (seq={entry.seq!r}).")
            if (
                not isinstance(entry.timestamp_ms, int)
                or isinstance(entry.timestamp_ms, bool)
                or entry.timestamp_ms < prev_ts_ms
            ):
                raise AuditTamperError(f"Timestamp rollback/tampering at seq {idx}.")
            if (
                not isinstance(entry.tenant_id, str)
                or not entry.tenant_id
                or not isinstance(entry.actor, str)
                or not entry.actor
                or not isinstance(entry.action, str)
                or not entry.action
                or not isinstance(entry.details_json, str)
                or not _is_canonical_sha256_hex(entry.prev_hash)
                or not _is_canonical_sha256_hex(entry.entry_hash)
            ):
                raise AuditTamperError(f"Malformed entry fields or non-canonical hex digest at seq {idx}.")

            if not hmac.compare_digest(entry.prev_hash.encode("ascii"), prev_hash.encode("ascii")):
                raise AuditTamperError(f"Broken prev_hash link at seq {idx}.")

            try:
                expected_mac = _compute_entry_hash(
                    hmac_key=self._key,
                    seq=entry.seq,
                    timestamp_ms=entry.timestamp_ms,
                    tenant_id=entry.tenant_id,
                    actor=entry.actor,
                    action=entry.action,
                    details_json=entry.details_json,
                    prev_hash=prev_hash,
                )
            except UnicodeEncodeError as exc:
                raise AuditTamperError(f"Invalid UTF-8 encoding in entry at seq {idx}.") from exc

            if not hmac.compare_digest(entry.entry_hash.encode("ascii"), expected_mac.encode("ascii")):
                raise AuditTamperError(f"HMAC signature mismatch at seq {idx}.")

            prev_hash = entry.entry_hash
            prev_ts_ms = entry.timestamp_ms

        if expected_head_hash is not None and not hmac.compare_digest(
            prev_hash.encode("ascii"), expected_head_hash.encode("ascii")
        ):
            raise AuditTamperError("Tail truncation detected: head hash mismatch.")

        return True

    def restore_verified_entries(self, entries: Sequence[AuditEntry]) -> int:
        """Atomically hydrate a fresh empty audit log from cryptographically verified disk entries."""
        if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)):
            raise TypeError("entries must be a Sequence of AuditEntry records.")
        candidate = tuple(entries)
        self.verify_integrity(candidate)

        def _no_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
            out: dict[str, object] = {}
            for k, v in pairs:
                if k in out:
                    raise AuditTamperError(f"Duplicate JSON key '{k}' in restored details_json.")
                out[k] = v
            return out

        def _no_constants(token: str) -> object:
            raise AuditTamperError(f"Non-finite JSON constant '{token}' forbidden in restored details_json.")

        for item in candidate:
            depth = 0
            in_str = False
            esc = False
            for ch in item.details_json:
                if in_str:
                    if esc:
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == '"':
                        in_str = False
                    continue
                if ch == '"':
                    in_str = True
                elif ch in ("{", "["):
                    depth += 1
                    if depth > 64:
                        raise AuditTamperError(f"Excessive JSON nesting depth (>64) in details_json at seq {item.seq}.")
                elif ch in ("}", "]"):
                    depth -= 1
                    if depth < 0:
                        raise AuditTamperError(f"Unbalanced JSON brackets in details_json at seq {item.seq}.")
            try:
                parsed_details = json.loads(
                    item.details_json,
                    object_pairs_hook=_no_dup_pairs,
                    parse_constant=_no_constants,
                )
            except AuditTamperError:
                raise
            except (json.JSONDecodeError, ValueError) as exc:
                raise AuditTamperError(f"Non-JSON details_json at seq {item.seq}.") from exc
            if not isinstance(parsed_details, dict):
                raise AuditTamperError(f"details_json must decode to a JSON object at seq {item.seq}.")
            try:
                canonical = _canonical_details_json(parsed_details)
            except (TypeError, ValueError) as exc:
                raise AuditTamperError(f"Invalid JSON value in details_json at seq {item.seq}.") from exc
            if canonical != item.details_json:
                raise AuditTamperError(f"Non-canonical details_json ordering/spacing at seq {item.seq}.")

        with self._lock:
            if self._entries:
                raise AuditTamperError("Cannot restore entries into a non-empty TamperEvidentAuditLog.")
            if not candidate:
                return 0
            self._entries = list(candidate)
            self._last_ts_ms = max(self._last_ts_ms, candidate[-1].timestamp_ms)
            return len(self._entries)


class CanaryTripwireRegistry:
    """Zero-tolerance decoy resource & honey-token tripwire detector.

    Any touch on a registered canary ID executes fault-isolated containment:
    revokes the active capability token (`jti`), trips the tenant's `WalletShield`
    kill-switch, records an immutable audit event, and raises `CanaryTripwireError`.
    """

    def __init__(
        self,
        *,
        audit_log: TamperEvidentAuditLog,
        wallet_shield: WalletShield | None = None,
        policy_engine: PolicyEngine | None = None,
    ) -> None:
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if wallet_shield is not None and not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield or None.")
        if policy_engine is not None and not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine or None.")

        self._audit = audit_log
        self._shield = wallet_shield
        self._policy = policy_engine
        self._lock = threading.Lock()
        self._canaries: dict[str, str] = {}

    def register_canary(self, canary_id: str, label: str) -> None:
        _validate_utf8_nonempty(canary_id, "canary_id")
        _validate_utf8_nonempty(label, "label")
        with self._lock:
            self._canaries[canary_id] = label

    def check_resource_access(
        self,
        *,
        resource_id: str,
        tenant_id: str,
        actor: str,
        token_id: str | None = None,
    ) -> None:
        _validate_utf8_nonempty(resource_id, "resource_id")
        _validate_utf8_nonempty(tenant_id, "tenant_id")
        _validate_utf8_nonempty(actor, "actor")
        if token_id is not None:
            _validate_utf8_nonempty(token_id, "token_id")

        with self._lock:
            canary_label = self._canaries.get(resource_id)

        if canary_label is None:
            return

        # Fault-isolated containment: failure in one hook never skips remaining defenses
        revoked_token_id: str | None = None
        revoke_error: str | None = None
        if token_id is not None and self._policy is not None:
            try:
                self._policy.revoke_token(token_id)
                revoked_token_id = token_id
            except Exception as exc:
                revoke_error = type(exc).__name__

        tenant_isolated = False
        shield_error: str | None = None
        if self._shield is not None:
            try:
                self._shield.trip_kill_switch(tenant_id)
                tenant_isolated = True
            except Exception as exc:
                shield_error = type(exc).__name__

        details: dict[str, object] = {
            "canary_id": resource_id,
            "canary_label": canary_label,
            "revoked_token_id": revoked_token_id,
            "tenant_isolated": tenant_isolated,
        }
        if revoke_error is not None:
            details["revoke_error"] = revoke_error
        if shield_error is not None:
            details["shield_error"] = shield_error

        try:
            self._audit.append(
                tenant_id=tenant_id,
                actor=actor,
                action="CANARY_TRIPWIRE_TRIGGERED",
                details=details,
            )
        except Exception:
            pass

        raise CanaryTripwireError(
            f"Security containment triggered: canary resource '{resource_id}' accessed."
        )
