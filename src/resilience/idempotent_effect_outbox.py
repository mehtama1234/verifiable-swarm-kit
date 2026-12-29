"""Phase 18 (North Star 9.0): Two-Phase Fencing-Ratcheted Idempotent Side-Effect Outbox.

Prevents duplicate external side effects (double-charges, duplicate orders/webhooks),
parameter-substitution idempotency confusion, concurrent single-flight TOCTOU races,
zombie split-brain commits after worker crashes, and post-commit secret leaks on replay:
1. Type-Tagged Payload Equivalence (`_compute_typed_payload_sha256`):
   - Binds `(tenant_id, effect_namespace, idempotency_key)` permanently to the exact
     `(tool_name, typed_arguments)` digest (`bool` vs `int` vs `float` vs `str` disjointly
     tagged so `True` vs `1` or `10` vs `10.0` never collide). Any parameter mutation under
     an existing `idempotency_key` fails closed (`IdempotencyPayloadMismatchError`).
2. Single-Flight Lockout & Fencing-Ratcheted Crash Recovery (`begin_idempotent_effect`):
   - Blocks concurrent duplicate calls while `IN_FLIGHT` within `lease_ttl_ms`
     (`EffectCurrentlyInFlightError`).
   - Reclaims stalled/expired `IN_FLIGHT` reservations *only* when the recovery worker
     presents a strictly higher `fencing_epoch > entry.fencing_epoch`, ratcheting the
     tenant's distributed fencing floor so late-waking zombie workers fail closed on commit
     (`StaleOutboxReservationError`).
3. Post-Commit Secret Re-Scan & Single-Use Proof (`commit_idempotent_effect`,
   `verify_outbox_effect_proof` — `resilience:exactly-once-outbox-v1`).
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


OUTBOX_RESERVATION_TICKET_PURPOSE = "resilience:outbox-reservation-v1"
OUTBOX_EFFECT_PROOF_PURPOSE = "resilience:exactly-once-outbox-v1"

MAX_TRACKED_TENANTS = 256
MAX_ENTRIES_PER_TENANT = 1_024
MAX_PAYLOAD_CHARS = 65_536
MIN_LEASE_TTL_MS = 100
MAX_LEASE_TTL_MS = 3_600_000
MIN_RETENTION_TTL_MS = 1_000
MAX_RETENTION_TTL_MS = 604_800_000

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,96}$")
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


class IdempotentOutboxError(PermissionError):
    """Base fail-closed exception for the idempotent side-effect outbox."""


class IdempotencyPayloadMismatchError(IdempotentOutboxError):
    """Raised when an existing idempotency_key is reused with different tool or arguments."""


class EffectCurrentlyInFlightError(IdempotentOutboxError):
    """Raised when a duplicate execution arrives while an unexpired IN_FLIGHT slot is active."""


class StaleOutboxReservationError(IdempotentOutboxError):
    """Raised when a zombie worker, expired lease, or stale fencing epoch attempts outbox mutation."""


class OutboxEffectProofError(IdempotentOutboxError):
    """Raised when a reservation ticket or `resilience:exactly-once-outbox-v1` proof is invalid."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise OutboxEffectProofError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,96}}$.")
    return value


def _validate_clean_str(value: object, label: str, *, max_len: int = 256, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or len(value) > max_len or (not allow_empty and not value):
        raise ValueError(f"{label} must be a {'string' if allow_empty else 'non-empty string'} <= {max_len} chars.")
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise ValueError(f"{label} contains forbidden control characters.")
        if unicodedata.category(ch) == "Cf":
            raise IdempotentOutboxError(f"{label} contains forbidden Unicode format/BiDi character.")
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


def _scan_outbox_buckets(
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
                raise IdempotentOutboxError(f"Unicode format/BiDi character blocked in {context_label}.")
            unq = _unquote_fixed_point(candidate_blob)
            if any(unicodedata.category(ch) == "Cf" for ch in unq):
                raise IdempotentOutboxError(f"URL-encoded Unicode format/BiDi character blocked in {context_label}.")
            nfkc = unicodedata.normalize("NFKC", unq)
            if (
                _detect_prompt_poisoning(candidate_blob) is not None
                or _detect_prompt_poisoning(unq) is not None
                or _detect_prompt_poisoning(nfkc) is not None
            ):
                raise IdempotentOutboxError(f"Prompt-injection worm blocked in {context_label}.")

            no_ws = _WS_RE.sub("", nfkc)
            low_no_ws = no_ws.lower()
            hex_collapsed = _NON_HEX_RE.sub("", low_no_ws)
            b64_collapsed = _NON_B64_RE.sub("", no_ws)

            for spat in _HIGH_CONF_SECRET_PATTERNS:
                if spat.search(nfkc):
                    raise IdempotentOutboxError(f"Credential pattern blocked in {context_label}.")
            for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                if sec in candidate_blob or sec in unq or sec in nfkc or sec in no_ws:
                    raise IdempotentOutboxError(f"Registered runtime secret blocked in {context_label}.")
                sec_hex = sec_b.hex()
                if len(sec_hex) >= 10 and (
                    sec_hex in low_no_ws
                    or sec_hex[1:-1] in low_no_ws
                    or sec_hex in hex_collapsed
                    or sec_hex[1:-1] in hex_collapsed
                ):
                    raise IdempotentOutboxError(f"Hex-encoded runtime secret blocked in {context_label}.")
                for bm in _b64_invariants(sec_b):
                    if bm in no_ws or bm in b64_collapsed:
                        raise IdempotentOutboxError(f"Base64-encoded runtime secret blocked in {context_label}.")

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
                            raise IdempotentOutboxError(f"Decoded Base64 runtime secret blocked in {context_label}.")
                    dec_text = dec.decode("utf-8", errors="ignore")
                    if dec_text:
                        for spat in _HIGH_CONF_SECRET_PATTERNS:
                            if spat.search(dec_text):
                                raise IdempotentOutboxError(
                                    f"Decoded Base64 credential pattern blocked in {context_label}."
                                )
                        if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                            raise IdempotentOutboxError(f"Decoded Base64 prompt worm blocked in {context_label}.")


def _freeze_and_tag_structure(
    value: object,
    *,
    expected_tenant_id: str,
    key_bucket: list[str],
    val_bucket: list[str],
    kv_bucket: list[str],
    char_counter: list[int],
    depth: int = 0,
) -> tuple[object, object]:
    """Return `(deep_frozen_value, type_tagged_canonical_repr)`."""
    if depth > 24:
        raise IdempotentOutboxError("Payload nesting depth exceeds maximum bound (24).")
    if value is None:
        return None, ["null", None]
    if isinstance(value, bool):
        return value, ["bool", value]
    if _is_strict_int(value):
        return value, ["int", str(value)]
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float forbidden in outbox payload.")
        norm_f = 0.0 if value == 0.0 else float(value)
        return norm_f, ["float", norm_f.hex()]
    if isinstance(value, str):
        _validate_clean_str(value, "payload string", max_len=8_192, allow_empty=True)
        char_counter[0] += len(value)
        if char_counter[0] > MAX_PAYLOAD_CHARS:
            raise IdempotentOutboxError(f"Total payload characters exceed {MAX_PAYLOAD_CHARS}.")
        val_bucket.append(value)
        kv_bucket.append(value)
        return value, ["str", value]
    if isinstance(value, (list, tuple)):
        if len(value) > 256:
            raise IdempotentOutboxError("Payload sequence exceeds 256 elements.")
        frozen_items: list[object] = []
        tagged_items: list[object] = []
        for item in value:
            f_i, t_i = _freeze_and_tag_structure(
                item,
                expected_tenant_id=expected_tenant_id,
                key_bucket=key_bucket,
                val_bucket=val_bucket,
                kv_bucket=kv_bucket,
                char_counter=char_counter,
                depth=depth + 1,
            )
            frozen_items.append(f_i)
            tagged_items.append(t_i)
        return tuple(frozen_items), ["list", tagged_items]
    if isinstance(value, Mapping):
        if len(value) > 128:
            raise IdempotentOutboxError("Payload mapping exceeds 128 keys.")
        frozen_map: dict[str, object] = {}
        tagged_pairs: list[list[object]] = []
        for k in sorted(value.keys(), key=lambda x: str(x)):
            if not isinstance(k, str):
                raise TypeError("Payload mapping keys must be strings.")
            _validate_clean_str(k, "payload key", max_len=128)
            char_counter[0] += len(k)
            if char_counter[0] > MAX_PAYLOAD_CHARS:
                raise IdempotentOutboxError(f"Total payload characters exceed {MAX_PAYLOAD_CHARS}.")
            key_bucket.append(k)
            kv_bucket.append(k)
            raw_v = value[k]
            norm_k = re.sub(r"[^a-z0-9]", "", k.lower())
            if norm_k in _TENANT_KEY_ALIASES or norm_k.endswith(("tenantid", "tenant")):
                if not isinstance(raw_v, str) or raw_v != expected_tenant_id:
                    raise IdempotentOutboxError(
                        f"Cross-tenant or non-string tenant alias '{k}' rejected in outbox payload."
                    )
            f_v, t_v = _freeze_and_tag_structure(
                raw_v,
                expected_tenant_id=expected_tenant_id,
                key_bucket=key_bucket,
                val_bucket=val_bucket,
                kv_bucket=kv_bucket,
                char_counter=char_counter,
                depth=depth + 1,
            )
            frozen_map[k] = f_v
            tagged_pairs.append([k, t_v])
        return MappingProxyType(frozen_map), ["map", tagged_pairs]
    raise TypeError(f"Unsupported outbox payload value type: {type(value).__name__}")


class OutboxEffectStatus(Enum):
    IN_FLIGHT = "IN_FLIGHT"
    COMMITTED = "COMMITTED"
    ABORTED = "ABORTED"


class OutboxBeginDecision(Enum):
    ACQUIRED_IN_FLIGHT = "ACQUIRED_IN_FLIGHT"
    REPLAY_COMMITTED = "REPLAY_COMMITTED"


@dataclass(frozen=True)
class OutboxBeginOutcome:
    """Outcome of `begin_idempotent_effect`: either a fresh single-flight lease or deduplicated replay."""

    decision: OutboxBeginDecision
    tenant_id: str
    effect_namespace: str
    idempotency_key: str
    tool_name: str
    payload_sha256: str
    fencing_epoch: int
    attempt_number: int
    reservation_ticket: str | None
    lease_expires_at_ms: int | None
    deduplicated_result: Mapping[str, object] | None
    result_sha256: str | None
    audit_seq: int
    sealed_outbox_proof: str | None


@dataclass(frozen=True)
class OutboxCommitOutcome:
    """Sealed commit confirmation & single-use `resilience:exactly-once-outbox-v1` proof."""

    tenant_id: str
    effect_namespace: str
    idempotency_key: str
    tool_name: str
    payload_sha256: str
    result_sha256: str
    fencing_epoch: int
    attempt_number: int
    frozen_result: Mapping[str, object]
    committed_at_ms: int
    retention_expires_at_ms: int
    audit_seq: int
    sealed_outbox_proof: str


class _MutableOutboxRecord:
    def __init__(
        self,
        *,
        tenant_id: str,
        effect_namespace: str,
        idempotency_key: str,
        tool_name: str,
        payload_sha256: str,
        status: OutboxEffectStatus,
        fencing_epoch: int,
        attempt_number: int,
        reservation_id: str,
        holder_subject: str,
        holder_token_id: str,
        lease_expires_at_ms: int,
        retention_ttl_ms: int,
        updated_at_ms: int,
    ) -> None:
        self.tenant_id = tenant_id
        self.effect_namespace = effect_namespace
        self.idempotency_key = idempotency_key
        self.tool_name = tool_name
        self.payload_sha256 = payload_sha256
        self.status = status
        self.fencing_epoch = fencing_epoch
        self.attempt_number = attempt_number
        self.reservation_id = reservation_id
        self.holder_subject = holder_subject
        self.holder_token_id = holder_token_id
        self.lease_expires_at_ms = lease_expires_at_ms
        self.retention_ttl_ms = retention_ttl_ms
        self.updated_at_ms = updated_at_ms
        self.committed_at_ms: int | None = None
        self.retention_expires_at_ms: int | None = None
        self.committed_result: Mapping[str, object] | None = None
        self.result_sha256: str | None = None
        self.commit_audit_seq: int | None = None


class IdempotentSideEffectOutbox:
    """Two-phase fencing-ratcheted idempotent side-effect outbox & crash-recovery barrier."""

    OP_COST_MICROS = 30

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        fencing_epoch_provider: Callable[[str], int] | None = None,
        fencing_epoch_ratchet: Callable[[str, int], int] | None = None,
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
        if fencing_epoch_provider is not None and not callable(fencing_epoch_provider):
            raise TypeError("fencing_epoch_provider must be callable or None.")
        if fencing_epoch_ratchet is not None and not callable(fencing_epoch_ratchet):
            raise TypeError("fencing_epoch_ratchet must be callable or None.")
        if not callable(clock):
            raise TypeError("clock must be callable.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._fencing_provider = fencing_epoch_provider
        self._fencing_ratchet = fencing_epoch_ratchet
        self._clock = clock

        self._lock = threading.Lock()
        self._last_now_ms: int = 0
        self._registered_secrets: list[str] = []
        self._entries: OrderedDict[str, OrderedDict[tuple[str, str], _MutableOutboxRecord]] = OrderedDict()
        self._tenant_fencing_floor: OrderedDict[str, int] = OrderedDict()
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
            raise KeyLifecycleError("IdempotentSideEffectOutbox requires an ACTIVE key in CryptoAgileKeyRing.")

    def _effective_fencing_floor_locked(self, tenant_id: str) -> int:
        local_floor = self._tenant_fencing_floor.get(tenant_id, 0)
        ext_floor = 0 if self._fencing_provider is None else int(self._fencing_provider(tenant_id))
        return max(local_floor, ext_floor)

    def _ratchet_fencing_floor_locked(self, tenant_id: str, new_epoch: int) -> int:
        cur = self._effective_fencing_floor_locked(tenant_id)
        target = max(cur, new_epoch)
        if tenant_id not in self._tenant_fencing_floor and len(self._tenant_fencing_floor) >= MAX_TRACKED_TENANTS:
            self._tenant_fencing_floor.popitem(last=False)
        self._tenant_fencing_floor[tenant_id] = target
        if self._fencing_ratchet is not None:
            target = max(target, int(self._fencing_ratchet(tenant_id, target)))
            self._tenant_fencing_floor[tenant_id] = target
        return target

    def _reclaim_evictable_entries_locked(
        self,
        tenant_id: str,
        t_map: OrderedDict[tuple[str, str], _MutableOutboxRecord],
        now_ms: int,
    ) -> None:
        """Evict only retention-expired COMMITTED/ABORTED entries or long-abandoned IN_FLIGHT slots (ratcheting fencing!)."""
        for key, rec in list(t_map.items()):
            if len(t_map) < MAX_ENTRIES_PER_TENANT:
                break
            if (
                rec.status in (OutboxEffectStatus.COMMITTED, OutboxEffectStatus.ABORTED)
                and rec.retention_expires_at_ms is not None
                and now_ms >= rec.retention_expires_at_ms
            ):
                t_map.pop(key, None)
            elif (
                rec.status == OutboxEffectStatus.IN_FLIGHT
                and now_ms >= (rec.lease_expires_at_ms + rec.retention_ttl_ms)
            ):
                self._ratchet_fencing_floor_locked(tenant_id, rec.fencing_epoch + 1)
                t_map.pop(key, None)

    def _mint_outbox_proof_locked(
        self,
        *,
        tenant_id: str,
        actor_subject: str,
        effect_namespace: str,
        idempotency_key: str,
        tool_name: str,
        payload_sha256: str,
        result_sha256: str,
        fencing_epoch: int,
        attempt_number: int,
        was_replayed: bool,
        now_ms: int,
    ) -> tuple[int, str]:
        proof_nonce = secrets.token_hex(16)
        action = "OUTBOX_SIDE_EFFECT_REPLAYED" if was_replayed else "OUTBOX_SIDE_EFFECT_COMMITTED"
        entry = self._audit.append(
            tenant_id=tenant_id,
            actor=actor_subject,
            action=action,
            details={
                "attempt_number": attempt_number,
                "effect_namespace": effect_namespace,
                "fencing_epoch": fencing_epoch,
                "idempotency_key": idempotency_key,
                "payload_sha256": payload_sha256,
                "proof_nonce": proof_nonce,
                "result_sha256": result_sha256,
                "tool_name": tool_name,
                "was_replayed": was_replayed,
            },
        )
        proof_doc = {
            "actor_subject": actor_subject,
            "attempt_number": attempt_number,
            "audit_entry_hash": entry.entry_hash,
            "audit_seq": entry.seq,
            "effect_namespace": effect_namespace,
            "fencing_epoch": fencing_epoch,
            "idempotency_key": idempotency_key,
            "issued_at_ms": now_ms,
            "payload_sha256": payload_sha256,
            "proof_nonce": proof_nonce,
            "result_sha256": result_sha256,
            "tenant_id": tenant_id,
            "tool_name": tool_name,
            "was_replayed": was_replayed,
        }
        sealed = self._keyring.seal(
            purpose=OUTBOX_EFFECT_PROOF_PURPOSE,
            payload=json.dumps(
                proof_doc,
                separators=(",", ":"),
                sort_keys=True,
                allow_nan=False,
            ).encode("utf-8"),
        )
        return entry.seq, sealed

    def begin_idempotent_effect(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        effect_namespace: str,
        idempotency_key: str,
        tool_name: str,
        arguments: Mapping[str, object],
        fencing_epoch: int = 1,
        lease_ttl_ms: int = 30_000,
        retention_ttl_ms: int = 86_400_000,
    ) -> OutboxBeginOutcome:
        """Acquire an `IN_FLIGHT` single-flight outbox reservation or replay a live `COMMITTED` outcome."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(effect_namespace, "effect_namespace")
        _validate_id(idempotency_key, "idempotency_key")
        _validate_clean_str(tool_name, "tool_name", max_len=128)
        if not isinstance(arguments, Mapping):
            raise TypeError("arguments must be a Mapping.")
        if not _is_strict_int(fencing_epoch) or fencing_epoch <= 0:
            raise ValueError("fencing_epoch must be a positive strict integer.")
        if not _is_strict_int(lease_ttl_ms) or not (MIN_LEASE_TTL_MS <= lease_ttl_ms <= MAX_LEASE_TTL_MS):
            raise ValueError(f"lease_ttl_ms must be in {MIN_LEASE_TTL_MS}..{MAX_LEASE_TTL_MS}.")
        if not _is_strict_int(retention_ttl_ms) or not (MIN_RETENTION_TTL_MS <= retention_ttl_ms <= MAX_RETENTION_TTL_MS):
            raise ValueError(f"retention_ttl_ms must be in {MIN_RETENTION_TTL_MS}..{MAX_RETENTION_TTL_MS}.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="outbox:execute",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)

            key_bucket: list[str] = [claims.subject, effect_namespace, idempotency_key, tool_name]
            val_bucket: list[str] = []
            kv_bucket: list[str] = []
            char_counter = [0]
            _, tagged_args = _freeze_and_tag_structure(
                arguments,
                expected_tenant_id=claims.tenant_id,
                key_bucket=key_bucket,
                val_bucket=val_bucket,
                kv_bucket=kv_bucket,
                char_counter=char_counter,
            )
            _scan_outbox_buckets(
                (key_bucket, val_bucket, key_bucket + val_bucket, kv_bucket),
                registered_secrets=secrets_snap,
                context_label="outbox begin arguments",
            )

            payload_sha256 = hashlib.sha256(
                json.dumps(
                    {
                        "arguments_typed": tagged_args,
                        "effect_namespace": effect_namespace,
                        "idempotency_key": idempotency_key,
                        "tenant_id": claims.tenant_id,
                        "tool_name": tool_name,
                    },
                    separators=(",", ":"),
                    sort_keys=True,
                    allow_nan=False,
                ).encode("utf-8")
            ).hexdigest()

            slot_key = (effect_namespace, idempotency_key)
            mismatch_detected = False

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                floor_epoch = self._effective_fencing_floor_locked(claims.tenant_id)
                # Check fencing floor BEFORE any COMMITTED replay so fenced-off zombie workers cannot harvest proofs!
                if fencing_epoch < floor_epoch:
                    raise StaleOutboxReservationError(
                        f"Outbox fencing_epoch ({fencing_epoch}) is below tenant fencing floor ({floor_epoch})."
                    )

                t_map = self._entries.get(claims.tenant_id)
                existing = None if t_map is None else t_map.get(slot_key)

                # Purge retention-expired COMMITTED/ABORTED entries on access so retention_ttl_ms is strictly honored!
                if (
                    existing is not None
                    and existing.status in (OutboxEffectStatus.COMMITTED, OutboxEffectStatus.ABORTED)
                    and existing.retention_expires_at_ms is not None
                    and now_ms >= existing.retention_expires_at_ms
                ):
                    assert t_map is not None
                    t_map.pop(slot_key, None)
                    existing = None
                elif (
                    existing is not None
                    and existing.status == OutboxEffectStatus.IN_FLIGHT
                    and now_ms >= (existing.lease_expires_at_ms + existing.retention_ttl_ms)
                ):
                    assert t_map is not None
                    req_ep = existing.fencing_epoch + 1
                    self._ratchet_fencing_floor_locked(claims.tenant_id, req_ep)
                    t_map.pop(slot_key, None)
                    existing = None
                    if fencing_epoch < req_ep:
                        raise StaleOutboxReservationError(
                            f"Abandoned IN_FLIGHT effect ratcheted tenant fencing floor to {req_ep} (got {fencing_epoch})."
                        )

                if existing is not None and not hmac.compare_digest(existing.payload_sha256, payload_sha256):
                    mismatch_detected = True
                elif existing is not None and existing.status == OutboxEffectStatus.COMMITTED:
                    assert existing.committed_result is not None and existing.result_sha256 is not None
                    # Re-scan cached result against any runtime secrets registered AFTER the initial commit!
                    res_k_b: list[str] = [claims.subject]
                    res_v_b: list[str] = []
                    res_kv_b: list[str] = []
                    _freeze_and_tag_structure(
                        existing.committed_result,
                        expected_tenant_id=claims.tenant_id,
                        key_bucket=res_k_b,
                        val_bucket=res_v_b,
                        kv_bucket=res_kv_b,
                        char_counter=[0],
                    )
                    _scan_outbox_buckets(
                        (res_k_b, res_v_b, res_k_b + res_v_b, res_kv_b),
                        registered_secrets=tuple(self._registered_secrets),
                        context_label="replayed committed outbox result",
                    )
                    replay_seq, replay_proof = self._mint_outbox_proof_locked(
                        tenant_id=claims.tenant_id,
                        actor_subject=claims.subject,
                        effect_namespace=effect_namespace,
                        idempotency_key=idempotency_key,
                        tool_name=tool_name,
                        payload_sha256=payload_sha256,
                        result_sha256=existing.result_sha256,
                        fencing_epoch=existing.fencing_epoch,
                        attempt_number=existing.attempt_number,
                        was_replayed=True,
                        now_ms=now_ms,
                    )
                    settle(self.OP_COST_MICROS)
                    return OutboxBeginOutcome(
                        decision=OutboxBeginDecision.REPLAY_COMMITTED,
                        tenant_id=claims.tenant_id,
                        effect_namespace=effect_namespace,
                        idempotency_key=idempotency_key,
                        tool_name=tool_name,
                        payload_sha256=payload_sha256,
                        fencing_epoch=existing.fencing_epoch,
                        attempt_number=existing.attempt_number,
                        reservation_ticket=None,
                        lease_expires_at_ms=None,
                        deduplicated_result=existing.committed_result,
                        result_sha256=existing.result_sha256,
                        audit_seq=replay_seq,
                        sealed_outbox_proof=replay_proof,
                    )
                else:
                    if existing is None:
                        if t_map is None:
                            if len(self._entries) >= MAX_TRACKED_TENANTS:
                                raise IdempotentOutboxError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                            t_map = OrderedDict()
                            self._entries[claims.tenant_id] = t_map
                        else:
                            if len(t_map) >= MAX_ENTRIES_PER_TENANT:
                                self._reclaim_evictable_entries_locked(claims.tenant_id, t_map, now_ms)
                            if len(t_map) >= MAX_ENTRIES_PER_TENANT:
                                raise IdempotentOutboxError(
                                    f"Per-tenant outbox barrier capacity ({MAX_ENTRIES_PER_TENANT}) reached."
                                )
                            # Re-verify fencing floor in case abandoned IN_FLIGHT eviction ratcheted the tenant floor!
                            new_floor = self._effective_fencing_floor_locked(claims.tenant_id)
                            if fencing_epoch < new_floor:
                                raise StaleOutboxReservationError(
                                    f"Outbox fencing_epoch ({fencing_epoch}) is below ratcheted floor ({new_floor})."
                                )
                        attempt_num = 1
                        self._ratchet_fencing_floor_locked(claims.tenant_id, fencing_epoch)
                    elif existing.status == OutboxEffectStatus.IN_FLIGHT:
                        if now_ms < existing.lease_expires_at_ms:
                            raise EffectCurrentlyInFlightError(
                                f"Side effect '{effect_namespace}:{idempotency_key}' is currently IN_FLIGHT "
                                f"until {existing.lease_expires_at_ms}ms."
                            )
                        # Expired IN_FLIGHT crash recovery requires strictly higher fencing_epoch!
                        if fencing_epoch <= existing.fencing_epoch:
                            raise StaleOutboxReservationError(
                                f"Crash recovery of expired IN_FLIGHT effect '{effect_namespace}:{idempotency_key}' "
                                f"requires fencing_epoch > {existing.fencing_epoch} (got {fencing_epoch})."
                            )
                        attempt_num = existing.attempt_number + 1
                        self._ratchet_fencing_floor_locked(claims.tenant_id, fencing_epoch)
                    else:
                        # Existing status is unexpired ABORTED with matching payload_sha256
                        if fencing_epoch < existing.fencing_epoch:
                            raise StaleOutboxReservationError(
                                f"Retry fencing_epoch ({fencing_epoch}) below aborted attempt epoch ({existing.fencing_epoch})."
                            )
                        attempt_num = existing.attempt_number + 1
                        self._ratchet_fencing_floor_locked(claims.tenant_id, fencing_epoch)

                    assert t_map is not None
                    res_id = secrets.token_hex(16)
                    lease_exp_ms = now_ms + lease_ttl_ms
                    rec = _MutableOutboxRecord(
                        tenant_id=claims.tenant_id,
                        effect_namespace=effect_namespace,
                        idempotency_key=idempotency_key,
                        tool_name=tool_name,
                        payload_sha256=payload_sha256,
                        status=OutboxEffectStatus.IN_FLIGHT,
                        fencing_epoch=fencing_epoch,
                        attempt_number=attempt_num,
                        reservation_id=res_id,
                        holder_subject=claims.subject,
                        holder_token_id=claims.token_id,
                        lease_expires_at_ms=lease_exp_ms,
                        retention_ttl_ms=retention_ttl_ms,
                        updated_at_ms=now_ms,
                    )
                    t_map[slot_key] = rec
                    entry = self._audit.append(
                        tenant_id=claims.tenant_id,
                        actor=claims.subject,
                        action="OUTBOX_SIDE_EFFECT_RESERVED",
                        details={
                            "attempt_number": attempt_num,
                            "effect_namespace": effect_namespace,
                            "fencing_epoch": fencing_epoch,
                            "holder_token_id": claims.token_id,
                            "idempotency_key": idempotency_key,
                            "lease_expires_at_ms": lease_exp_ms,
                            "payload_sha256": payload_sha256,
                            "reservation_id": res_id,
                            "tool_name": tool_name,
                        },
                    )
                    ticket_doc = {
                        "attempt_number": attempt_num,
                        "audit_seq": entry.seq,
                        "effect_namespace": effect_namespace,
                        "fencing_epoch": fencing_epoch,
                        "holder_subject": claims.subject,
                        "holder_token_id": claims.token_id,
                        "idempotency_key": idempotency_key,
                        "lease_expires_at_ms": lease_exp_ms,
                        "payload_sha256": payload_sha256,
                        "reservation_id": res_id,
                        "tenant_id": claims.tenant_id,
                        "tool_name": tool_name,
                    }
                    sealed_ticket = self._keyring.seal(
                        purpose=OUTBOX_RESERVATION_TICKET_PURPOSE,
                        payload=json.dumps(
                            ticket_doc,
                            separators=(",", ":"),
                            sort_keys=True,
                            allow_nan=False,
                        ).encode("utf-8"),
                    )
                    settle(self.OP_COST_MICROS)
                    return OutboxBeginOutcome(
                        decision=OutboxBeginDecision.ACQUIRED_IN_FLIGHT,
                        tenant_id=claims.tenant_id,
                        effect_namespace=effect_namespace,
                        idempotency_key=idempotency_key,
                        tool_name=tool_name,
                        payload_sha256=payload_sha256,
                        fencing_epoch=fencing_epoch,
                        attempt_number=attempt_num,
                        reservation_ticket=sealed_ticket,
                        lease_expires_at_ms=lease_exp_ms,
                        deduplicated_result=None,
                        result_sha256=None,
                        audit_seq=entry.seq,
                        sealed_outbox_proof=None,
                    )

            # Reached only when mismatch_detected == True (outside self._lock so anomaly recording never deadlocks!)
            self._containment.record_tenant_anomaly(
                claims.tenant_id,
                f"OutboxPayloadMismatch:{effect_namespace}:{idempotency_key}",
            )
            raise IdempotencyPayloadMismatchError(
                f"Idempotency key '{effect_namespace}:{idempotency_key}' was already bound to a different "
                f"(tool_name, arguments) payload digest!"
            )

    def _open_reservation_ticket(self, reservation_ticket: str, *, expected_tenant_id: str) -> dict[str, object]:
        if not isinstance(reservation_ticket, str) or not reservation_ticket or len(reservation_ticket) > 16_384:
            raise OutboxEffectProofError("reservation_ticket must be a non-empty bounded string.")
        try:
            raw_bytes = self._keyring.open(
                envelope=reservation_ticket,
                expected_purpose=OUTBOX_RESERVATION_TICKET_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 32)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, ValueError, UnicodeDecodeError) as exc:
            raise OutboxEffectProofError(f"Invalid or forged outbox reservation ticket: {exc}") from exc
        if not isinstance(doc, dict) or doc.get("tenant_id") != expected_tenant_id:
            raise OutboxEffectProofError("Outbox reservation ticket tenant mismatch.")
        return doc

    def commit_idempotent_effect(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        reservation_ticket: str,
        effect_result: Mapping[str, object],
    ) -> OutboxCommitOutcome:
        """Seal & commit a completed `IN_FLIGHT` side effect, blocking stale/superseded zombie workers."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(effect_result, Mapping):
            raise TypeError("effect_result must be a Mapping.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="outbox:execute",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        ticket_doc = self._open_reservation_ticket(
            reservation_ticket,
            expected_tenant_id=claims.tenant_id,
        )
        if claims.subject != ticket_doc.get("holder_subject") or claims.token_id != ticket_doc.get("holder_token_id"):
            raise StaleOutboxReservationError(
                "Outbox commit rejected: caller (subject, token_id) does not match reservation holder."
            )

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)

            key_bucket: list[str] = [claims.subject]
            val_bucket: list[str] = []
            kv_bucket: list[str] = []
            frozen_res, tagged_res = _freeze_and_tag_structure(
                effect_result,
                expected_tenant_id=claims.tenant_id,
                key_bucket=key_bucket,
                val_bucket=val_bucket,
                kv_bucket=kv_bucket,
                char_counter=[0],
            )
            assert isinstance(frozen_res, Mapping)
            _scan_outbox_buckets(
                (key_bucket, val_bucket, key_bucket + val_bucket, kv_bucket),
                registered_secrets=secrets_snap,
                context_label="outbox committed effect_result",
            )
            result_sha256 = hashlib.sha256(
                json.dumps(tagged_res, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
            ).hexdigest()

            ns = str(ticket_doc["effect_namespace"])
            idem_key = str(ticket_doc["idempotency_key"])
            slot_key = (ns, idem_key)

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                floor_epoch = self._effective_fencing_floor_locked(claims.tenant_id)
                t_map = self._entries.get(claims.tenant_id)
                rec = None if t_map is None else t_map.get(slot_key)
                if rec is None:
                    raise StaleOutboxReservationError("Outbox reservation slot no longer exists.")
                if (
                    rec.status != OutboxEffectStatus.IN_FLIGHT
                    or rec.reservation_id != ticket_doc.get("reservation_id")
                    or rec.fencing_epoch != ticket_doc.get("fencing_epoch")
                ):
                    raise StaleOutboxReservationError(
                        f"Stale or superseded outbox reservation for '{ns}:{idem_key}' rejected."
                    )
                if rec.fencing_epoch < floor_epoch:
                    raise StaleOutboxReservationError(
                        f"Zombie outbox commit blocked: reservation epoch ({rec.fencing_epoch}) < floor ({floor_epoch})."
                    )
                if now_ms >= rec.lease_expires_at_ms:
                    raise StaleOutboxReservationError(
                        f"Expired IN_FLIGHT outbox lease cannot commit ({now_ms} >= {rec.lease_expires_at_ms})."
                    )

                rec.status = OutboxEffectStatus.COMMITTED
                rec.committed_at_ms = now_ms
                rec.updated_at_ms = now_ms
                rec.retention_expires_at_ms = now_ms + rec.retention_ttl_ms
                rec.committed_result = frozen_res
                rec.result_sha256 = result_sha256

                audit_seq, sealed_proof = self._mint_outbox_proof_locked(
                    tenant_id=claims.tenant_id,
                    actor_subject=claims.subject,
                    effect_namespace=ns,
                    idempotency_key=idem_key,
                    tool_name=rec.tool_name,
                    payload_sha256=rec.payload_sha256,
                    result_sha256=result_sha256,
                    fencing_epoch=rec.fencing_epoch,
                    attempt_number=rec.attempt_number,
                    was_replayed=False,
                    now_ms=now_ms,
                )
                rec.commit_audit_seq = audit_seq
                ret_exp = int(rec.retention_expires_at_ms)

            settle(self.OP_COST_MICROS)
            return OutboxCommitOutcome(
                tenant_id=claims.tenant_id,
                effect_namespace=ns,
                idempotency_key=idem_key,
                tool_name=rec.tool_name,
                payload_sha256=rec.payload_sha256,
                result_sha256=result_sha256,
                fencing_epoch=rec.fencing_epoch,
                attempt_number=rec.attempt_number,
                frozen_result=frozen_res,
                committed_at_ms=now_ms,
                retention_expires_at_ms=ret_exp,
                audit_seq=audit_seq,
                sealed_outbox_proof=sealed_proof,
            )

    def abort_idempotent_effect(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        reservation_ticket: str,
        reason: str = "Downstream side effect aborted prior to commit",
    ) -> None:
        """Abort an unexpired, unfenced `IN_FLIGHT` slot while preserving its retention payload binding."""
        _validate_tenant_id(expected_tenant_id)
        clean_reason = _validate_clean_str(reason, "reason", max_len=256)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="outbox:execute",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        ticket_doc = self._open_reservation_ticket(
            reservation_ticket,
            expected_tenant_id=claims.tenant_id,
        )
        if claims.subject != ticket_doc.get("holder_subject") or claims.token_id != ticket_doc.get("holder_token_id"):
            raise StaleOutboxReservationError(
                "Outbox abort rejected: caller (subject, token_id) does not match reservation holder."
            )

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_outbox_buckets(
                ([claims.subject, clean_reason],),
                registered_secrets=secrets_snap,
                context_label="outbox abort reason",
            )

            ns = str(ticket_doc["effect_namespace"])
            idem_key = str(ticket_doc["idempotency_key"])
            slot_key = (ns, idem_key)

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                floor_epoch = self._effective_fencing_floor_locked(claims.tenant_id)
                t_map = self._entries.get(claims.tenant_id)
                rec = None if t_map is None else t_map.get(slot_key)
                if (
                    rec is None
                    or rec.status != OutboxEffectStatus.IN_FLIGHT
                    or rec.reservation_id != ticket_doc.get("reservation_id")
                    or rec.fencing_epoch != ticket_doc.get("fencing_epoch")
                ):
                    raise StaleOutboxReservationError(
                        f"Cannot abort non-matching or already settled outbox slot '{ns}:{idem_key}'."
                    )
                if rec.fencing_epoch < floor_epoch:
                    raise StaleOutboxReservationError(
                        f"Zombie outbox abort blocked: reservation epoch ({rec.fencing_epoch}) < floor ({floor_epoch})."
                    )
                if now_ms >= rec.lease_expires_at_ms:
                    raise StaleOutboxReservationError(
                        f"Expired IN_FLIGHT outbox lease cannot abort ({now_ms} >= {rec.lease_expires_at_ms}); "
                        f"higher-epoch crash recovery is required."
                    )

                rec.status = OutboxEffectStatus.ABORTED
                rec.updated_at_ms = now_ms
                rec.retention_expires_at_ms = now_ms + rec.retention_ttl_ms
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="OUTBOX_SIDE_EFFECT_ABORTED",
                    details={
                        "attempt_number": rec.attempt_number,
                        "effect_namespace": ns,
                        "fencing_epoch": rec.fencing_epoch,
                        "idempotency_key": idem_key,
                        "payload_sha256": rec.payload_sha256,
                        "reason": clean_reason,
                        "reservation_id": rec.reservation_id,
                        "tool_name": rec.tool_name,
                    },
                )
            settle(self.OP_COST_MICROS)

    def execute_exactly_once(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        effect_namespace: str,
        idempotency_key: str,
        tool_name: str,
        arguments: Mapping[str, object],
        side_effect_fn: Callable[[], Mapping[str, object]],
        fencing_epoch: int = 1,
        lease_ttl_ms: int = 30_000,
        retention_ttl_ms: int = 86_400_000,
    ) -> tuple[Mapping[str, object], bool, str]:
        """Execute `side_effect_fn` at most once per `(tenant_id, effect_namespace, idempotency_key)`."""
        if not callable(side_effect_fn):
            raise TypeError("side_effect_fn must be callable.")
        begin = self.begin_idempotent_effect(
            capability_token=capability_token,
            expected_tenant_id=expected_tenant_id,
            effect_namespace=effect_namespace,
            idempotency_key=idempotency_key,
            tool_name=tool_name,
            arguments=arguments,
            fencing_epoch=fencing_epoch,
            lease_ttl_ms=lease_ttl_ms,
            retention_ttl_ms=retention_ttl_ms,
        )
        if begin.decision == OutboxBeginDecision.REPLAY_COMMITTED:
            assert begin.deduplicated_result is not None and begin.sealed_outbox_proof is not None
            return begin.deduplicated_result, True, begin.sealed_outbox_proof

        assert begin.reservation_ticket is not None
        try:
            raw_result = side_effect_fn()
        except Exception as exc:
            try:
                self.abort_idempotent_effect(
                    capability_token=capability_token,
                    expected_tenant_id=expected_tenant_id,
                    reservation_ticket=begin.reservation_ticket,
                    reason=f"HandlerFailed:{type(exc).__name__}",
                )
            except IdempotentOutboxError:
                pass
            raise

        committed = self.commit_idempotent_effect(
            capability_token=capability_token,
            expected_tenant_id=expected_tenant_id,
            reservation_ticket=begin.reservation_ticket,
            effect_result=raw_result,
        )
        return committed.frozen_result, False, committed.sealed_outbox_proof

    def verify_outbox_effect_proof(
        self,
        *,
        sealed_outbox_proof: str,
        expected_tenant_id: str,
        expected_effect_namespace: str,
        expected_idempotency_key: str,
        expected_tool_name: str,
        expected_arguments: Mapping[str, object],
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `resilience:exactly-once-outbox-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(expected_effect_namespace, "expected_effect_namespace")
        _validate_id(expected_idempotency_key, "expected_idempotency_key")
        _validate_clean_str(expected_tool_name, "expected_tool_name", max_len=128)
        if not isinstance(expected_arguments, Mapping):
            raise TypeError("expected_arguments must be a Mapping.")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if not isinstance(sealed_outbox_proof, str) or not sealed_outbox_proof or len(sealed_outbox_proof) > 16_384:
            raise OutboxEffectProofError("sealed_outbox_proof must be a non-empty bounded string.")

        self._ensure_active_key()
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_outbox_proof,
                expected_purpose=OUTBOX_EFFECT_PROOF_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 32)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, ValueError, UnicodeDecodeError) as exc:
            raise OutboxEffectProofError(f"Invalid or forged outbox effect proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise OutboxEffectProofError("Outbox effect proof payload must be a JSON object.")

        _, tagged_args = _freeze_and_tag_structure(
            expected_arguments,
            expected_tenant_id=expected_tenant_id,
            key_bucket=[],
            val_bucket=[],
            kv_bucket=[],
            char_counter=[0],
        )
        expected_payload_sha = hashlib.sha256(
            json.dumps(
                {
                    "arguments_typed": tagged_args,
                    "effect_namespace": expected_effect_namespace,
                    "idempotency_key": expected_idempotency_key,
                    "tenant_id": expected_tenant_id,
                    "tool_name": expected_tool_name,
                },
                separators=(",", ":"),
                sort_keys=True,
                allow_nan=False,
            ).encode("utf-8")
        ).hexdigest()

        if (
            doc.get("tenant_id") != expected_tenant_id
            or doc.get("effect_namespace") != expected_effect_namespace
            or doc.get("idempotency_key") != expected_idempotency_key
            or doc.get("tool_name") != expected_tool_name
        ):
            raise OutboxEffectProofError("Outbox effect proof header mismatch.")
        if not _is_hex64(doc.get("payload_sha256")) or not hmac.compare_digest(
            str(doc.get("payload_sha256")), expected_payload_sha
        ):
            raise OutboxEffectProofError("Outbox effect proof payload_sha256 mismatch.")
        if not _is_hex64(doc.get("result_sha256")):
            raise OutboxEffectProofError("Outbox effect proof missing canonical result_sha256.")

        audit_seq = doc.get("audit_seq")
        audit_hash = doc.get("audit_entry_hash")
        proof_nonce = doc.get("proof_nonce")
        if not _is_strict_int(audit_seq) or int(audit_seq) <= 0 or not _is_hex64(audit_hash):
            raise OutboxEffectProofError("Outbox effect proof missing valid audit anchor.")
        if not isinstance(proof_nonce, str) or len(proof_nonce) < 16:
            raise OutboxEffectProofError("Outbox effect proof missing valid proof_nonce.")
        if not isinstance(doc.get("was_replayed"), bool):
            raise OutboxEffectProofError("Outbox effect proof missing boolean was_replayed flag.")

        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise OutboxEffectProofError(f"Audit ledger tamper detected during outbox proof check: {exc}") from exc
        idx = int(audit_seq) - 1
        if idx < 0 or idx >= len(entries):
            raise OutboxEffectProofError("Outbox effect proof audit_seq not present in ledger.")
        ledger_entry = entries[idx]
        expected_action = "OUTBOX_SIDE_EFFECT_REPLAYED" if bool(doc.get("was_replayed")) else "OUTBOX_SIDE_EFFECT_COMMITTED"
        if (
            ledger_entry.seq != int(audit_seq)
            or not hmac.compare_digest(ledger_entry.entry_hash, str(audit_hash))
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.actor != doc.get("actor_subject")
            or ledger_entry.action != expected_action
        ):
            raise OutboxEffectProofError("Outbox effect proof does not match ledger entry header.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 32)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ValueError) as exc:
            raise OutboxEffectProofError(f"Invalid anchored ledger details on outbox proof: {exc}") from exc
        if (
            ledger_details.get("proof_nonce") != proof_nonce
            or ledger_details.get("effect_namespace") != expected_effect_namespace
            or ledger_details.get("idempotency_key") != expected_idempotency_key
            or ledger_details.get("tool_name") != expected_tool_name
            or ledger_details.get("payload_sha256") != expected_payload_sha
            or ledger_details.get("result_sha256") != doc.get("result_sha256")
            or ledger_details.get("fencing_epoch") != doc.get("fencing_epoch")
            or ledger_details.get("attempt_number") != doc.get("attempt_number")
            or ledger_details.get("was_replayed") is not doc.get("was_replayed")
        ):
            raise OutboxEffectProofError("Outbox effect proof details do not match anchored ledger payload.")

        seq_int = int(audit_seq)
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if seq_int <= self._evicted_proof_seq_watermark or seq_int in self._consumed_proof_seqs:
                raise OutboxEffectProofError("Replay blocked: outbox effect proof already consumed.")
            if consume_once:
                if len(self._consumed_proof_seqs) >= 8_192:
                    evicted_seq, _ = self._consumed_proof_seqs.popitem(last=False)
                    if evicted_seq > self._evicted_proof_seq_watermark:
                        self._evicted_proof_seq_watermark = evicted_seq
                self._consumed_proof_seqs[seq_int] = now_ms

        return MappingProxyType(dict(doc))
