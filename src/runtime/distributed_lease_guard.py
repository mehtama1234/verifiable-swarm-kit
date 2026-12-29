"""Monotonic Cryptographic Fencing-Token Leases & Split-Brain State Guard.

Defeats classic multi-agent distributed split-brain ("GC-paused zombie worker")
state corruption (Kleppmann fencing-token model):
1. Strictly Monotonic Non-Resetting Fencing Epochs (`FencingTokenLeaseCoordinator`):
   - Authenticates caller capability & tenant kill-switch via `PolicyEngine` and
     `WalletShield` *before* touching lease tables (zero unauthenticated oracle)
     across `acquire_lease`, `renew_lease`, and `release_lease`.
   - Enforces exclusive active lease ownership per `(tenant_id, resource_key)` with
     exact `(holder_subject, holder_token_id, lease_id)` binding (blocking cross-token
     release hijacks under shared subjects), non-evicting active-tenant quotas, and
     coordinated idle-tenant reclamation.
   - Assigns a strictly increasing 64-bit integer `fencing_epoch >= 1` per resource
     and global floor that **never decreases or resets** across TTL expiration,
     explicit release, revocation, or idle-tenant reclamation.
2. Atomic Lock-Ordered Storage-Boundary Guard (`FencedResourceStateStore`):
   - Holds `FencedResourceStateStore._lock` across live coordinator lease verification,
     monotonic watermark enforcement (`verified_epoch >= cur_wm` and `> _evicted_tenant_max_epoch`),
     state commit, and `FENCED_STATE_MUTATION_COMMITTED` audit logging — eliminating
     TOCTOU split-brain races and guaranteeing `audit_seq` matches `version_seq`.
   - Blocks registered runtime secrets, high-confidence credential patterns, prompt
     poisoning, and non-string / cross-tenant bleed fields in `new_state`.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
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
import unicodedata
import urllib.parse

from src.guards.wallet_shield import KillSwitchTrippedError, WalletShield
from src.resilience.containment import SelfHealingCoordinator
from src.security.ai_firewall import FirewallBlockedError, _precheck_json_nesting_depth
from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError, KeyLifecycleError, KeyState
from src.security.memory_guard import _detect_prompt_poisoning
from src.security.policy import AuthorizationError, PolicyEngine
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


FENCING_GRANT_PURPOSE = "lease:fencing-grant-v1"
FENCED_COMMIT_RECEIPT_PURPOSE = "lease:fenced-commit-v1"

_RESOURCE_KEY_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,96}$")
_LEASE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")
_WS_RE = re.compile(r"\s+")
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


class DistributedLeaseError(PermissionError):
    """Base fail-closed error for distributed lease and fencing-token operations."""


class LeaseContentionError(DistributedLeaseError):
    """Raised when a resource already has an active unexpired lease held by another grant."""


class LeaseQuotaExceededError(DistributedLeaseError):
    """Raised when per-tenant tracked resource or active lease quotas are exceeded."""


class StaleFencingTokenError(DistributedLeaseError):
    """Raised when a paused/zombie worker presents a stale, expired, or superseded fencing epoch."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key '{k}' in envelope.")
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


def _validate_resource_key(resource_key: object) -> str:
    if not isinstance(resource_key, str) or ".." in resource_key or not _RESOURCE_KEY_RE.match(resource_key):
        raise ValueError("resource_key must match ^[A-Za-z0-9._:/-]{1,96}$ without '..'.")
    return resource_key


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


def _deep_freeze_and_scan_state(
    value: object,
    *,
    expected_tenant_id: str,
    registered_secrets: Sequence[str],
    collected_strings: list[str],
    depth: int = 0,
    max_depth: int = 24,
) -> object:
    if depth > max_depth:
        raise LeaseQuotaExceededError(f"Fenced state payload exceeds max_depth={max_depth}.")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float (NaN/Infinity) forbidden in fenced state.")
        return value
    if isinstance(value, str):
        if "\x00" in value:
            raise ValueError("NUL byte forbidden in fenced state string.")
        value.encode("utf-8")
        if any(unicodedata.category(ch) == "Cf" for ch in value):
            raise DistributedLeaseError("Unicode format/BiDi control characters forbidden in fenced state.")
        poison = _detect_prompt_poisoning(value)
        if poison is not None:
            raise DistributedLeaseError(f"Prompt poisoning blocked in fenced state ({poison}).")
        collected_strings.append(value)
        return value
    if isinstance(value, Mapping):
        out: dict[str, object] = {}
        for k, v in value.items():
            if not isinstance(k, str) or not k or len(k) > 128:
                raise ValueError("State mapping keys must be non-empty strings <= 128 chars.")
            if k in _FORBIDDEN_KEYS or (k.startswith("__") and k.endswith("__")):
                raise ValueError(f"Forbidden prototype/dunder key in fenced state: {k!r}")
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch) == "Cf" for ch in k):
                raise ValueError("State mapping keys cannot contain control or BiDi format characters.")
            k.encode("utf-8")
            collected_strings.append(k)
            norm_k = _NON_ALNUM_RE.sub("", k.lower())
            if norm_k in _TENANT_KEY_ALIASES:
                if not isinstance(v, str) or not hmac.compare_digest(
                    v.encode("utf-8"),
                    expected_tenant_id.encode("utf-8"),
                ):
                    raise DistributedLeaseError(
                        f"Cross-tenant or non-string tenant alias bleed in fenced mutation field '{k}'."
                    )
            out[k] = _deep_freeze_and_scan_state(
                v,
                expected_tenant_id=expected_tenant_id,
                registered_secrets=registered_secrets,
                collected_strings=collected_strings,
                depth=depth + 1,
                max_depth=max_depth,
            )
        if depth == 0 and collected_strings:
            for probe in (" ".join(collected_strings), "".join(collected_strings)):
                unq = _unquote_fixed_point(probe)
                nfkc = unicodedata.normalize("NFKC", unq)
                no_ws = _WS_RE.sub("", nfkc)
                low_no_ws = no_ws.lower()
                for spat in _HIGH_CONF_SECRET_PATTERNS:
                    if spat.search(nfkc):
                        raise DistributedLeaseError("Credential pattern leak blocked in fenced state.")
                for sec in registered_secrets:
                    if sec in unq or sec in nfkc or sec in no_ws:
                        raise DistributedLeaseError("Registered runtime secret leak blocked in fenced state.")
                    sec_b = sec.encode("utf-8")
                    sec_hex = sec_b.hex()
                    if len(sec_hex) >= 10 and (sec_hex in low_no_ws or sec_hex[1:-1] in low_no_ws):
                        raise DistributedLeaseError("Hex-encoded runtime secret leak blocked in fenced state.")
                    for bm in _b64_invariants(sec_b):
                        if bm in no_ws:
                            raise DistributedLeaseError("Base64-encoded runtime secret leak blocked in fenced state.")
        return MappingProxyType(out)
    if isinstance(value, (list, tuple)):
        return tuple(
            _deep_freeze_and_scan_state(
                item,
                expected_tenant_id=expected_tenant_id,
                registered_secrets=registered_secrets,
                collected_strings=collected_strings,
                depth=depth + 1,
                max_depth=max_depth,
            )
            for item in value
        )
    raise TypeError(f"Unsupported value type in fenced state: {type(value).__name__}")


def _thaw_for_json(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(k): _thaw_for_json(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_thaw_for_json(v) for v in value]
    return value


@dataclass(frozen=True)
class FencingLeaseGrant:
    """Immutable cryptographic lease handle carrying a monotonic `fencing_epoch`."""

    lease_id: str
    tenant_id: str
    resource_key: str
    holder_subject: str
    holder_token_id: str
    fencing_epoch: int
    issued_at_ms: int
    expires_at_ms: int
    sealed_grant: str


@dataclass
class _ActiveLeaseRecord:
    lease_id: str
    tenant_id: str
    resource_key: str
    holder_subject: str
    holder_token_id: str
    holder_token_expires_at_ms: int
    fencing_epoch: int
    issued_at_ms: int
    expires_at_ms: int
    released: bool = False


@dataclass(frozen=True)
class FencedMutationReceipt:
    """Verified outcome of applying a fenced state mutation at the storage boundary."""

    tenant_id: str
    resource_key: str
    applied_fencing_epoch: int
    version_seq: int
    state_sha256: str
    frozen_state: Mapping[str, object]
    audit_seq: int
    sealed_commit_receipt: str


class FencingTokenLeaseCoordinator:
    """Issues strictly monotonic, non-resetting cryptographic fencing-token leases."""

    MAX_LEASE_TTL_SECONDS = 300

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        clock: Callable[[], float] = time.time,
        max_resources_per_tenant: int = 256,
        max_active_leases_per_tenant: int = 64,
        max_tracked_tenants: int = 256,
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
        for label, val in (
            ("max_resources_per_tenant", max_resources_per_tenant),
            ("max_active_leases_per_tenant", max_active_leases_per_tenant),
            ("max_tracked_tenants", max_tracked_tenants),
        ):
            if not _is_strict_int(val) or val < 1:
                raise ValueError(f"{label} must be a positive integer.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._clock = clock
        self._max_resources_per_tenant = max_resources_per_tenant
        self._max_active_leases_per_tenant = max_active_leases_per_tenant
        self._max_tracked_tenants = max_tracked_tenants

        self._lock = threading.Lock()
        self._last_now_ms: int = 0
        self._global_epoch_floor: int = 0
        self._tenant_resource_epochs: dict[str, dict[str, int]] = {}
        self._active_leases: dict[str, dict[str, _ActiveLeaseRecord]] = {}

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("FencingTokenLeaseCoordinator requires an ACTIVE key in CryptoAgileKeyRing.")

    def _monotonic_now_ms_locked(self) -> int:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw):
            raise ValueError("Clock returned non-finite timestamp.")
        now_ms = int(float(raw) * 1000)
        if now_ms < 0:
            raise ValueError("Clock timestamp must be non-negative.")
        if now_ms > self._last_now_ms:
            self._last_now_ms = now_ms
        return self._last_now_ms

    def _is_lease_live_locked(self, rec: _ActiveLeaseRecord, now_ms: int) -> bool:
        if rec.released:
            return False
        if now_ms >= rec.expires_at_ms:
            return False
        if self._policy.is_token_revoked(rec.holder_token_id):
            return False
        if self._shield.is_kill_switch_active(rec.tenant_id):
            return False
        return True

    def _prune_expired_leases_locked(self, tenant_id: str, now_ms: int) -> None:
        bucket = self._active_leases.get(tenant_id)
        if not bucket:
            return
        dead = [rk for rk, rec in bucket.items() if not self._is_lease_live_locked(rec, now_ms)]
        for rk in dead:
            del bucket[rk]

    def has_any_live_leases(self, tenant_id: str) -> bool:
        """Return True iff `tenant_id` currently holds at least one unexpired, unrevoked lease."""
        _validate_clean_str(tenant_id, "tenant_id", max_len=128)
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            self._prune_expired_leases_locked(tenant_id, now_ms)
            return bool(self._active_leases.get(tenant_id))

    def max_fencing_epoch_for_tenant(self, tenant_id: str) -> int:
        """Return the highest monotonic fencing epoch ever issued for `tenant_id` (or global floor)."""
        _validate_clean_str(tenant_id, "tenant_id", max_len=128)
        with self._lock:
            t_map = self._tenant_resource_epochs.get(tenant_id)
            if not t_map:
                return self._global_epoch_floor
            return max(self._global_epoch_floor, max(t_map.values()))

    def advance_fencing_epoch_floor(self, tenant_id: str, min_epoch: int) -> int:
        """Monotonically ratchet the coordinator's fencing epoch floor so restored state never sees stale epochs."""
        _validate_clean_str(tenant_id, "tenant_id", max_len=128)
        if not _is_strict_int(min_epoch) or min_epoch < 0:
            raise ValueError("min_epoch must be a non-negative integer.")
        with self._lock:
            if min_epoch > self._global_epoch_floor:
                self._global_epoch_floor = min_epoch
            t_map = self._tenant_resource_epochs.get(tenant_id)
            if not t_map:
                return self._global_epoch_floor
            return max(self._global_epoch_floor, max(t_map.values()))

    def _seal_grant(
        self,
        *,
        lease_id: str,
        tenant_id: str,
        resource_key: str,
        holder_subject: str,
        holder_token_id: str,
        fencing_epoch: int,
        issued_at_ms: int,
        expires_at_ms: int,
    ) -> str:
        payload = json.dumps(
            {
                "expires_at_ms": expires_at_ms,
                "fencing_epoch": fencing_epoch,
                "holder_subject": holder_subject,
                "holder_token_id": holder_token_id,
                "issued_at_ms": issued_at_ms,
                "lease_id": lease_id,
                "resource_key": resource_key,
                "tenant_id": tenant_id,
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        return self._keyring.seal(payload=payload, purpose=FENCING_GRANT_PURPOSE)

    def acquire_lease(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        resource_key: str,
        ttl_seconds: int = 30,
        required_scope: str = "lease:acquire",
    ) -> FencingLeaseGrant:
        """Acquire an exclusive lease and mint a strictly higher monotonic `fencing_epoch`."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_resource_key(resource_key)
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not _is_strict_int(ttl_seconds) or ttl_seconds < 1 or ttl_seconds > self.MAX_LEASE_TTL_SECONDS:
            raise ValueError(f"ttl_seconds must be an integer in [1, {self.MAX_LEASE_TTL_SECONDS}].")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        token_exp_ms = int(claims.expires_at) * 1000

        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if now_ms >= token_exp_ms:
                raise AuthorizationError("Capability token expired before lease acquisition.")

            if claims.tenant_id not in self._tenant_resource_epochs:
                if len(self._tenant_resource_epochs) >= self._max_tracked_tenants:
                    evicted_tid: str | None = None
                    for cand_tid in list(self._tenant_resource_epochs.keys()):
                        self._prune_expired_leases_locked(cand_tid, now_ms)
                        if not self._active_leases.get(cand_tid):
                            evicted_tid = cand_tid
                            break
                    if evicted_tid is None:
                        raise LeaseQuotaExceededError(
                            f"Maximum active leased tenants ({self._max_tracked_tenants}) reached."
                        )
                    del self._tenant_resource_epochs[evicted_tid]
                    self._active_leases.pop(evicted_tid, None)
                self._tenant_resource_epochs[claims.tenant_id] = {}
                self._active_leases[claims.tenant_id] = {}

            self._prune_expired_leases_locked(claims.tenant_id, now_ms)
            active_bucket = self._active_leases[claims.tenant_id]
            epoch_bucket = self._tenant_resource_epochs[claims.tenant_id]

            existing = active_bucket.get(resource_key)
            if existing is not None and self._is_lease_live_locked(existing, now_ms):
                raise LeaseContentionError(
                    f"Resource '{resource_key}' is currently leased by '{existing.holder_subject}' "
                    f"(fencing_epoch={existing.fencing_epoch})."
                )

            if len(active_bucket) >= self._max_active_leases_per_tenant:
                raise LeaseQuotaExceededError(
                    f"Per-tenant active lease quota ({self._max_active_leases_per_tenant}) exceeded."
                )
            if resource_key not in epoch_bucket and len(epoch_bucket) >= self._max_resources_per_tenant:
                raise LeaseQuotaExceededError(
                    f"Per-tenant tracked resource quota ({self._max_resources_per_tenant}) exceeded."
                )

            prev_res_epoch = epoch_bucket.get(resource_key, 0)
            next_epoch = max(prev_res_epoch, self._global_epoch_floor) + 1
            self._global_epoch_floor = next_epoch
            epoch_bucket[resource_key] = next_epoch

            requested_exp_ms = now_ms + (ttl_seconds * 1000)
            expires_at_ms = min(requested_exp_ms, token_exp_ms)
            if expires_at_ms <= now_ms:
                raise AuthorizationError("Capability token remaining TTL is 0ms.")

            lease_hash = hashlib.sha256(
                f"{claims.tenant_id}|{resource_key}|{next_epoch}|{now_ms}".encode("utf-8")
            ).hexdigest()[:16]
            lease_id = f"lease-{next_epoch}-{lease_hash}"

            sealed = self._seal_grant(
                lease_id=lease_id,
                tenant_id=claims.tenant_id,
                resource_key=resource_key,
                holder_subject=claims.subject,
                holder_token_id=claims.token_id,
                fencing_epoch=next_epoch,
                issued_at_ms=now_ms,
                expires_at_ms=expires_at_ms,
            )
            active_bucket[resource_key] = _ActiveLeaseRecord(
                lease_id=lease_id,
                tenant_id=claims.tenant_id,
                resource_key=resource_key,
                holder_subject=claims.subject,
                holder_token_id=claims.token_id,
                holder_token_expires_at_ms=token_exp_ms,
                fencing_epoch=next_epoch,
                issued_at_ms=now_ms,
                expires_at_ms=expires_at_ms,
                released=False,
            )

        self._audit.append(
            tenant_id=claims.tenant_id,
            actor=claims.subject,
            action="FENCING_LEASE_ACQUIRED",
            details={
                "expires_at_ms": expires_at_ms,
                "fencing_epoch": next_epoch,
                "lease_id": lease_id,
                "resource_key": resource_key,
            },
        )
        return FencingLeaseGrant(
            lease_id=lease_id,
            tenant_id=claims.tenant_id,
            resource_key=resource_key,
            holder_subject=claims.subject,
            holder_token_id=claims.token_id,
            fencing_epoch=next_epoch,
            issued_at_ms=now_ms,
            expires_at_ms=expires_at_ms,
            sealed_grant=sealed,
        )

    def _open_grant_envelope(self, sealed_grant: str) -> dict[str, object]:
        if not isinstance(sealed_grant, str) or not sealed_grant:
            raise StaleFencingTokenError("sealed_grant must be a non-empty string.")
        try:
            raw = self._keyring.open(envelope=sealed_grant, expected_purpose=FENCING_GRANT_PURPOSE)
            text = raw.decode("utf-8")
            _precheck_json_nesting_depth(text, 12)
            doc = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise StaleFencingTokenError(f"Fencing grant cryptographic verification failed: {exc}") from exc
        if not isinstance(doc, dict):
            raise StaleFencingTokenError("Malformed fencing grant payload.")
        return doc

    def renew_lease(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        sealed_grant: str,
        extend_ttl_seconds: int = 30,
        required_scope: str = "lease:acquire",
    ) -> FencingLeaseGrant:
        """Extend expiration of a live lease for the exact active holder without changing `fencing_epoch`."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not _is_strict_int(extend_ttl_seconds) or extend_ttl_seconds < 1 or extend_ttl_seconds > self.MAX_LEASE_TTL_SECONDS:
            raise ValueError(f"extend_ttl_seconds must be an integer in [1, {self.MAX_LEASE_TTL_SECONDS}].")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        doc = self._open_grant_envelope(sealed_grant)
        resource_key = str(doc.get("resource_key", ""))
        grant_epoch = doc.get("fencing_epoch")
        grant_lease_id = str(doc.get("lease_id", ""))
        if not _is_strict_int(grant_epoch) or grant_epoch <= 0:
            raise StaleFencingTokenError("Invalid fencing_epoch inside grant.")

        token_exp_ms = int(claims.expires_at) * 1000
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            rec = self._active_leases.get(claims.tenant_id, {}).get(resource_key)
            if (
                rec is None
                or not self._is_lease_live_locked(rec, now_ms)
                or rec.fencing_epoch != grant_epoch
                or not hmac.compare_digest(rec.lease_id.encode("ascii"), grant_lease_id.encode("ascii"))
                or not hmac.compare_digest(rec.holder_subject.encode("utf-8"), claims.subject.encode("utf-8"))
                or not hmac.compare_digest(rec.holder_token_id.encode("utf-8"), claims.token_id.encode("utf-8"))
            ):
                raise StaleFencingTokenError("Cannot renew expired, released, superseded, or non-owned lease.")

            new_exp_ms = min(now_ms + (extend_ttl_seconds * 1000), token_exp_ms)
            if new_exp_ms <= now_ms:
                raise AuthorizationError("Capability token expired during lease renewal.")
            rec.expires_at_ms = max(rec.expires_at_ms, new_exp_ms)
            updated_exp = rec.expires_at_ms
            issued_ms = rec.issued_at_ms
            new_sealed = self._seal_grant(
                lease_id=rec.lease_id,
                tenant_id=claims.tenant_id,
                resource_key=resource_key,
                holder_subject=claims.subject,
                holder_token_id=claims.token_id,
                fencing_epoch=rec.fencing_epoch,
                issued_at_ms=issued_ms,
                expires_at_ms=updated_exp,
            )

        return FencingLeaseGrant(
            lease_id=grant_lease_id,
            tenant_id=claims.tenant_id,
            resource_key=resource_key,
            holder_subject=claims.subject,
            holder_token_id=claims.token_id,
            fencing_epoch=int(grant_epoch),
            issued_at_ms=issued_ms,
            expires_at_ms=updated_exp,
            sealed_grant=new_sealed,
        )

    def release_lease(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        sealed_grant: str,
        required_scope: str = "lease:acquire",
    ) -> bool:
        """Explicitly release a live lease owned by the exact `(subject, token_id, lease_id)` holder."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        doc = self._open_grant_envelope(sealed_grant)
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), claims.tenant_id.encode("utf-8")):
            raise StaleFencingTokenError("Lease release tenant mismatch.")
        if not hmac.compare_digest(
            str(doc.get("holder_subject", "")).encode("utf-8"),
            claims.subject.encode("utf-8"),
        ) or not hmac.compare_digest(
            str(doc.get("holder_token_id", "")).encode("utf-8"),
            claims.token_id.encode("utf-8"),
        ):
            raise StaleFencingTokenError("Lease release caller token/subject does not match lease owner.")

        resource_key = str(doc.get("resource_key", ""))
        grant_lease_id = str(doc.get("lease_id", ""))
        grant_epoch = doc.get("fencing_epoch")
        if not _is_strict_int(grant_epoch) or int(grant_epoch) <= 0:
            raise StaleFencingTokenError("Invalid fencing_epoch inside grant.")

        released_now = False
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            rec = self._active_leases.get(claims.tenant_id, {}).get(resource_key)
            if (
                rec is not None
                and self._is_lease_live_locked(rec, now_ms)
                and rec.fencing_epoch == int(grant_epoch)
                and hmac.compare_digest(rec.lease_id.encode("ascii"), grant_lease_id.encode("ascii"))
                and hmac.compare_digest(rec.holder_subject.encode("utf-8"), claims.subject.encode("utf-8"))
                and hmac.compare_digest(rec.holder_token_id.encode("utf-8"), claims.token_id.encode("utf-8"))
            ):
                rec.released = True
                del self._active_leases[claims.tenant_id][resource_key]
                released_now = True

        if released_now:
            self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="FENCING_LEASE_RELEASED",
                details={"fencing_epoch": int(grant_epoch), "resource_key": resource_key},
            )
        return released_now

    def verify_live_fencing_grant(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        expected_resource_key: str,
        sealed_grant: str,
        required_scope: str = "lease:write",
    ) -> int:
        """Verify caller capability, grant MAC, ownership, and live lease status; return `fencing_epoch`."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_resource_key(expected_resource_key)
        _validate_clean_str(required_scope, "required_scope", max_len=64)

        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        doc = self._open_grant_envelope(sealed_grant)
        g_tenant = str(doc.get("tenant_id", ""))
        g_res = str(doc.get("resource_key", ""))
        g_subj = str(doc.get("holder_subject", ""))
        g_tok = str(doc.get("holder_token_id", ""))
        g_lease_id = str(doc.get("lease_id", ""))
        g_epoch = doc.get("fencing_epoch")
        g_exp = doc.get("expires_at_ms")

        if (
            not _is_strict_int(g_epoch)
            or int(g_epoch) <= 0
            or not _is_strict_int(g_exp)
            or not _LEASE_ID_RE.match(g_lease_id)
        ):
            raise StaleFencingTokenError("Malformed claim types inside fencing grant.")

        if not hmac.compare_digest(g_tenant.encode("utf-8"), claims.tenant_id.encode("utf-8")):
            raise StaleFencingTokenError("Fencing grant tenant_id mismatch.")
        if not hmac.compare_digest(g_res.encode("utf-8"), expected_resource_key.encode("utf-8")):
            raise StaleFencingTokenError("Fencing grant resource_key mismatch.")
        if not hmac.compare_digest(g_subj.encode("utf-8"), claims.subject.encode("utf-8")):
            raise StaleFencingTokenError("Fencing grant holder_subject mismatch.")
        if not hmac.compare_digest(g_tok.encode("utf-8"), claims.token_id.encode("utf-8")):
            raise StaleFencingTokenError("Fencing grant holder_token_id mismatch (must match active token).")

        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if now_ms >= int(g_exp):
                raise StaleFencingTokenError(
                    f"Fencing grant expired at {g_exp}ms (now={now_ms}ms, epoch={g_epoch})."
                )
            latest_epoch = self._tenant_resource_epochs.get(claims.tenant_id, {}).get(expected_resource_key, 0)
            if int(g_epoch) < latest_epoch:
                raise StaleFencingTokenError(
                    f"Superseded fencing_epoch={g_epoch} < coordinator latest_epoch={latest_epoch}!"
                )
            rec = self._active_leases.get(claims.tenant_id, {}).get(expected_resource_key)
            if (
                rec is None
                or not self._is_lease_live_locked(rec, now_ms)
                or rec.fencing_epoch != int(g_epoch)
                or not hmac.compare_digest(rec.lease_id.encode("ascii"), g_lease_id.encode("ascii"))
            ):
                raise StaleFencingTokenError(
                    f"Fencing lease '{g_lease_id}' (epoch={g_epoch}) is no longer active."
                )

        return int(g_epoch)


class FencedResourceStateStore:
    """Storage-boundary state guard rejecting stale/zombie fencing tokens under atomic lock ordering."""

    MAX_CONSUMED_COMMIT_RECEIPTS = 4_096

    def __init__(
        self,
        *,
        lease_coordinator: FencingTokenLeaseCoordinator,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        max_resources_per_tenant: int = 256,
        max_tracked_tenants: int = 256,
    ) -> None:
        if not isinstance(lease_coordinator, FencingTokenLeaseCoordinator):
            raise TypeError("lease_coordinator must be a FencingTokenLeaseCoordinator.")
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
        if not _is_strict_int(max_resources_per_tenant) or max_resources_per_tenant < 1:
            raise ValueError("max_resources_per_tenant must be a positive integer.")
        if not _is_strict_int(max_tracked_tenants) or max_tracked_tenants < 1:
            raise ValueError("max_tracked_tenants must be a positive integer.")

        self._coord = lease_coordinator
        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._max_resources_per_tenant = max_resources_per_tenant
        self._max_tracked_tenants = max_tracked_tenants

        self._lock = threading.Lock()
        self._watermarks: dict[str, dict[str, int]] = {}
        self._records: dict[str, dict[str, tuple[int, int, Mapping[str, object]]]] = {}
        self._evicted_tenant_max_epoch: int = 0
        self._registered_secrets: set[str] = set()
        self._consumed_commit_seqs: set[int] = set()
        self._evicted_commit_seq_watermark: int = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        """Register a runtime secret so it can never be written into fenced state records."""
        if not isinstance(secret_value, str) or len(secret_value) < 6 or "\x00" in secret_value:
            raise ValueError("secret_value must be a non-NUL string of >= 6 chars.")
        secret_value.encode("utf-8")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def apply_fenced_mutation(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        resource_key: str,
        sealed_fencing_grant: str,
        new_state: Mapping[str, object],
        required_scope: str = "lease:write",
    ) -> FencedMutationReceipt:
        """Atomically verify live fencing epoch, storage watermark, and commit `new_state`."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_resource_key(resource_key)
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(new_state, Mapping):
            raise TypeError("new_state must be a mapping.")

        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("FencedResourceStateStore requires an ACTIVE key in CryptoAgileKeyRing.")

        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)

        frozen_state = _deep_freeze_and_scan_state(
            new_state,
            expected_tenant_id=claims.tenant_id,
            registered_secrets=secrets_snap,
            collected_strings=[],
        )
        assert isinstance(frozen_state, Mapping)
        canonical_state_bytes = json.dumps(
            _thaw_for_json(frozen_state),
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
        state_sha256 = hashlib.sha256(canonical_state_bytes).hexdigest()

        # Acquire store._lock FIRST, then verify live grant on coordinator (fixed lock order: store -> coord -> audit)
        # so zero TOCTOU lease expiration/handoff/revocation can interleave between verification and commit,
        # and audit_seq strictly matches version_seq!
        stale_error: StaleFencingTokenError | None = None
        verified_epoch = 0
        next_ver = 0
        entry = None

        with self._lock:
            try:
                verified_epoch = self._coord.verify_live_fencing_grant(
                    capability_token=capability_token,
                    expected_tenant_id=claims.tenant_id,
                    expected_resource_key=resource_key,
                    sealed_grant=sealed_fencing_grant,
                    required_scope=required_scope,
                )
            except StaleFencingTokenError as exc:
                stale_error = exc

            if stale_error is None:
                is_new_tenant_slot = claims.tenant_id not in self._watermarks
                if is_new_tenant_slot:
                    if len(self._watermarks) >= self._max_tracked_tenants:
                        evicted_tid: str | None = None
                        for cand_tid in list(self._watermarks.keys()):
                            if not self._coord.has_any_live_leases(cand_tid):
                                evicted_tid = cand_tid
                                break
                        if evicted_tid is None:
                            raise LeaseQuotaExceededError(
                                f"FencedResourceStateStore maximum active leased tenants "
                                f"({self._max_tracked_tenants}) reached."
                            )
                        ev_wm_map = self._watermarks.pop(evicted_tid, {})
                        self._records.pop(evicted_tid, None)
                        ev_max = max(ev_wm_map.values(), default=0)
                        if ev_max > self._evicted_tenant_max_epoch:
                            self._evicted_tenant_max_epoch = ev_max

                    if verified_epoch <= self._evicted_tenant_max_epoch:
                        stale_error = StaleFencingTokenError(
                            f"Storage watermark floor rejected stale epoch={verified_epoch} "
                            f"<= evicted_max_epoch={self._evicted_tenant_max_epoch}."
                        )
                    else:
                        self._watermarks[claims.tenant_id] = {}
                        self._records[claims.tenant_id] = {}

            if stale_error is None:
                t_wm = self._watermarks[claims.tenant_id]
                t_rec = self._records[claims.tenant_id]
                if resource_key not in t_wm and len(t_wm) >= self._max_resources_per_tenant:
                    raise LeaseQuotaExceededError(
                        f"FencedResourceStateStore per-tenant resource quota "
                        f"({self._max_resources_per_tenant}) reached."
                    )

                cur_wm = t_wm.get(resource_key, 0)
                if verified_epoch < cur_wm:
                    stale_error = StaleFencingTokenError(
                        f"Storage fencing watermark rejected stale epoch={verified_epoch} < watermark={cur_wm}."
                    )
                else:
                    t_wm[resource_key] = verified_epoch
                    prev_ver = t_rec[resource_key][0] if resource_key in t_rec else 0
                    next_ver = prev_ver + 1
                    t_rec[resource_key] = (next_ver, verified_epoch, frozen_state)
                    entry = self._audit.append(
                        tenant_id=claims.tenant_id,
                        actor=claims.subject,
                        action="FENCED_STATE_MUTATION_COMMITTED",
                        details={
                            "fencing_epoch": verified_epoch,
                            "resource_key": resource_key,
                            "state_sha256": state_sha256,
                            "version_seq": next_ver,
                        },
                    )

        if stale_error is not None:
            self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="SPLIT_BRAIN_ZOMBIE_WRITE_BLOCKED",
                details={
                    "reason": str(stale_error)[:200],
                    "resource_key": resource_key,
                },
            )
            self._containment.record_tenant_anomaly(
                tenant_id=claims.tenant_id,
                reason=f"StaleFencingToken:{resource_key}",
            )
            raise stale_error

        assert entry is not None
        receipt_doc = {
            "actor_subject": claims.subject,
            "audit_entry_hash": entry.entry_hash,
            "audit_seq": entry.seq,
            "fencing_epoch": verified_epoch,
            "resource_key": resource_key,
            "state_sha256": state_sha256,
            "tenant_id": claims.tenant_id,
            "version_seq": next_ver,
        }
        sealed_commit = self._keyring.seal(
            payload=json.dumps(receipt_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            purpose=FENCED_COMMIT_RECEIPT_PURPOSE,
        )
        return FencedMutationReceipt(
            tenant_id=claims.tenant_id,
            resource_key=resource_key,
            applied_fencing_epoch=verified_epoch,
            version_seq=next_ver,
            state_sha256=state_sha256,
            frozen_state=frozen_state,
            audit_seq=entry.seq,
            sealed_commit_receipt=sealed_commit,
        )

    def read_fenced_state(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        resource_key: str,
        required_scope: str = "lease:read",
    ) -> tuple[int, int, Mapping[str, object]] | None:
        """Read `(version_seq, fencing_epoch, frozen_state)` for an authorized tenant caller."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_resource_key(resource_key)
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._lock:
            return self._records.get(claims.tenant_id, {}).get(resource_key)

    def verify_commit_receipt(
        self,
        *,
        sealed_commit_receipt: str,
        expected_tenant_id: str,
        expected_resource_key: str,
        min_fencing_epoch: int = 1,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify ledger anchoring, monotonic fencing floor, and single-use consumption of a commit receipt."""
        if not isinstance(sealed_commit_receipt, str) or not sealed_commit_receipt:
            raise DistributedLeaseError("sealed_commit_receipt must be a non-empty string.")
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_resource_key(expected_resource_key)
        if not _is_strict_int(min_fencing_epoch) or min_fencing_epoch < 1:
            raise ValueError("min_fencing_epoch must be a positive integer.")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise DistributedLeaseError(f"Kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw = self._keyring.open(
                envelope=sealed_commit_receipt,
                expected_purpose=FENCED_COMMIT_RECEIPT_PURPOSE,
            )
            text = raw.decode("utf-8")
            _precheck_json_nesting_depth(text, 12)
            doc = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise DistributedLeaseError(f"Commit receipt envelope verification failed: {exc}") from exc

        if not isinstance(doc, dict):
            raise DistributedLeaseError("Malformed commit receipt JSON.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise DistributedLeaseError("Commit receipt tenant_id mismatch.")
        if not hmac.compare_digest(
            str(doc.get("resource_key", "")).encode("utf-8"),
            expected_resource_key.encode("utf-8"),
        ):
            raise DistributedLeaseError("Commit receipt resource_key mismatch.")

        epoch = doc.get("fencing_epoch")
        seq = doc.get("audit_seq")
        entry_hash = doc.get("audit_entry_hash")
        if (
            not _is_strict_int(epoch)
            or int(epoch) < min_fencing_epoch
            or not _is_strict_int(seq)
            or int(seq) <= 0
            or not isinstance(entry_hash, str)
            or len(entry_hash) != 64
        ):
            raise DistributedLeaseError("Commit receipt failed fencing_epoch floor or audit fields check.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise DistributedLeaseError(f"Audit chain integrity failed during commit receipt check: {exc}") from exc
        if int(seq) > len(entries):
            raise DistributedLeaseError("Commit receipt audit_seq exceeds current audit ledger length.")
        ledger_entry = entries[int(seq) - 1]
        if (
            ledger_entry.action != "FENCED_STATE_MUTATION_COMMITTED"
            or not hmac.compare_digest(ledger_entry.entry_hash.encode("ascii"), entry_hash.encode("ascii"))
        ):
            raise DistributedLeaseError("Commit receipt audit_entry_hash mismatch against ledger.")

        with self._lock:
            if int(seq) <= self._evicted_commit_seq_watermark or int(seq) in self._consumed_commit_seqs:
                raise DistributedLeaseError(f"Replay detected for fenced commit receipt at audit_seq={seq}.")
            if consume_once:
                self._consumed_commit_seqs.add(int(seq))
                if len(self._consumed_commit_seqs) > self.MAX_CONSUMED_COMMIT_RECEIPTS:
                    lowest = min(self._consumed_commit_seqs)
                    self._consumed_commit_seqs.remove(lowest)
                    self._evicted_commit_seq_watermark = max(self._evicted_commit_seq_watermark, lowest)

        return MappingProxyType(doc)
