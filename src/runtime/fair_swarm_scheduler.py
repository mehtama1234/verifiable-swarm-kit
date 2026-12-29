"""Byzantine-Fair Deficit Round-Robin (DRR) & Starvation-Free Multi-Tenant Swarm Scheduler.

Prevents noisy-neighbor head-of-line (HoL) starvation, cross-tenant priority
inversion, deficit-battery preemption bursts, and cross-tenant payload drain
across concurrent multi-tenant swarm workloads:
1. Exact Zero-Float Shreedhar-Varghese (1996) Deficit Round-Robin (DRR):
   - Uses 100% exact integer micro-credits (`quantum_cost_micros`,
     `estimated_cost_micros`, `deficit_micros` — zero floats, bounded ratio
     `max_task_cost_micros <= quantum_cost_micros * 64`).
   - Maintains an active-list ring (`deque[str]`) of backlogged tenants: on each
     visit, adds `quantum_cost_micros` (clamped at `max_task_cost_micros`) to the
     tenant's `deficit_micros` and pops tasks while `task.estimated_cost_micros <= deficit_micros`.
   - Enforces the Shreedhar-Varghese **No-Hoard Invariant**: whenever a tenant's
     backlog drains empty (or its items expire / token `jti` is revoked / tenant
     kill-switch trips), `deficit_micros` immediately resets to `0`.
2. Strict Intra-Tenant Priority Isolation & Anti-Deficit-Battery Preemption Guard:
   - `SwarmTaskPriority` (`CRITICAL`, `HIGH`, `NORMAL`, `BACKGROUND`) orders tasks
     *strictly within* a tenant's own min-heap `(priority_rank, enqueue_seq)`.
   - Tracks `accumulating_head_task_id` whenever multi-round deficit is banked toward
     a jumbo head task: if a newly enqueued higher-priority task preempts `heap[0]`,
     `deficit_micros` immediately resets to `0` so a parked `BACKGROUND` jumbo task
     can NEVER act as a "deficit battery" for a sudden `CRITICAL` burst!
3. Control-Plane Multi-Tenant Dispatch Isolation, Token-Revocation Pruning & Proofs:
   - Multi-tenant `dispatch_next_batch(..., cross_tenant=True)` is restricted to
     explicitly registered `authorized_dispatcher_tenants` (`register_dispatcher_tenant`),
     while `cross_tenant=False` dispatches strictly the caller's own tenant queue —
     preventing unauthorized tenants from draining rival tenants' payloads!
   - Meters `WalletShield` micro-credits, prunes expired & `jti`-revoked items, and
     seals single-use ledger-anchored `scheduler:fair-dispatch-v1` batch proofs.
"""

from __future__ import annotations

import base64
from collections import OrderedDict, deque
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import IntEnum
import hashlib
import heapq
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
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


FAIR_DISPATCH_PROOF_PURPOSE = "scheduler:fair-dispatch-v1"

MAX_PAYLOAD_STRING_CHARS = 8_192
MAX_MAPPING_KEYS = 256
MAX_PAYLOAD_NODES = 1_024
MAX_TASK_TO_QUANTUM_RATIO = 64

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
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
        "targettenant",
        "targettenantid",
    }
)
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class SwarmSchedulerError(PermissionError):
    """Base fail-closed error for multi-tenant fair DRR swarm scheduling."""


class SchedulerQueueFullError(SwarmSchedulerError):
    """Raised when per-tenant, global, or tracked-tenant queue capacities are saturated."""


class SchedulerProofVerificationError(SwarmSchedulerError):
    """Raised when a `scheduler:fair-dispatch-v1` proof fails verification or is replayed."""


class SwarmTaskPriority(IntEnum):
    """Intra-tenant priority ordering (lower integer rank dispatches first *within* a tenant)."""

    CRITICAL = 0
    HIGH = 1
    NORMAL = 2
    BACKGROUND = 3


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key '{k}' in scheduler JSON.")
        out[k] = v
    return out


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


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


def _decode_and_check_scheduler_b64(
    candidate: str,
    *,
    secret_bytes_list: Sequence[bytes],
) -> None:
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
                raise SwarmSchedulerError("Decoded Base64 runtime secret blocked in task payload.")
        dec_text = dec.decode("utf-8", errors="ignore")
        if dec_text:
            if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                raise SwarmSchedulerError("Decoded Base64 prompt worm blocked in task payload.")
            for spat in _HIGH_CONF_SECRET_PATTERNS:
                if spat.search(dec_text):
                    raise SwarmSchedulerError("Decoded Base64 credential pattern blocked in task payload.")


def _scan_scheduler_string_buckets(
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
                    raise SwarmSchedulerError("Encoded Unicode format/BiDi character blocked in task payload.")
                nfkc = unicodedata.normalize("NFKC", unq)
                poison = _detect_prompt_poisoning(unq) or _detect_prompt_poisoning(nfkc)
                if poison is not None:
                    raise SwarmSchedulerError(f"Prompt poisoning blocked in task payload ({poison}).")
                no_ws = _WS_RE.sub("", nfkc)
                low_no_ws = no_ws.lower()
                hex_collapsed = _NON_HEX_RE.sub("", low_no_ws)
                b64_collapsed = _NON_B64_RE.sub("", nfkc)[:16_384]
                for spat in _HIGH_CONF_SECRET_PATTERNS:
                    if spat.search(nfkc):
                        raise SwarmSchedulerError("Credential pattern blocked in task payload.")
                for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                    if sec in unq or sec in nfkc or sec in no_ws:
                        raise SwarmSchedulerError("Registered runtime secret blocked in task payload.")
                    sec_hex = sec_b.hex()
                    if len(sec_hex) >= 10 and (
                        sec_hex in low_no_ws
                        or sec_hex[1:-1] in low_no_ws
                        or sec_hex in hex_collapsed
                        or sec_hex[1:-1] in hex_collapsed
                    ):
                        raise SwarmSchedulerError("Hex-encoded runtime secret blocked in task payload.")
                    for bm in _b64_invariants(sec_b):
                        if bm in no_ws or bm in b64_collapsed:
                            raise SwarmSchedulerError("Base64-encoded runtime secret blocked in task payload.")

                for b64_m in _B64_TOKEN_RE.finditer(no_ws):
                    _decode_and_check_scheduler_b64(b64_m.group(0), secret_bytes_list=secret_bytes_list)
                if len(b64_collapsed) >= 12:
                    _decode_and_check_scheduler_b64(b64_collapsed, secret_bytes_list=secret_bytes_list)


def _deep_freeze_task_payload(
    value: object,
    *,
    expected_tenant_id: str,
    registered_secrets: Sequence[str],
    key_strings: list[str],
    value_strings: list[str],
    depth: int = 0,
    max_depth: int = 14,
    node_budget: list[int] | None = None,
) -> object:
    budget = [0] if node_budget is None else node_budget
    budget[0] += 1
    if budget[0] > MAX_PAYLOAD_NODES:
        raise SwarmSchedulerError(f"Task payload exceeds MAX_PAYLOAD_NODES={MAX_PAYLOAD_NODES}.")
    if depth > max_depth:
        raise SwarmSchedulerError(f"Task payload exceeds max_depth={max_depth}.")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float forbidden in task payload.")
        return value
    if isinstance(value, str):
        if "\x00" in value:
            raise ValueError("NUL byte forbidden in task payload string.")
        if len(value) > MAX_PAYLOAD_STRING_CHARS:
            raise SwarmSchedulerError(
                f"Task payload string exceeds MAX_PAYLOAD_STRING_CHARS={MAX_PAYLOAD_STRING_CHARS}."
            )
        value.encode("utf-8")
        if any(unicodedata.category(ch) == "Cf" for ch in value):
            raise SwarmSchedulerError("Unicode format/BiDi control characters forbidden in task payload.")
        poison = _detect_prompt_poisoning(value)
        if poison is not None:
            raise SwarmSchedulerError(f"Prompt poisoning blocked in task payload ({poison}).")
        value_strings.append(value)
        return value
    if isinstance(value, Mapping):
        if len(value) > MAX_MAPPING_KEYS:
            raise SwarmSchedulerError(f"Task payload mapping exceeds MAX_MAPPING_KEYS={MAX_MAPPING_KEYS}.")
        raw_keys = list(value.keys())
        for rk in raw_keys:
            if not isinstance(rk, str) or not rk or len(rk) > 128:
                raise ValueError("Task payload keys must be non-empty strings <= 128 chars.")
        out: dict[str, object] = {}
        for k in sorted(raw_keys):
            v = value[k]
            if k in _FORBIDDEN_KEYS or (k.startswith("__") and k.endswith("__")):
                raise ValueError(f"Forbidden key in task payload: {k!r}")
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch) == "Cf" for ch in k):
                raise SwarmSchedulerError("Control or BiDi format characters forbidden in task payload keys.")
            k.encode("utf-8")
            key_strings.append(k)
            norm_k = _NON_ALNUM_RE.sub("", k.lower())
            if norm_k in _TENANT_KEY_ALIASES:
                if not isinstance(v, str) or not hmac.compare_digest(
                    v.encode("utf-8"),
                    expected_tenant_id.encode("utf-8"),
                ):
                    raise SwarmSchedulerError(
                        f"Cross-tenant or non-string tenant alias bleed in task payload field '{k}'."
                    )
            out[k] = _deep_freeze_task_payload(
                v,
                expected_tenant_id=expected_tenant_id,
                registered_secrets=registered_secrets,
                key_strings=key_strings,
                value_strings=value_strings,
                depth=depth + 1,
                max_depth=max_depth,
                node_budget=budget,
            )
        if depth == 0:
            _scan_scheduler_string_buckets(
                (value_strings, key_strings, key_strings + value_strings),
                registered_secrets=registered_secrets,
            )
        return MappingProxyType(out)
    if isinstance(value, (list, tuple)):
        if len(value) > 512:
            raise SwarmSchedulerError("Task payload list exceeds 512 items.")
        return tuple(
            _deep_freeze_task_payload(
                item,
                expected_tenant_id=expected_tenant_id,
                registered_secrets=registered_secrets,
                key_strings=key_strings,
                value_strings=value_strings,
                depth=depth + 1,
                max_depth=max_depth,
                node_budget=budget,
            )
            for item in value
        )
    raise TypeError(f"Unsupported value type in task payload: {type(value).__name__}")


def _thaw_for_json(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(k): _thaw_for_json(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_thaw_for_json(v) for v in value]
    return value


@dataclass(frozen=True)
class QueuedSwarmWorkItem:
    """Immutable tenant-isolated swarm work item scheduled via Deficit Round-Robin."""

    task_id: str
    tenant_id: str
    actor_subject: str
    token_id: str
    tool_name: str
    priority: SwarmTaskPriority
    estimated_cost_micros: int
    payload_sha256: str
    frozen_payload: Mapping[str, object]
    enqueued_at_ms: int
    expires_at_ms: int


@dataclass(order=True)
class _HeapEntry:
    priority_rank: int
    enqueue_seq: int
    item: QueuedSwarmWorkItem = field(compare=False)


@dataclass
class _TenantDrrState:
    tenant_id: str
    deficit_micros: int
    in_active_ring: bool
    heap: list[_HeapEntry]
    live_task_ids: set[str]
    accumulating_head_task_id: str | None = None


@dataclass(frozen=True)
class FairDispatchBatchOutcome:
    """Starvation-free DRR dispatch batch with per-tenant accounting and sealed proof."""

    batch_id: str
    dispatched_items: tuple[QueuedSwarmWorkItem, ...]
    dispatched_tenants_in_order: tuple[str, ...]
    total_dispatched_cost_micros: int
    expired_pruned_count: int
    audit_seq: int
    sealed_dispatch_proof: str


class ByzantineFairSwarmScheduler:
    """Zero-float Shreedhar-Varghese Deficit Round-Robin (DRR) multi-tenant swarm scheduler."""

    MAX_CONSUMED_PROOFS = 4_096
    ENQUEUE_OP_COST_MICROS = 2
    DISPATCH_OP_COST_MICROS = 5

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        quantum_cost_micros: int = 1_000,
        max_task_cost_micros: int = 5_000,
        max_queued_per_tenant: int = 64,
        max_global_queued: int = 2_048,
        max_tracked_tenants: int = 256,
        authorized_dispatcher_tenants: Iterable[str] | None = None,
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
        if not _is_strict_int(quantum_cost_micros) or quantum_cost_micros < 1:
            raise ValueError("quantum_cost_micros must be a positive integer.")
        if (
            not _is_strict_int(max_task_cost_micros)
            or max_task_cost_micros < quantum_cost_micros
            or max_task_cost_micros > (quantum_cost_micros * MAX_TASK_TO_QUANTUM_RATIO)
        ):
            raise ValueError(
                f"max_task_cost_micros must be in [quantum_cost_micros, quantum_cost_micros * {MAX_TASK_TO_QUANTUM_RATIO}]."
            )
        if not _is_strict_int(max_queued_per_tenant) or max_queued_per_tenant < 1:
            raise ValueError("max_queued_per_tenant must be a positive integer.")
        if not _is_strict_int(max_global_queued) or max_global_queued < max_queued_per_tenant:
            raise ValueError("max_global_queued must be >= max_queued_per_tenant.")
        if not _is_strict_int(max_tracked_tenants) or max_tracked_tenants < 2:
            raise ValueError("max_tracked_tenants must be an integer >= 2.")
        if not callable(clock):
            raise TypeError("clock must be callable.")

        clean_dispatchers: set[str] = set()
        if authorized_dispatcher_tenants is not None:
            if isinstance(authorized_dispatcher_tenants, (str, bytes)) or not isinstance(
                authorized_dispatcher_tenants, Iterable
            ):
                raise TypeError("authorized_dispatcher_tenants must be a collection of tenant_id strings.")
            for dt in authorized_dispatcher_tenants:
                clean_dispatchers.add(_validate_clean_str(dt, "authorized_dispatcher_tenants item", max_len=128))

        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._quantum = quantum_cost_micros
        self._max_task_cost = max_task_cost_micros
        self._max_deficit_cap = max_task_cost_micros
        self._max_per_tenant = max_queued_per_tenant
        self._max_global = max_global_queued
        self._max_tenants = max_tracked_tenants
        self._clock = clock

        self._lock = threading.Lock()
        self._last_now_ms: int = 0
        self._enqueue_seq: int = 0
        self._batch_counter: int = 0
        self._global_queued_count: int = 0
        self._authorized_dispatchers: set[str] = clean_dispatchers
        self._tenants: OrderedDict[str, _TenantDrrState] = OrderedDict()
        self._active_ring: deque[str] = deque()
        self._registered_secrets: set[str] = set()
        self._consumed_proof_seqs: set[int] = set()
        self._evicted_proof_seq_watermark: int = 0

    def register_dispatcher_tenant(self, tenant_id: str) -> None:
        """Grant control-plane authority to `tenant_id` to run multi-tenant (`cross_tenant=True`) DRR dispatches."""
        clean = _validate_clean_str(tenant_id, "tenant_id", max_len=128)
        with self._lock:
            self._authorized_dispatchers.add(clean)

    def register_sensitive_value(self, secret_value: str) -> None:
        """Register a runtime secret so it can never be queued inside scheduler task payloads."""
        if not isinstance(secret_value, str) or len(secret_value) < 6 or "\x00" in secret_value:
            raise ValueError("secret_value must be a non-NUL string of >= 6 chars.")
        secret_value.encode("utf-8")
        with self._lock:
            self._registered_secrets.add(secret_value)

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
            raise KeyLifecycleError("ByzantineFairSwarmScheduler requires an ACTIVE key in CryptoAgileKeyRing.")

    def _prune_expired_or_revoked_for_tenant_locked(self, t_state: _TenantDrrState, now_ms: int) -> int:
        if not t_state.heap:
            t_state.deficit_micros = 0
            t_state.accumulating_head_task_id = None
            return 0
        kept: list[_HeapEntry] = []
        pruned = 0
        for entry in t_state.heap:
            if now_ms >= entry.item.expires_at_ms or self._policy.is_token_revoked(entry.item.token_id):
                t_state.live_task_ids.discard(entry.item.task_id)
                self._global_queued_count = max(0, self._global_queued_count - 1)
                pruned += 1
            else:
                kept.append(entry)
        if pruned > 0:
            heapq.heapify(kept)
            t_state.heap = kept
        if not t_state.heap:
            # Shreedhar-Varghese No-Hoard Invariant: empty backlog resets deficit to 0!
            t_state.deficit_micros = 0
            t_state.accumulating_head_task_id = None
        elif (
            t_state.accumulating_head_task_id is not None
            and t_state.heap[0].item.task_id != t_state.accumulating_head_task_id
        ):
            # Head item that was banking multi-round deficit expired/was revoked -> reset banked deficit!
            t_state.deficit_micros = 0
            t_state.accumulating_head_task_id = None
        return pruned

    def _get_or_create_tenant_locked(self, tenant_id: str, now_ms: int) -> _TenantDrrState:
        existing = self._tenants.get(tenant_id)
        if existing is not None:
            return existing
        if len(self._tenants) >= self._max_tenants:
            evicted_tid: str | None = None
            for cand_tid, cand_state in list(self._tenants.items()):
                self._prune_expired_or_revoked_for_tenant_locked(cand_state, now_ms)
                if not cand_state.heap and not cand_state.in_active_ring:
                    evicted_tid = cand_tid
                    break
            if evicted_tid is None:
                raise SchedulerQueueFullError(
                    f"Maximum active backlogged tenants ({self._max_tenants}) reached."
                )
            del self._tenants[evicted_tid]
        st = _TenantDrrState(
            tenant_id=tenant_id,
            deficit_micros=0,
            in_active_ring=False,
            heap=[],
            live_task_ids=set(),
            accumulating_head_task_id=None,
        )
        self._tenants[tenant_id] = st
        return st

    def tenant_deficit_micros(self, tenant_id: str) -> int:
        with self._lock:
            st = self._tenants.get(tenant_id)
            return 0 if st is None else st.deficit_micros

    def tenant_backlog_size(self, tenant_id: str) -> int:
        with self._lock:
            st = self._tenants.get(tenant_id)
            return 0 if st is None else len(st.heap)

    def enqueue_task(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        task_id: str,
        tool_name: str,
        payload: Mapping[str, object],
        estimated_cost_micros: int,
        priority: SwarmTaskPriority = SwarmTaskPriority.NORMAL,
        ttl_seconds: int = 120,
        required_scope: str = "scheduler:enqueue",
    ) -> QueuedSwarmWorkItem:
        """Authorize caller, meter WalletShield, enforce per-tenant queue bounds, and enqueue into DRR ring."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(task_id, "task_id")
        _validate_id(tool_name, "tool_name")
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(priority, SwarmTaskPriority):
            raise TypeError("priority must be a SwarmTaskPriority.")
        if not _is_strict_int(estimated_cost_micros) or estimated_cost_micros < 1 or estimated_cost_micros > self._max_task_cost:
            raise ValueError(f"estimated_cost_micros must be an integer in [1, {self._max_task_cost}].")
        if not _is_strict_int(ttl_seconds) or ttl_seconds < 1 or ttl_seconds > 900:
            raise ValueError("ttl_seconds must be an integer in [1, 900].")
        if not isinstance(payload, Mapping):
            raise TypeError("payload must be a Mapping.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.ENQUEUE_OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)

            frozen = _deep_freeze_task_payload(
                payload,
                expected_tenant_id=claims.tenant_id,
                registered_secrets=secrets_snap,
                key_strings=[],
                value_strings=[],
            )
            assert isinstance(frozen, Mapping)
            payload_sha = hashlib.sha256(
                json.dumps(_thaw_for_json(frozen), separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
            ).hexdigest()

            token_exp_ms = int(claims.expires_at) * 1000
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                if now_ms >= token_exp_ms:
                    raise SwarmSchedulerError("Caller capability token expired before enqueue.")
                t_state = self._get_or_create_tenant_locked(claims.tenant_id, now_ms)
                self._prune_expired_or_revoked_for_tenant_locked(t_state, now_ms)

                if task_id in t_state.live_task_ids:
                    raise ValueError(f"Duplicate live task_id '{task_id}' for tenant '{claims.tenant_id}'.")
                if len(t_state.heap) >= self._max_per_tenant:
                    raise SchedulerQueueFullError(
                        f"Per-tenant queue depth ({self._max_per_tenant}) saturated for '{claims.tenant_id}'."
                    )
                if self._global_queued_count >= self._max_global:
                    for cand in self._tenants.values():
                        self._prune_expired_or_revoked_for_tenant_locked(cand, now_ms)
                    if self._global_queued_count >= self._max_global:
                        raise SchedulerQueueFullError(f"Global scheduler queue capacity ({self._max_global}) saturated.")

                exp_ms = min(now_ms + (ttl_seconds * 1000), token_exp_ms)
                item = QueuedSwarmWorkItem(
                    task_id=task_id,
                    tenant_id=claims.tenant_id,
                    actor_subject=claims.subject,
                    token_id=claims.token_id,
                    tool_name=tool_name,
                    priority=priority,
                    estimated_cost_micros=estimated_cost_micros,
                    payload_sha256=payload_sha,
                    frozen_payload=frozen,
                    enqueued_at_ms=now_ms,
                    expires_at_ms=exp_ms,
                )
                self._enqueue_seq += 1
                heapq.heappush(t_state.heap, _HeapEntry(int(priority), self._enqueue_seq, item))
                t_state.live_task_ids.add(task_id)
                self._global_queued_count += 1

                # Anti-Deficit-Battery Guard: if a newly enqueued higher-priority task preempted the jumbo head task
                # that was accumulating multi-round deficit, immediately reset `deficit_micros = 0`!
                if (
                    t_state.accumulating_head_task_id is not None
                    and t_state.heap[0].item.task_id != t_state.accumulating_head_task_id
                ):
                    t_state.deficit_micros = 0
                    t_state.accumulating_head_task_id = None

                if not t_state.in_active_ring:
                    t_state.deficit_micros = 0
                    t_state.accumulating_head_task_id = None
                    t_state.in_active_ring = True
                    self._active_ring.append(claims.tenant_id)

            settle(self.ENQUEUE_OP_COST_MICROS)
            return item

    def dispatch_next_batch(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        max_items: int = 16,
        max_batch_cost_micros: int = 50_000,
        cross_tenant: bool = True,
        required_scope: str = "scheduler:dispatch",
    ) -> FairDispatchBatchOutcome:
        """Execute work-conserving Shreedhar-Varghese DRR dispatch with strict cross-tenant authorization."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(cross_tenant, bool):
            raise TypeError("cross_tenant must be a bool.")
        if not _is_strict_int(max_items) or max_items < 1 or max_items > 256:
            raise ValueError("max_items must be an integer in [1, 256].")
        if not _is_strict_int(max_batch_cost_micros) or max_batch_cost_micros < 1:
            raise ValueError("max_batch_cost_micros must be a positive integer.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for dispatcher tenant '{claims.tenant_id}'.")

        with self._lock:
            is_auth_dispatcher = claims.tenant_id in self._authorized_dispatchers

        if cross_tenant and not is_auth_dispatcher:
            raise SwarmSchedulerError(
                f"Tenant '{claims.tenant_id}' is not registered as an authorized control-plane multi-tenant dispatcher "
                f"(pass cross_tenant=False to dispatch strictly within '{claims.tenant_id}')."
            )

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.DISPATCH_OP_COST_MICROS) as settle:
            dispatched: list[QueuedSwarmWorkItem] = []
            total_cost = 0
            total_pruned = 0

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                needed_rounds = (self._max_task_cost // self._quantum) + 2

                if not cross_tenant:
                    # Single-tenant isolated dispatch: NEVER inspects or dequeues any other tenant's items!
                    t_state = self._tenants.get(claims.tenant_id)
                    if t_state is not None:
                        total_pruned += self._prune_expired_or_revoked_for_tenant_locked(t_state, now_ms)
                        if t_state.heap and t_state.heap[0].item.estimated_cost_micros > max_batch_cost_micros:
                            raise ValueError(
                                f"max_batch_cost_micros ({max_batch_cost_micros}) is smaller than head task cost "
                                f"({t_state.heap[0].item.estimated_cost_micros})."
                            )
                        visits = 0
                        while (
                            t_state.heap
                            and len(dispatched) < max_items
                            and (total_cost + t_state.heap[0].item.estimated_cost_micros) <= max_batch_cost_micros
                            and visits < needed_rounds
                        ):
                            visits += 1
                            t_state.deficit_micros = min(
                                self._max_deficit_cap,
                                t_state.deficit_micros + self._quantum,
                            )
                            while (
                                t_state.heap
                                and len(dispatched) < max_items
                                and t_state.heap[0].item.estimated_cost_micros <= t_state.deficit_micros
                                and (total_cost + t_state.heap[0].item.estimated_cost_micros) <= max_batch_cost_micros
                            ):
                                popped = heapq.heappop(t_state.heap)
                                t_state.live_task_ids.discard(popped.item.task_id)
                                self._global_queued_count = max(0, self._global_queued_count - 1)
                                t_state.deficit_micros -= popped.item.estimated_cost_micros
                                total_cost += popped.item.estimated_cost_micros
                                dispatched.append(popped.item)
                                visits = 0
                        if t_state.heap:
                            t_state.accumulating_head_task_id = (
                                t_state.heap[0].item.task_id if t_state.deficit_micros > 0 else None
                            )
                        else:
                            t_state.deficit_micros = 0
                            t_state.accumulating_head_task_id = None
                            if t_state.in_active_ring:
                                try:
                                    self._active_ring.remove(claims.tenant_id)
                                except ValueError:
                                    pass
                                t_state.in_active_ring = False
                else:
                    max_rounds_without_progress = max(1, len(self._active_ring)) * needed_rounds
                    idle_visits = 0
                    any_oversized_head = False

                    while (
                        self._active_ring
                        and len(dispatched) < max_items
                        and total_cost < max_batch_cost_micros
                        and idle_visits < max_rounds_without_progress
                    ):
                        tid = self._active_ring.popleft()
                        t_state = self._tenants.get(tid)
                        if t_state is None:
                            continue
                        t_state.in_active_ring = False

                        total_pruned += self._prune_expired_or_revoked_for_tenant_locked(t_state, now_ms)

                        if self._shield.is_kill_switch_active(tid):
                            dropped = len(t_state.heap)
                            self._global_queued_count = max(0, self._global_queued_count - dropped)
                            t_state.heap.clear()
                            t_state.live_task_ids.clear()
                            t_state.deficit_micros = 0
                            t_state.accumulating_head_task_id = None
                            # Never shrink max_rounds_without_progress when pruning a dead tenant!
                            idle_visits = 0
                            continue

                        if not t_state.heap:
                            t_state.deficit_micros = 0
                            t_state.accumulating_head_task_id = None
                            idle_visits = 0
                            continue

                        if (
                            t_state.accumulating_head_task_id is not None
                            and t_state.heap[0].item.task_id != t_state.accumulating_head_task_id
                        ):
                            t_state.deficit_micros = 0
                            t_state.accumulating_head_task_id = None

                        head_cost = t_state.heap[0].item.estimated_cost_micros
                        if total_cost + head_cost > max_batch_cost_micros:
                            any_oversized_head = True
                            t_state.in_active_ring = True
                            self._active_ring.append(tid)
                            idle_visits += 1
                            continue

                        t_state.deficit_micros = min(self._max_deficit_cap, t_state.deficit_micros + self._quantum)
                        dispatched_on_visit = 0

                        while (
                            t_state.heap
                            and len(dispatched) < max_items
                            and t_state.heap[0].item.estimated_cost_micros <= t_state.deficit_micros
                            and (total_cost + t_state.heap[0].item.estimated_cost_micros) <= max_batch_cost_micros
                        ):
                            popped = heapq.heappop(t_state.heap)
                            t_state.live_task_ids.discard(popped.item.task_id)
                            self._global_queued_count = max(0, self._global_queued_count - 1)
                            t_state.deficit_micros -= popped.item.estimated_cost_micros
                            total_cost += popped.item.estimated_cost_micros
                            dispatched.append(popped.item)
                            dispatched_on_visit += 1

                        if t_state.heap:
                            t_state.in_active_ring = True
                            self._active_ring.append(tid)
                            t_state.accumulating_head_task_id = (
                                t_state.heap[0].item.task_id if t_state.deficit_micros > 0 else None
                            )
                            next_head_cost = t_state.heap[0].item.estimated_cost_micros
                            if dispatched_on_visit > 0:
                                idle_visits = 0
                                max_rounds_without_progress = max(
                                    max_rounds_without_progress,
                                    max(1, len(self._active_ring)) * needed_rounds,
                                )
                            elif next_head_cost <= (max_batch_cost_micros - total_cost):
                                max_rounds_without_progress = max(
                                    max_rounds_without_progress,
                                    max(1, len(self._active_ring)) * needed_rounds,
                                )
                                idle_visits += 1
                            else:
                                any_oversized_head = True
                                idle_visits += 1
                        else:
                            # Shreedhar-Varghese No-Hoard Invariant!
                            t_state.deficit_micros = 0
                            t_state.accumulating_head_task_id = None
                            idle_visits = 0

                    if not dispatched and any_oversized_head:
                        raise ValueError(
                            f"max_batch_cost_micros ({max_batch_cost_micros}) is smaller than all live head task costs."
                        )

                self._batch_counter += 1
                batch_id = f"drr-batch-{self._batch_counter}"
                tenants_in_order = tuple(it.tenant_id for it in dispatched)
                task_ids_in_order = [f"{len(it.tenant_id)}:{it.tenant_id}|{it.task_id}" for it in dispatched]
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="FAIR_DRR_BATCH_DISPATCHED",
                    details={
                        "batch_id": batch_id,
                        "cross_tenant": cross_tenant,
                        "dispatched_count": len(dispatched),
                        "dispatched_tasks": task_ids_in_order,
                        "expired_pruned_count": total_pruned,
                        "quantum_cost_micros": self._quantum,
                        "total_dispatched_cost_micros": total_cost,
                    },
                )

            proof_doc = {
                "actor_subject": claims.subject,
                "audit_entry_hash": entry.entry_hash,
                "audit_seq": entry.seq,
                "batch_id": batch_id,
                "cross_tenant": cross_tenant,
                "dispatched_count": len(dispatched),
                "dispatched_tasks": task_ids_in_order,
                "dispatcher_tenant_id": claims.tenant_id,
                "quantum_cost_micros": self._quantum,
                "total_dispatched_cost_micros": total_cost,
            }
            sealed = self._keyring.seal(
                payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
                purpose=FAIR_DISPATCH_PROOF_PURPOSE,
            )
            settle(self.DISPATCH_OP_COST_MICROS)
            return FairDispatchBatchOutcome(
                batch_id=batch_id,
                dispatched_items=tuple(dispatched),
                dispatched_tenants_in_order=tenants_in_order,
                total_dispatched_cost_micros=total_cost,
                expired_pruned_count=total_pruned,
                audit_seq=entry.seq,
                sealed_dispatch_proof=sealed,
            )

    def verify_dispatch_proof(
        self,
        *,
        sealed_dispatch_proof: str,
        expected_dispatcher_tenant_id: str,
        expected_batch_id: str,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify ledger anchoring, actor & details_json claims, and single-use consumption of a DRR dispatch proof."""
        if not isinstance(sealed_dispatch_proof, str) or not sealed_dispatch_proof:
            raise SchedulerProofVerificationError("sealed_dispatch_proof must be a non-empty string.")
        _validate_clean_str(expected_dispatcher_tenant_id, "expected_dispatcher_tenant_id", max_len=128)
        _validate_id(expected_batch_id, "expected_batch_id")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if self._shield.is_kill_switch_active(expected_dispatcher_tenant_id):
            raise SchedulerProofVerificationError(
                f"Kill-switch active for dispatcher tenant '{expected_dispatcher_tenant_id}'."
            )

        try:
            raw = self._keyring.open(
                envelope=sealed_dispatch_proof,
                expected_purpose=FAIR_DISPATCH_PROOF_PURPOSE,
            )
            text = raw.decode("utf-8")
            _precheck_json_nesting_depth(text, 10)
            doc = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise SchedulerProofVerificationError(f"Dispatch proof envelope check failed: {exc}") from exc

        if not isinstance(doc, dict):
            raise SchedulerProofVerificationError("Malformed scheduler dispatch proof JSON.")
        if not hmac.compare_digest(
            str(doc.get("dispatcher_tenant_id", "")).encode("utf-8"),
            expected_dispatcher_tenant_id.encode("utf-8"),
        ):
            raise SchedulerProofVerificationError("Dispatch proof dispatcher_tenant_id mismatch.")
        if not hmac.compare_digest(
            str(doc.get("batch_id", "")).encode("utf-8"),
            expected_batch_id.encode("utf-8"),
        ):
            raise SchedulerProofVerificationError("Dispatch proof batch_id mismatch.")

        seq = doc.get("audit_seq")
        entry_hash = doc.get("audit_entry_hash")
        if not _is_strict_int(seq) or int(seq) <= 0 or not isinstance(entry_hash, str) or len(entry_hash) != 64:
            raise SchedulerProofVerificationError("Dispatch proof missing valid audit_seq or audit_entry_hash.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise SchedulerProofVerificationError(f"Audit chain integrity failed: {exc}") from exc
        if int(seq) > len(entries):
            raise SchedulerProofVerificationError("Dispatch proof audit_seq exceeds ledger length.")
        ledger_entry = entries[int(seq) - 1]
        if (
            ledger_entry.action != "FAIR_DRR_BATCH_DISPATCHED"
            or not hmac.compare_digest(
                ledger_entry.tenant_id.encode("utf-8"),
                expected_dispatcher_tenant_id.encode("utf-8"),
            )
            or not hmac.compare_digest(
                ledger_entry.actor.encode("utf-8"),
                str(doc.get("actor_subject", "")).encode("utf-8"),
            )
            or not hmac.compare_digest(ledger_entry.entry_hash.encode("ascii"), entry_hash.encode("ascii"))
        ):
            raise SchedulerProofVerificationError("Dispatch proof audit_entry_hash/tenant/actor mismatch against ledger.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 10)
            details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ValueError, json.JSONDecodeError) as exc:
            raise SchedulerProofVerificationError(f"Corrupted scheduler audit details_json: {exc}") from exc

        if (
            not isinstance(details, dict)
            or details.get("batch_id") != expected_batch_id
            or details.get("cross_tenant") != doc.get("cross_tenant")
            or details.get("dispatched_count") != doc.get("dispatched_count")
            or details.get("quantum_cost_micros") != doc.get("quantum_cost_micros")
            or details.get("total_dispatched_cost_micros") != doc.get("total_dispatched_cost_micros")
            or details.get("dispatched_tasks") != doc.get("dispatched_tasks")
        ):
            raise SchedulerProofVerificationError("Dispatch proof claims diverge from live audit details_json!")

        with self._lock:
            if int(seq) <= self._evicted_proof_seq_watermark or int(seq) in self._consumed_proof_seqs:
                raise SchedulerProofVerificationError(f"Replay detected for dispatch proof at seq={seq}.")
            if consume_once:
                self._consumed_proof_seqs.add(int(seq))
                if len(self._consumed_proof_seqs) > self.MAX_CONSUMED_PROOFS:
                    lowest = min(self._consumed_proof_seqs)
                    self._consumed_proof_seqs.remove(lowest)
                    self._evicted_proof_seq_watermark = max(self._evicted_proof_seq_watermark, lowest)

        return MappingProxyType(doc)
