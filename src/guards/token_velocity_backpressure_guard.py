"""Phase 21 (North Star 12.0): Zero-Float Hierarchical Token-Velocity & Control-Plane Backpressure Governor.

Defeats sub-minute LLM/API TPM burst cliffs, Prompt-Amplification Context Bombs (`128k` input / `64k`
reasoning output spikes), cascading sub-swarm fan-out storms, Slowloris stalled reservations, input-token
under-reporting refund exploits, and control-plane incident-response starvation:
1. 100% Zero-Float Dual-Rate Hierarchical Calculus (`GLOBAL -> TENANT -> WORKFLOW`):
   - Uses exact integer milli-tokens (`1 token == 1_000 milli_tokens`) and `time.time_ns() // 1_000_000`
     so `refill_milli = elapsed_ms * refill_tokens_per_sec` requires ZERO IEEE-754 floating-point math.
   - Couples burst leaky-bucket capacity with exact millisecond sliding-window token & fan-out quotas
     across Global Upstream, Per-Tenant, and Per-Workflow-Tree tiers simultaneously.
2. Reserved Constitutional Control-Plane Headroom (`VelocityPriorityLane`):
   - Reserves `reserved_control_plane_bps` (`0..5_000` basis points) exclusively for `CRITICAL_CONTROL_PLANE`
     (`velocity:control_plane` scope required!) so `STANDARD_WORKLOAD` and `BACKGROUND_SPECULATIVE` floods
     can NEVER starve emergency containment, DR failover, or break-glass governance traffic.
3. Two-Phase `vtok1` Pre-Reservation, Slowloris Auto-Reaping & Anti-Underreport Settlement:
   - Pre-reserves `worst_case_tokens = estimated_input_tokens + max_output_tokens` across all 3 tiers
     before dispatch, auto-reaps expired `IN_FLIGHT` tickets without refund, blocks cross-subject/token
     settlement hijacking and input under-reporting, refunds only unused output headroom
     `max_output_tokens - actual_output_tokens`, and issues single-use `guards:token-velocity-v1` proofs.
"""

from __future__ import annotations

import base64
from collections import OrderedDict, deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import IntEnum
import hashlib
import hmac
import html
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
from src.security.crypto_agility import (
    CryptoAgileKeyRing,
    CryptoAgilityError,
    KeyLifecycleError,
    KeyState,
    hkdf_extract_and_expand,
)
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import AuthorizationError, PolicyEngine
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


TOKEN_VELOCITY_PROOF_PURPOSE = "guards:token-velocity-v1"

MILLI_PER_TOKEN = 1_000
BPS_DENOMINATOR = 10_000
MAX_RESERVED_CONTROL_PLANE_BPS = 5_000
MAX_TRACKED_TENANTS = 256
MAX_WORKFLOWS_PER_TENANT = 512
MAX_INFLIGHT_PER_TENANT = 512

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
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


class TokenVelocityError(PermissionError):
    """Base fail-closed exception for hierarchical token-velocity & backpressure governance."""


class TokenVelocityBackpressureError(TokenVelocityError):
    """Raised when global, tenant, or workflow burst/window token or fan-out velocity limits are exceeded."""


class ControlPlaneHeadroomProtectedError(TokenVelocityBackpressureError):
    """Raised when non-control-plane workload traffic attempts to dip into reserved emergency headroom."""


class ExpiredVelocityReservationError(TokenVelocityError):
    """Raised when attempting to settle an expired Slowloris velocity reservation."""


class VelocityUnderreportError(TokenVelocityError):
    """Raised when settled actual_input_tokens exceed pre-reserved estimated_input_tokens."""


class VelocitySettlementProofError(TokenVelocityError):
    """Raised when a `guards:token-velocity-v1` settlement proof is forged, mismatched, or replayed."""


class VelocityPriorityLane(IntEnum):
    """Strict admission lanes with reserved emergency control-plane headroom."""

    BACKGROUND_SPECULATIVE = 10
    STANDARD_WORKLOAD = 20
    CRITICAL_CONTROL_PLANE = 30


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _validate_tenant_id(tenant_id: object, label: str = "expected_tenant_id") -> str:
    if not isinstance(tenant_id, str) or not _TENANT_RE.match(tenant_id):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._-]{{1,64}}$.")
    return tenant_id


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _ceil_bps_share(total_units: int, bps: int) -> int:
    """Exact zero-float ceiling `ceil(total_units * bps / 10_000)`."""
    if bps <= 0 or total_units <= 0:
        return 0
    return (total_units * bps + (BPS_DENOMINATOR - 1)) // BPS_DENOMINATOR


def _floor_bps_share(total_units: int, bps: int) -> int:
    """Exact zero-float floor `floor(total_units * bps / 10_000)`."""
    if bps <= 0 or total_units <= 0:
        return 0
    return (total_units * bps) // BPS_DENOMINATOR


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(token: str) -> bytes:
    if not isinstance(token, str) or not token or "=" in token:
        raise TokenVelocityError("Non-canonical or padded base64url segment rejected.")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", token):
        raise TokenVelocityError("Invalid character in base64url segment.")
    rem = len(token) % 4
    if rem == 1:
        raise TokenVelocityError("Impossible base64url segment length.")
    pad = "=" * ((4 - rem) % 4)
    try:
        decoded = base64.urlsafe_b64decode((token + pad).encode("ascii"))
    except Exception as exc:
        raise TokenVelocityError("Malformed base64url encoding.") from exc
    if _b64url_encode(decoded) != token:
        raise TokenVelocityError("Non-canonical base64url trailing bits rejected.")
    return decoded


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise TokenVelocityError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _unquote_and_unescape_fixed_point(text: str, *, max_passes: int = 6) -> str:
    cur = text
    for _ in range(max_passes):
        nxt = html.unescape(urllib.parse.unquote(cur))
        if nxt == cur:
            break
        cur = nxt
    return cur


def _strip_cf_and_nfkc(text: str) -> str:
    cleaned = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return unicodedata.normalize("NFKC", cleaned)


def _decode_possible_b64_blobs(blob: str) -> tuple[list[str], list[bytes]]:
    texts: list[str] = []
    raw_chunks: list[bytes] = []
    for m in _B64_TOKEN_RE.finditer(blob):
        tok = m.group(0).replace("-", "+").replace("_", "/")
        for offset in (0, 1, 2, 3):
            sub = tok[offset:]
            if len(sub) < 8:
                continue
            rem = len(sub) % 4
            if rem == 1:
                sub = sub[:-1]
            elif rem in (2, 3):
                sub = sub + ("=" * (4 - rem))
            try:
                raw = base64.b64decode(sub.encode("ascii"), validate=False)
            except Exception:
                continue
            if not raw:
                continue
            raw_chunks.append(raw)
            txt = raw.decode("utf-8", errors="ignore")
            if txt:
                texts.append(txt)
    return texts, raw_chunks


def _probe_text_for_secrets_and_worms(
    text: str,
    *,
    registered_secrets: tuple[str, ...],
    context_label: str,
) -> None:
    if not text:
        return
    for ch in text:
        if unicodedata.category(ch) in ("Cf", "Cs"):
            raise TokenVelocityError(f"Forbidden Unicode format/surrogate character in {context_label}.")
    unquoted = _unquote_and_unescape_fixed_point(text)
    nfkc_view = _strip_cf_and_nfkc(unquoted)
    compact_view = _WS_RE.sub(" ", nfkc_view)
    no_ws_view = _WS_RE.sub("", nfkc_view)
    hex_collapsed = _NON_HEX_RE.sub("", nfkc_view.lower())
    b64_collapsed = _NON_B64_RE.sub("", unquoted)

    views = [text, unquoted, nfkc_view, compact_view, no_ws_view]
    raw_b64_blobs: list[bytes] = []
    if 12 <= len(hex_collapsed) <= 65_536:
        for nibble_shift in (0, 1):
            sliced = hex_collapsed[nibble_shift:]
            even_len = (len(sliced) // 2) * 2
            if even_len >= 12:
                try:
                    raw_hx = bytes.fromhex(sliced[:even_len])
                    raw_b64_blobs.append(raw_hx)
                    hx_txt = raw_hx.decode("utf-8", errors="ignore")
                    if hx_txt:
                        clean_hx = _strip_cf_and_nfkc(_unquote_and_unescape_fixed_point(hx_txt))
                        views.append(clean_hx)
                        views.append(_WS_RE.sub("", clean_hx))
                except ValueError:
                    pass

    if len(b64_collapsed) >= 8:
        step = 4_096
        win = 8_192
        limit = min(len(b64_collapsed), 131_072)
        for start in range(0, limit, step):
            chunk = b64_collapsed[start : start + win]
            decs, raws = _decode_possible_b64_blobs(chunk)
            raw_b64_blobs.extend(raws)
            for dec in decs:
                views.append(dec)
                clean_dec = _strip_cf_and_nfkc(_unquote_and_unescape_fixed_point(dec))
                views.append(clean_dec)
                views.append(_WS_RE.sub("", clean_dec))

    for idx, v in enumerate(views):
        if idx < 4:
            if _detect_prompt_poisoning(v) or _matches_normalized_injection(v):
                raise TokenVelocityError(f"Prompt-injection worm blocked in {context_label}.")
        elif idx >= 5:
            if len(v) >= 12 and _matches_normalized_injection(v):
                raise TokenVelocityError(f"Encoded prompt-injection worm blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v):
                raise TokenVelocityError(f"High-confidence credential exfiltration blocked in {context_label}.")
        for sec in registered_secrets:
            if sec and (sec in v or _WS_RE.sub("", sec) in v):
                raise TokenVelocityError(f"Registered runtime secret blocked in {context_label}.")

    if raw_b64_blobs and registered_secrets:
        sec_bytes_list = [sec.encode("utf-8") for sec in registered_secrets if sec]
        for raw_blob in raw_b64_blobs:
            for sb in sec_bytes_list:
                if sb in raw_blob:
                    raise TokenVelocityError(f"Encoded runtime secret blocked in {context_label}.")


def _scan_velocity_buckets(
    buckets: Sequence[Sequence[str]],
    *,
    registered_secrets: tuple[str, ...],
    context_label: str,
) -> None:
    for bucket in buckets:
        items = [s for s in bucket if isinstance(s, str) and s]
        if not items:
            continue
        for item in items:
            _probe_text_for_secrets_and_worms(
                item,
                registered_secrets=registered_secrets,
                context_label=context_label,
            )
        if len(items) > 1:
            rev_items = list(reversed(items))
            sort_items = sorted(items)
            for ordering in (items, rev_items, sort_items):
                for sep in (" ", ""):
                    _probe_text_for_secrets_and_worms(
                        sep.join(ordering),
                        registered_secrets=registered_secrets,
                        context_label=context_label,
                    )


@dataclass(frozen=True)
class TenantVelocityQuotaPolicy:
    """Zero-float integer dual-rate burst + sliding-window + workflow + headroom policy."""

    tenant_id: str
    burst_capacity_tokens: int = 16_000
    refill_tokens_per_sec: int = 2_000
    sustained_window_tokens: int = 64_000
    window_ms: int = 60_000
    workflow_burst_capacity_tokens: int = 8_000
    workflow_window_tokens: int = 24_000
    max_fanout_units_per_window: int = 32
    reserved_control_plane_bps: int = 2_000
    max_speculative_share_bps: int = 2_500
    max_reservation_hold_ms: int = 30_000

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id, "tenant_id")
        for label, val, lo, hi in (
            ("burst_capacity_tokens", self.burst_capacity_tokens, 64, 10_000_000),
            ("refill_tokens_per_sec", self.refill_tokens_per_sec, 1, 10_000_000),
            ("sustained_window_tokens", self.sustained_window_tokens, 64, 100_000_000),
            ("window_ms", self.window_ms, 1_000, 3_600_000),
            ("workflow_burst_capacity_tokens", self.workflow_burst_capacity_tokens, 32, 10_000_000),
            ("workflow_window_tokens", self.workflow_window_tokens, 32, 100_000_000),
            ("max_fanout_units_per_window", self.max_fanout_units_per_window, 1, 10_000),
            ("reserved_control_plane_bps", self.reserved_control_plane_bps, 0, MAX_RESERVED_CONTROL_PLANE_BPS),
            ("max_speculative_share_bps", self.max_speculative_share_bps, 100, 8_000),
            ("max_reservation_hold_ms", self.max_reservation_hold_ms, 500, 600_000),
        ):
            if not _is_strict_int(val) or not (lo <= int(val) <= hi):
                raise ValueError(f"{label} must be a strict integer in {lo}..{hi}.")
        if self.burst_capacity_tokens > self.sustained_window_tokens:
            raise ValueError("burst_capacity_tokens cannot exceed sustained_window_tokens.")
        if self.workflow_burst_capacity_tokens > self.burst_capacity_tokens:
            raise ValueError("workflow_burst_capacity_tokens cannot exceed tenant burst_capacity_tokens.")
        if self.workflow_window_tokens > self.sustained_window_tokens:
            raise ValueError("workflow_window_tokens cannot exceed tenant sustained_window_tokens.")
        if self.reserved_control_plane_bps + self.max_speculative_share_bps > BPS_DENOMINATOR:
            raise ValueError("reserved_control_plane_bps + max_speculative_share_bps cannot exceed 10_000 bps.")
        if self.max_reservation_hold_ms > self.window_ms:
            raise ValueError("max_reservation_hold_ms cannot exceed window_ms.")


@dataclass(frozen=True)
class VelocityReservationTicket:
    """HMAC-authenticated two-phase token-velocity pre-reservation (`vtok1`)."""

    reservation_id: str
    tenant_id: str
    workflow_id: str
    actor_subject: str
    token_id: str
    priority_lane: VelocityPriorityLane
    estimated_input_tokens: int
    max_output_tokens: int
    worst_case_reserved_tokens: int
    fanout_units: int
    issued_at_ms: int
    expires_at_ms: int
    signed_ticket: str


@dataclass(frozen=True)
class VelocitySettlementOutcome:
    """Verified two-phase settlement receipt & single-use `guards:token-velocity-v1` proof."""

    reservation_id: str
    tenant_id: str
    workflow_id: str
    priority_lane: VelocityPriorityLane
    actual_input_tokens: int
    actual_output_tokens: int
    effective_charged_tokens: int
    refunded_output_tokens: int
    fanout_units: int
    settled_at_ms: int
    audit_seq: int
    sealed_velocity_proof: str


@dataclass
class _WindowEntry:
    reservation_id: str
    timestamp_ms: int
    tokens: int
    fanout: int
    is_speculative: bool


class _DualRateIntegerPool:
    """Exact zero-float integer milli-token leaky bucket + sliding-window counter."""

    def __init__(
        self,
        *,
        burst_capacity_tokens: int,
        refill_tokens_per_sec: int,
        sustained_window_tokens: int,
        window_ms: int,
        max_fanout_units_per_window: int,
        reserved_control_plane_bps: int,
        max_speculative_share_bps: int,
        now_ms: int,
    ) -> None:
        self.burst_capacity_tokens = burst_capacity_tokens
        self.burst_capacity_milli = burst_capacity_tokens * MILLI_PER_TOKEN
        self.refill_tokens_per_sec = refill_tokens_per_sec
        self.sustained_window_tokens = sustained_window_tokens
        self.window_ms = window_ms
        self.max_fanout_units_per_window = max_fanout_units_per_window
        self.reserved_control_plane_bps = reserved_control_plane_bps
        self.max_speculative_share_bps = max_speculative_share_bps

        self.speculative_burst_capacity_milli = (
            _floor_bps_share(self.burst_capacity_tokens, self.max_speculative_share_bps) * MILLI_PER_TOKEN
        )
        self.available_burst_milli = self.burst_capacity_milli
        self.available_speculative_burst_milli = self.speculative_burst_capacity_milli
        self.last_refill_ms = now_ms
        self.entries: OrderedDict[str, _WindowEntry] = OrderedDict()
        self.window_tokens_used = 0
        self.window_fanout_used = 0
        self.speculative_window_used = 0

    def tighten_limits(
        self,
        *,
        burst_capacity_tokens: int,
        refill_tokens_per_sec: int,
        sustained_window_tokens: int,
        window_ms: int,
        max_fanout_units_per_window: int,
        reserved_control_plane_bps: int,
        max_speculative_share_bps: int,
    ) -> None:
        self.burst_capacity_tokens = burst_capacity_tokens
        self.burst_capacity_milli = burst_capacity_tokens * MILLI_PER_TOKEN
        if self.available_burst_milli > self.burst_capacity_milli:
            self.available_burst_milli = self.burst_capacity_milli
        self.refill_tokens_per_sec = refill_tokens_per_sec
        self.sustained_window_tokens = sustained_window_tokens
        self.window_ms = window_ms
        self.max_fanout_units_per_window = max_fanout_units_per_window
        self.reserved_control_plane_bps = reserved_control_plane_bps
        self.max_speculative_share_bps = max_speculative_share_bps
        self.speculative_burst_capacity_milli = (
            _floor_bps_share(self.burst_capacity_tokens, self.max_speculative_share_bps) * MILLI_PER_TOKEN
        )
        if self.available_speculative_burst_milli > self.speculative_burst_capacity_milli:
            self.available_speculative_burst_milli = self.speculative_burst_capacity_milli

    def advance_to(self, now_ms: int) -> None:
        if now_ms > self.last_refill_ms:
            elapsed_ms = now_ms - self.last_refill_ms
            # 1 token == 1_000 milli_tokens -> 1 ms at `R` tokens/sec adds exactly `R` milli_tokens!
            added_milli = elapsed_ms * self.refill_tokens_per_sec
            self.available_burst_milli = min(self.burst_capacity_milli, self.available_burst_milli + added_milli)
            spec_added_milli = _floor_bps_share(added_milli, self.max_speculative_share_bps)
            self.available_speculative_burst_milli = min(
                self.speculative_burst_capacity_milli,
                self.available_speculative_burst_milli + spec_added_milli,
            )
            self.last_refill_ms = now_ms

        cutoff_ms = now_ms - self.window_ms
        while self.entries:
            first_key = next(iter(self.entries))
            first_ev = self.entries[first_key]
            if first_ev.timestamp_ms <= cutoff_ms:
                self.entries.popitem(last=False)
                self.window_tokens_used -= first_ev.tokens
                self.window_fanout_used -= first_ev.fanout
                if first_ev.is_speculative:
                    self.speculative_window_used -= first_ev.tokens
            else:
                break

    def check_admissible(
        self,
        *,
        pool_label: str,
        tokens: int,
        fanout_units: int,
        priority_lane: VelocityPriorityLane,
        enforce_headroom: bool,
    ) -> None:
        cost_milli = tokens * MILLI_PER_TOKEN
        if self.available_burst_milli < cost_milli:
            raise TokenVelocityBackpressureError(
                f"{pool_label} burst token velocity exceeded: need {tokens} tokens, "
                f"available={self.available_burst_milli // MILLI_PER_TOKEN}."
            )
        if self.window_tokens_used + tokens > self.sustained_window_tokens:
            raise TokenVelocityBackpressureError(
                f"{pool_label} sustained window token quota exceeded: "
                f"{self.window_tokens_used + tokens} > {self.sustained_window_tokens}."
            )
        if self.window_fanout_used + fanout_units > self.max_fanout_units_per_window:
            raise TokenVelocityBackpressureError(
                f"{pool_label} fan-out velocity exceeded: "
                f"{self.window_fanout_used + fanout_units} > {self.max_fanout_units_per_window}."
            )

        if enforce_headroom and priority_lane < VelocityPriorityLane.CRITICAL_CONTROL_PLANE:
            res_burst_milli = _ceil_bps_share(self.burst_capacity_milli, self.reserved_control_plane_bps)
            res_win_tokens = _ceil_bps_share(self.sustained_window_tokens, self.reserved_control_plane_bps)
            if (self.available_burst_milli - cost_milli) < res_burst_milli:
                raise ControlPlaneHeadroomProtectedError(
                    f"{pool_label} reserved emergency control-plane burst headroom protected!"
                )
            remaining_win = self.sustained_window_tokens - (self.window_tokens_used + tokens)
            if remaining_win < res_win_tokens:
                raise ControlPlaneHeadroomProtectedError(
                    f"{pool_label} reserved emergency control-plane window headroom protected!"
                )
            if priority_lane == VelocityPriorityLane.BACKGROUND_SPECULATIVE:
                spec_burst_cap = self.speculative_burst_capacity_milli // MILLI_PER_TOKEN
                if tokens > spec_burst_cap or self.available_speculative_burst_milli < cost_milli:
                    raise TokenVelocityBackpressureError(
                        f"{pool_label} speculative burst share cap ({spec_burst_cap} tokens) exceeded!"
                    )
                spec_cap = _floor_bps_share(self.sustained_window_tokens, self.max_speculative_share_bps)
                if (self.speculative_window_used + tokens) > spec_cap:
                    raise TokenVelocityBackpressureError(
                        f"{pool_label} speculative workload share cap ({spec_cap} tokens) exceeded!"
                    )

    def commit_deduction(
        self,
        *,
        reservation_id: str,
        now_ms: int,
        tokens: int,
        fanout_units: int,
        priority_lane: VelocityPriorityLane,
    ) -> None:
        cost_milli = tokens * MILLI_PER_TOKEN
        self.available_burst_milli -= cost_milli
        is_spec = priority_lane == VelocityPriorityLane.BACKGROUND_SPECULATIVE
        if is_spec:
            self.available_speculative_burst_milli = max(0, self.available_speculative_burst_milli - cost_milli)
        self.entries[reservation_id] = _WindowEntry(
            reservation_id=reservation_id,
            timestamp_ms=now_ms,
            tokens=tokens,
            fanout=fanout_units,
            is_speculative=is_spec,
        )
        self.window_tokens_used += tokens
        self.window_fanout_used += fanout_units
        if is_spec:
            self.speculative_window_used += tokens

    def credit_output_refund(self, *, reservation_id: str, refund_tokens: int) -> None:
        if refund_tokens <= 0:
            return
        refund_milli = refund_tokens * MILLI_PER_TOKEN
        self.available_burst_milli = min(
            self.burst_capacity_milli,
            self.available_burst_milli + refund_milli,
        )
        ev = self.entries.get(reservation_id)
        if ev is not None:
            if ev.is_speculative:
                self.available_speculative_burst_milli = min(
                    self.speculative_burst_capacity_milli,
                    self.available_speculative_burst_milli + refund_milli,
                )
            actual_credit = min(ev.tokens, refund_tokens)
            ev.tokens -= actual_credit
            self.window_tokens_used -= actual_credit
            if ev.is_speculative:
                self.speculative_window_used -= actual_credit

    def force_charge_overage(
        self,
        *,
        reservation_id: str,
        extra_tokens: int,
        now_ms: int,
        is_speculative: bool,
        preserve_control_plane_headroom: bool,
    ) -> None:
        if extra_tokens <= 0:
            return
        floor_burst_milli = (
            _ceil_bps_share(self.burst_capacity_milli, self.reserved_control_plane_bps)
            if preserve_control_plane_headroom
            else 0
        )
        target_burst = self.available_burst_milli - (extra_tokens * MILLI_PER_TOKEN)
        if preserve_control_plane_headroom:
            # Never allow an unprivileged workload's overage penalty to erode emergency control-plane headroom!
            effective_floor = min(self.available_burst_milli, floor_burst_milli)
            self.available_burst_milli = max(effective_floor, target_burst)
        else:
            self.available_burst_milli = max(0, target_burst)

        if is_speculative:
            self.available_speculative_burst_milli = max(
                0,
                self.available_speculative_burst_milli - (extra_tokens * MILLI_PER_TOKEN),
            )

        if preserve_control_plane_headroom:
            res_win_tokens = _ceil_bps_share(self.sustained_window_tokens, self.reserved_control_plane_bps)
            max_non_cp_window = max(self.window_tokens_used, self.sustained_window_tokens - res_win_tokens)
            charged_win = min(extra_tokens, max(0, max_non_cp_window - self.window_tokens_used))
        else:
            charged_win = extra_tokens

        if charged_win > 0:
            ev = self.entries.get(reservation_id)
            if ev is not None:
                ev.tokens += charged_win
            else:
                overage_key = f"{reservation_id}:overage"
                existing_ov = self.entries.get(overage_key)
                if existing_ov is not None:
                    existing_ov.tokens += charged_win
                else:
                    self.entries[overage_key] = _WindowEntry(
                        reservation_id=overage_key,
                        timestamp_ms=now_ms,
                        tokens=charged_win,
                        fanout=0,
                        is_speculative=is_speculative,
                    )
            self.window_tokens_used += charged_win
            if is_speculative:
                self.speculative_window_used += charged_win


@dataclass
class _InFlightVelocityLease:
    reservation_id: str
    tenant_id: str
    workflow_id: str
    actor_subject: str
    token_id: str
    priority_lane: VelocityPriorityLane
    estimated_input_tokens: int
    max_output_tokens: int
    worst_case_tokens: int
    fanout_units: int
    issued_at_ms: int
    expires_at_ms: int


class ZeroFloatTokenVelocityGovernor:
    """Enforces 100% zero-float hierarchical token-velocity & control-plane headroom governance."""

    OP_COST_MICROS = 25

    def __init__(
        self,
        *,
        velocity_ticket_secret: bytes | None = None,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator | None = None,
        global_burst_capacity_tokens: int = 64_000,
        global_refill_tokens_per_sec: int = 8_000,
        global_sustained_window_tokens: int = 256_000,
        global_window_ms: int = 60_000,
        global_max_fanout_per_window: int = 128,
        global_reserved_control_plane_bps: int = 2_000,
        global_max_speculative_share_bps: int = 2_500,
        clock: Callable[[], int | float] | None = None,
    ) -> None:
        if velocity_ticket_secret is not None and (
            not isinstance(velocity_ticket_secret, (bytes, bytearray)) or len(velocity_ticket_secret) < 32
        ):
            raise ValueError("velocity_ticket_secret must be >= 32 random bytes when specified.")
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine.")
        if not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield.")
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if containment is not None and not isinstance(containment, SelfHealingCoordinator):
            raise TypeError("containment must be a SelfHealingCoordinator or None.")
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None.")

        for label, val, lo, hi in (
            ("global_burst_capacity_tokens", global_burst_capacity_tokens, 128, 100_000_000),
            ("global_refill_tokens_per_sec", global_refill_tokens_per_sec, 1, 100_000_000),
            ("global_sustained_window_tokens", global_sustained_window_tokens, 128, 1_000_000_000),
            ("global_window_ms", global_window_ms, 1_000, 3_600_000),
            ("global_max_fanout_per_window", global_max_fanout_per_window, 1, 100_000),
            ("global_reserved_control_plane_bps", global_reserved_control_plane_bps, 0, MAX_RESERVED_CONTROL_PLANE_BPS),
            ("global_max_speculative_share_bps", global_max_speculative_share_bps, 100, 8_000),
        ):
            if not _is_strict_int(val) or not (lo <= int(val) <= hi):
                raise ValueError(f"{label} must be a strict integer in {lo}..{hi}.")
        if global_burst_capacity_tokens > global_sustained_window_tokens:
            raise ValueError("global_burst_capacity_tokens cannot exceed global_sustained_window_tokens.")
        if global_reserved_control_plane_bps + global_max_speculative_share_bps > BPS_DENOMINATOR:
            raise ValueError("global_reserved_control_plane_bps + global_max_speculative_share_bps > 10_000.")

        self._ticket_secret = (
            secrets.token_bytes(64) if velocity_ticket_secret is None else bytes(velocity_ticket_secret)
        )
        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._clock = clock

        self._lock = threading.Lock()
        self._last_ms = 0
        init_ms = self._monotonic_now_ms_locked()
        self._global_pool = _DualRateIntegerPool(
            burst_capacity_tokens=global_burst_capacity_tokens,
            refill_tokens_per_sec=global_refill_tokens_per_sec,
            sustained_window_tokens=global_sustained_window_tokens,
            window_ms=global_window_ms,
            max_fanout_units_per_window=global_max_fanout_per_window,
            reserved_control_plane_bps=global_reserved_control_plane_bps,
            max_speculative_share_bps=global_max_speculative_share_bps,
            now_ms=init_ms,
        )
        self._registered_secrets: set[str] = set()
        self._tenant_policies: dict[str, TenantVelocityQuotaPolicy] = {}
        self._tenant_pools: dict[str, _DualRateIntegerPool] = {}
        self._workflow_pools: dict[str, OrderedDict[str, _DualRateIntegerPool]] = {}
        self._inflight: dict[str, dict[str, _InFlightVelocityLease]] = {}
        self._consumed_proof_seqs: dict[int, int] = {}
        self._evicted_proof_seq_watermark = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        if not isinstance(secret_value, str) or len(secret_value.strip()) < 6 or "\x00" in secret_value:
            raise ValueError("Registered sensitive secret must be a non-empty string >= 6 chars.")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def _ensure_active_key(self) -> None:
        active_kid = self._keyring.active_kid
        if active_kid is None or self._keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("ZeroFloatTokenVelocityGovernor requires an ACTIVE key in CryptoAgileKeyRing.")

    def _monotonic_now_ms_locked(self) -> int:
        if self._clock is None or self._clock is time.time:
            now_ms = time.time_ns() // 1_000_000
        else:
            raw = self._clock()
            if isinstance(raw, bool):
                raise TokenVelocityError("Clock returned boolean instead of timestamp.")
            if _is_strict_int(raw):
                if int(raw) < 0:
                    raise TokenVelocityError("Clock returned negative integer timestamp.")
                # Support both integer seconds (orchestrator shared clock) and integer milliseconds (>= 10^11).
                now_ms = int(raw) if int(raw) >= 100_000_000_000 else int(raw) * 1_000
            elif isinstance(raw, float) and math.isfinite(raw) and raw >= 0:
                now_ms = int(raw * 1_000)
            else:
                raise TokenVelocityError("Clock returned invalid timestamp.")
        if now_ms < self._last_ms:
            now_ms = self._last_ms
        else:
            self._last_ms = now_ms
        return now_ms

    def _record_anomaly(self, tenant_id: str, reason: str) -> None:
        if self._containment is not None:
            self._containment.record_tenant_anomaly(tenant_id=tenant_id, reason=reason)

    def _derive_ticket_key(self, tenant_id: str) -> bytes:
        salt = hashlib.sha512(f"vsk-vtok1-salt-v1|{tenant_id}".encode("utf-8")).digest()
        return hkdf_extract_and_expand(
            ikm=self._ticket_secret,
            salt=salt,
            info=f"vsk-vtok1-mac-v1|{tenant_id}".encode("utf-8"),
            length=64,
            hash_name="sha512",
        )

    def _reap_expired_inflight_locked(self, now_ms: int) -> list[tuple[str, str]]:
        reaped: list[tuple[str, str]] = []
        for t_id, lease_map in list(self._inflight.items()):
            for res_id, lease in list(lease_map.items()):
                if now_ms >= lease.expires_at_ms:
                    lease_map.pop(res_id, None)
                    reaped.append((t_id, res_id))
        return reaped

    def configure_tenant_velocity_policy(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy: TenantVelocityQuotaPolicy,
    ) -> TenantVelocityQuotaPolicy:
        """Configure or monotonically tighten per-tenant token-velocity quotas (`velocity:admin`)."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(policy, TenantVelocityQuotaPolicy):
            raise TypeError("policy must be a TenantVelocityQuotaPolicy.")
        if policy.tenant_id != expected_tenant_id:
            raise TokenVelocityError("policy.tenant_id must match expected_tenant_id.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="velocity:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_velocity_buckets(
                ([claims.subject, policy.tenant_id],),
                registered_secrets=secrets_snap,
                context_label="tenant velocity policy configuration",
            )
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                existing = self._tenant_policies.get(claims.tenant_id)
                if existing is not None:
                    if (
                        policy.burst_capacity_tokens > existing.burst_capacity_tokens
                        or policy.refill_tokens_per_sec > existing.refill_tokens_per_sec
                        or policy.sustained_window_tokens > existing.sustained_window_tokens
                        or policy.window_ms < existing.window_ms
                        or policy.workflow_burst_capacity_tokens > existing.workflow_burst_capacity_tokens
                        or policy.workflow_window_tokens > existing.workflow_window_tokens
                        or policy.max_fanout_units_per_window > existing.max_fanout_units_per_window
                        or policy.reserved_control_plane_bps < existing.reserved_control_plane_bps
                        or policy.max_speculative_share_bps > existing.max_speculative_share_bps
                        or policy.max_reservation_hold_ms > existing.max_reservation_hold_ms
                    ):
                        raise TokenVelocityError(
                            "Monotonic velocity policy ratchet forbids widening quotas or lowering control-plane headroom."
                        )
                    self._tenant_policies[claims.tenant_id] = policy
                    t_pool = self._tenant_pools[claims.tenant_id]
                    t_pool.tighten_limits(
                        burst_capacity_tokens=policy.burst_capacity_tokens,
                        refill_tokens_per_sec=policy.refill_tokens_per_sec,
                        sustained_window_tokens=policy.sustained_window_tokens,
                        window_ms=policy.window_ms,
                        max_fanout_units_per_window=policy.max_fanout_units_per_window,
                        reserved_control_plane_bps=policy.reserved_control_plane_bps,
                        max_speculative_share_bps=policy.max_speculative_share_bps,
                    )
                    for wf_pool in self._workflow_pools.get(claims.tenant_id, {}).values():
                        wf_pool.tighten_limits(
                            burst_capacity_tokens=policy.workflow_burst_capacity_tokens,
                            refill_tokens_per_sec=policy.refill_tokens_per_sec,
                            sustained_window_tokens=policy.workflow_window_tokens,
                            window_ms=policy.window_ms,
                            max_fanout_units_per_window=policy.max_fanout_units_per_window,
                            reserved_control_plane_bps=0,
                            max_speculative_share_bps=BPS_DENOMINATOR,
                        )
                else:
                    if len(self._tenant_policies) >= MAX_TRACKED_TENANTS:
                        raise TokenVelocityError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                    self._tenant_policies[claims.tenant_id] = policy
                    self._tenant_pools[claims.tenant_id] = _DualRateIntegerPool(
                        burst_capacity_tokens=policy.burst_capacity_tokens,
                        refill_tokens_per_sec=policy.refill_tokens_per_sec,
                        sustained_window_tokens=policy.sustained_window_tokens,
                        window_ms=policy.window_ms,
                        max_fanout_units_per_window=policy.max_fanout_units_per_window,
                        reserved_control_plane_bps=policy.reserved_control_plane_bps,
                        max_speculative_share_bps=policy.max_speculative_share_bps,
                        now_ms=now_ms,
                    )
                    self._workflow_pools[claims.tenant_id] = OrderedDict()

                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="TENANT_VELOCITY_POLICY_CONFIGURED",
                    details={
                        "burst_capacity_tokens": policy.burst_capacity_tokens,
                        "max_fanout_units_per_window": policy.max_fanout_units_per_window,
                        "refill_tokens_per_sec": policy.refill_tokens_per_sec,
                        "reserved_control_plane_bps": policy.reserved_control_plane_bps,
                        "sustained_window_tokens": policy.sustained_window_tokens,
                        "window_ms": policy.window_ms,
                        "workflow_burst_capacity_tokens": policy.workflow_burst_capacity_tokens,
                        "workflow_window_tokens": policy.workflow_window_tokens,
                    },
                )
            settle(self.OP_COST_MICROS)
            return policy

    def reserve_token_velocity(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        workflow_id: str,
        estimated_input_tokens: int,
        max_output_tokens: int,
        fanout_units: int = 1,
        priority_lane: VelocityPriorityLane = VelocityPriorityLane.STANDARD_WORKLOAD,
    ) -> VelocityReservationTicket:
        """Atomically pre-reserve worst-case tokens across Global, Tenant, and Workflow pools (`velocity:reserve`)."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(workflow_id, "workflow_id")
        if not isinstance(priority_lane, VelocityPriorityLane):
            raise TypeError("priority_lane must be a VelocityPriorityLane.")
        if not _is_strict_int(estimated_input_tokens) or estimated_input_tokens <= 0:
            raise ValueError("estimated_input_tokens must be a positive strict integer.")
        if not _is_strict_int(max_output_tokens) or max_output_tokens <= 0:
            raise ValueError("max_output_tokens must be a positive strict integer.")
        if not _is_strict_int(fanout_units) or not (1 <= fanout_units <= 1_000):
            raise ValueError("fanout_units must be a strict integer in 1..1_000.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="velocity:reserve",
        )
        if priority_lane == VelocityPriorityLane.CRITICAL_CONTROL_PLANE and "velocity:control_plane" not in claims.scopes:
            raise AuthorizationError(
                "CRITICAL_CONTROL_PLANE priority lane requires explicit 'velocity:control_plane' token scope."
            )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_velocity_buckets(
                ([claims.subject, workflow_id],),
                registered_secrets=secrets_snap,
                context_label="token velocity reservation",
            )
            worst_case = int(estimated_input_tokens) + int(max_output_tokens)
            reaped_items: list[tuple[str, str]] = []

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                reaped_items = self._reap_expired_inflight_locked(now_ms)

                pol = self._tenant_policies.get(claims.tenant_id)
                t_pool = self._tenant_pools.get(claims.tenant_id)
                if pol is None or t_pool is None:
                    raise TokenVelocityError(
                        f"No TenantVelocityQuotaPolicy configured for tenant '{claims.tenant_id}'."
                    )

                inflight_map = self._inflight.setdefault(claims.tenant_id, {})
                if len(inflight_map) >= MAX_INFLIGHT_PER_TENANT:
                    raise TokenVelocityBackpressureError(
                        f"Per-tenant in-flight velocity reservation limit ({MAX_INFLIGHT_PER_TENANT}) reached."
                    )

                wf_pool: _DualRateIntegerPool | None = None
                if priority_lane < VelocityPriorityLane.CRITICAL_CONTROL_PLANE:
                    wf_map = self._workflow_pools.setdefault(claims.tenant_id, OrderedDict())
                    wf_pool = wf_map.get(workflow_id)
                    if wf_pool is None:
                        # Reclaim idle empty workflow pools before enforcing MAX_WORKFLOWS_PER_TENANT
                        for wf_k, wf_p in list(wf_map.items()):
                            wf_p.advance_to(now_ms)
                            if wf_p.window_tokens_used == 0 and wf_p.available_burst_milli == wf_p.burst_capacity_milli:
                                has_active = any(l_obj.workflow_id == wf_k for l_obj in inflight_map.values())
                                if not has_active:
                                    wf_map.pop(wf_k, None)
                        if len(wf_map) >= MAX_WORKFLOWS_PER_TENANT:
                            raise TokenVelocityBackpressureError(
                                f"Per-tenant active workflow pool quota ({MAX_WORKFLOWS_PER_TENANT}) reached."
                            )
                        wf_pool = _DualRateIntegerPool(
                            burst_capacity_tokens=pol.workflow_burst_capacity_tokens,
                            refill_tokens_per_sec=pol.refill_tokens_per_sec,
                            sustained_window_tokens=pol.workflow_window_tokens,
                            window_ms=pol.window_ms,
                            max_fanout_units_per_window=pol.max_fanout_units_per_window,
                            reserved_control_plane_bps=0,
                            max_speculative_share_bps=BPS_DENOMINATOR,
                            now_ms=now_ms,
                        )
                        wf_map[workflow_id] = wf_pool

                self._global_pool.advance_to(now_ms)
                t_pool.advance_to(now_ms)
                if wf_pool is not None:
                    wf_pool.advance_to(now_ms)

                # Phase A: Check ALL 3 hierarchy tiers before mutating ANY pool!
                self._global_pool.check_admissible(
                    pool_label="global",
                    tokens=worst_case,
                    fanout_units=fanout_units,
                    priority_lane=priority_lane,
                    enforce_headroom=True,
                )
                t_pool.check_admissible(
                    pool_label=f"tenant:{claims.tenant_id}",
                    tokens=worst_case,
                    fanout_units=fanout_units,
                    priority_lane=priority_lane,
                    enforce_headroom=True,
                )
                if wf_pool is not None:
                    wf_pool.check_admissible(
                        pool_label=f"workflow:{workflow_id}",
                        tokens=worst_case,
                        fanout_units=fanout_units,
                        priority_lane=priority_lane,
                        enforce_headroom=False,
                    )

                # Phase B: Atomically commit pre-reservation across Global, Tenant, and Workflow pools!
                res_id = f"vres-{secrets.token_hex(12)}"
                exp_ms = now_ms + pol.max_reservation_hold_ms
                self._global_pool.commit_deduction(
                    reservation_id=res_id,
                    now_ms=now_ms,
                    tokens=worst_case,
                    fanout_units=fanout_units,
                    priority_lane=priority_lane,
                )
                t_pool.commit_deduction(
                    reservation_id=res_id,
                    now_ms=now_ms,
                    tokens=worst_case,
                    fanout_units=fanout_units,
                    priority_lane=priority_lane,
                )
                if wf_pool is not None:
                    wf_pool.commit_deduction(
                        reservation_id=res_id,
                        now_ms=now_ms,
                        tokens=worst_case,
                        fanout_units=fanout_units,
                        priority_lane=priority_lane,
                    )

                inflight_map[res_id] = _InFlightVelocityLease(
                    reservation_id=res_id,
                    tenant_id=claims.tenant_id,
                    workflow_id=workflow_id,
                    actor_subject=claims.subject,
                    token_id=claims.token_id,
                    priority_lane=priority_lane,
                    estimated_input_tokens=int(estimated_input_tokens),
                    max_output_tokens=int(max_output_tokens),
                    worst_case_tokens=worst_case,
                    fanout_units=int(fanout_units),
                    issued_at_ms=now_ms,
                    expires_at_ms=exp_ms,
                )

                ticket_doc = {
                    "actor_subject": claims.subject,
                    "estimated_input_tokens": int(estimated_input_tokens),
                    "expires_at_ms": exp_ms,
                    "fanout_units": int(fanout_units),
                    "issued_at_ms": now_ms,
                    "max_output_tokens": int(max_output_tokens),
                    "priority_lane": int(priority_lane),
                    "reservation_id": res_id,
                    "tenant_id": claims.tenant_id,
                    "token_id": claims.token_id,
                    "v": "vtok1",
                    "workflow_id": workflow_id,
                    "worst_case_tokens": worst_case,
                }
                payload_b = json.dumps(ticket_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
                    "utf-8"
                )
                t_key = self._derive_ticket_key(claims.tenant_id)
                mac = hmac.new(t_key, b"vsk-vtok1-mac|" + payload_b, hashlib.sha512).digest()
                signed_ticket = f"vtok1.{_b64url_encode(payload_b)}.{_b64url_encode(mac)}"

            for r_tid, r_id in reaped_items:
                self._record_anomaly(r_tid, f"velocity_reservation_expired_slowloris:{r_id}")
            settle(self.OP_COST_MICROS)
            return VelocityReservationTicket(
                reservation_id=res_id,
                tenant_id=claims.tenant_id,
                workflow_id=workflow_id,
                actor_subject=claims.subject,
                token_id=claims.token_id,
                priority_lane=priority_lane,
                estimated_input_tokens=int(estimated_input_tokens),
                max_output_tokens=int(max_output_tokens),
                worst_case_reserved_tokens=worst_case,
                fanout_units=int(fanout_units),
                issued_at_ms=now_ms,
                expires_at_ms=exp_ms,
                signed_ticket=signed_ticket,
            )

    def settle_token_velocity(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        signed_ticket: str,
        actual_input_tokens: int,
        actual_output_tokens: int,
    ) -> VelocitySettlementOutcome:
        """Verify `vtok1`, block Slowloris/hijack/under-reporting, refund unused output & mint single-use proof."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(signed_ticket, str) or len(signed_ticket) > 8_192:
            raise TokenVelocityError("signed_ticket must be a non-empty bounded vtok1 string.")
        if not _is_strict_int(actual_input_tokens) or actual_input_tokens <= 0:
            raise ValueError("actual_input_tokens must be a positive strict integer.")
        if not _is_strict_int(actual_output_tokens) or actual_output_tokens < 0:
            raise ValueError("actual_output_tokens must be a non-negative strict integer.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="velocity:settle",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            parts = signed_ticket.split(".")
            if len(parts) != 3 or parts[0] != "vtok1":
                raise TokenVelocityError("Expected 3-segment 'vtok1.<payload>.<mac>' reservation ticket.")
            payload_b = _b64url_decode(parts[1])
            mac_b = _b64url_decode(parts[2])
            if len(mac_b) != 64:
                raise TokenVelocityError("Invalid vtok1 HMAC-SHA512 length.")

            t_key = self._derive_ticket_key(claims.tenant_id)
            expected_mac = hmac.new(t_key, b"vsk-vtok1-mac|" + payload_b, hashlib.sha512).digest()
            if not hmac.compare_digest(mac_b, expected_mac):
                self._record_anomaly(claims.tenant_id, "forged_vtok1_velocity_ticket")
                raise TokenVelocityError("Forged or cross-tenant vtok1 reservation ticket HMAC!")

            try:
                payload_s = payload_b.decode("utf-8")
                _precheck_json_nesting_depth(payload_s, 8)
                t_doc = json.loads(payload_s, object_pairs_hook=_reject_duplicate_json_keys)
            except (FirewallBlockedError, UnicodeDecodeError, ValueError) as exc:
                raise TokenVelocityError(f"Malformed vtok1 ticket JSON: {exc}") from exc
            if not isinstance(t_doc, dict) or t_doc.get("tenant_id") != claims.tenant_id:
                raise TokenVelocityError("vtok1 ticket tenant_id mismatch.")

            res_id = str(t_doc.get("reservation_id", ""))
            if t_doc.get("actor_subject") != claims.subject or t_doc.get("token_id") != claims.token_id:
                self._record_anomaly(claims.tenant_id, f"cross_subject_vtok1_settle_blocked:{res_id}")
                raise TokenVelocityError("Cross-subject or cross-token velocity ticket settlement blocked!")
            if (
                t_doc.get("priority_lane") == int(VelocityPriorityLane.CRITICAL_CONTROL_PLANE)
                and "velocity:control_plane" not in claims.scopes
            ):
                raise AuthorizationError(
                    "Settling CRITICAL_CONTROL_PLANE velocity ticket requires 'velocity:control_plane' scope."
                )

            reaped_items: list[tuple[str, str]] = []
            underreport_err: str | None = None
            output_cap_err: str | None = None

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                # Reap expired Slowloris tickets BEFORE popping `res_id`!
                reaped_items = self._reap_expired_inflight_locked(now_ms)
                reaped_ids_for_tenant = {rid for r_tid, rid in reaped_items if r_tid == claims.tenant_id}
                if res_id in reaped_ids_for_tenant:
                    expired_strike = True
                    lease = None
                else:
                    expired_strike = False
                    lease = self._inflight.get(claims.tenant_id, {}).pop(res_id, None)

            for r_tid, r_id in reaped_items:
                self._record_anomaly(r_tid, f"velocity_reservation_expired_slowloris:{r_id}")
            if expired_strike:
                raise ExpiredVelocityReservationError(
                    f"Velocity reservation '{res_id}' expired before settlement; Slowloris strike recorded & refund forfeited!"
                )
            if lease is None:
                raise TokenVelocityError(f"Velocity reservation '{res_id}' is unknown or already settled.")
            if lease.priority_lane == VelocityPriorityLane.CRITICAL_CONTROL_PLANE and "velocity:control_plane" not in claims.scopes:
                raise AuthorizationError(
                    "Settling CRITICAL_CONTROL_PLANE velocity ticket requires 'velocity:control_plane' scope."
                )

            with self._lock:
                now_ms2 = self._monotonic_now_ms_locked()
                t_pool = self._tenant_pools.get(claims.tenant_id)
                wf_pool = self._workflow_pools.get(claims.tenant_id, {}).get(lease.workflow_id)
                self._global_pool.advance_to(now_ms2)
                if t_pool is not None:
                    t_pool.advance_to(now_ms2)
                if wf_pool is not None:
                    wf_pool.advance_to(now_ms2)

                is_underreported = int(actual_input_tokens) > lease.estimated_input_tokens
                is_output_breach = int(actual_output_tokens) > lease.max_output_tokens
                if is_underreported or is_output_breach:
                    # Forfeit ALL output refund AND charge net excess > worst_case while preserving CP headroom & other tenants!
                    total_actual = int(actual_input_tokens) + int(actual_output_tokens)
                    extra_over_worst = max(0, total_actual - lease.worst_case_tokens)
                    is_spec = lease.priority_lane == VelocityPriorityLane.BACKGROUND_SPECULATIVE
                    preserve_cp = lease.priority_lane < VelocityPriorityLane.CRITICAL_CONTROL_PLANE
                    if extra_over_worst > 0:
                        if preserve_cp and t_pool is not None:
                            t_res_burst = _ceil_bps_share(t_pool.burst_capacity_milli, t_pool.reserved_control_plane_bps)
                            t_rem_burst = max(0, (t_pool.available_burst_milli - t_res_burst) // MILLI_PER_TOKEN)
                            t_res_win = _ceil_bps_share(t_pool.sustained_window_tokens, t_pool.reserved_control_plane_bps)
                            t_rem_win = max(0, (t_pool.sustained_window_tokens - t_res_win) - t_pool.window_tokens_used)
                            global_extra = min(extra_over_worst, max(t_rem_burst, t_rem_win))
                        else:
                            global_extra = extra_over_worst

                        if global_extra > 0:
                            self._global_pool.force_charge_overage(
                                reservation_id=res_id,
                                extra_tokens=global_extra,
                                now_ms=now_ms2,
                                is_speculative=is_spec,
                                preserve_control_plane_headroom=preserve_cp,
                            )
                        if t_pool is not None:
                            t_pool.force_charge_overage(
                                reservation_id=res_id,
                                extra_tokens=extra_over_worst,
                                now_ms=now_ms2,
                                is_speculative=is_spec,
                                preserve_control_plane_headroom=preserve_cp,
                            )
                        if wf_pool is not None and preserve_cp:
                            wf_pool.force_charge_overage(
                                reservation_id=res_id,
                                extra_tokens=extra_over_worst,
                                now_ms=now_ms2,
                                is_speculative=is_spec,
                                preserve_control_plane_headroom=False,
                            )
                    if is_underreported:
                        underreport_err = (
                            f"Input token under-reporting blocked on '{res_id}': actual_input_tokens={actual_input_tokens} "
                            f"> estimated_input_tokens={lease.estimated_input_tokens}!"
                        )
                    else:
                        output_cap_err = (
                            f"actual_output_tokens ({actual_output_tokens}) exceeds reserved max_output_tokens "
                            f"({lease.max_output_tokens}); full worst-case charge forfeited!"
                        )
                else:
                    refund_output = lease.max_output_tokens - int(actual_output_tokens)
                    effective_charged = lease.estimated_input_tokens + int(actual_output_tokens)
                    if refund_output > 0:
                        self._global_pool.credit_output_refund(reservation_id=res_id, refund_tokens=refund_output)
                        if t_pool is not None:
                            t_pool.credit_output_refund(reservation_id=res_id, refund_tokens=refund_output)
                        if wf_pool is not None and lease.priority_lane < VelocityPriorityLane.CRITICAL_CONTROL_PLANE:
                            wf_pool.credit_output_refund(reservation_id=res_id, refund_tokens=refund_output)

                    proof_nonce = secrets.token_hex(16)
                    entry = self._audit.append(
                        tenant_id=claims.tenant_id,
                        actor=claims.subject,
                        action="TOKEN_VELOCITY_SETTLED",
                        details={
                            "actual_input_tokens": int(actual_input_tokens),
                            "actual_output_tokens": int(actual_output_tokens),
                            "effective_charged_tokens": effective_charged,
                            "fanout_units": lease.fanout_units,
                            "priority_lane": int(lease.priority_lane),
                            "proof_nonce": proof_nonce,
                            "refunded_output_tokens": refund_output,
                            "reservation_id": res_id,
                            "settled_at_ms": now_ms2,
                            "workflow_id": lease.workflow_id,
                        },
                    )
                    proof_doc = {
                        "actor_subject": claims.subject,
                        "actual_input_tokens": int(actual_input_tokens),
                        "actual_output_tokens": int(actual_output_tokens),
                        "audit_entry_hash": entry.entry_hash,
                        "audit_seq": entry.seq,
                        "effective_charged_tokens": effective_charged,
                        "fanout_units": lease.fanout_units,
                        "priority_lane": int(lease.priority_lane),
                        "proof_nonce": proof_nonce,
                        "refunded_output_tokens": refund_output,
                        "reservation_id": res_id,
                        "settled_at_ms": now_ms2,
                        "tenant_id": claims.tenant_id,
                        "workflow_id": lease.workflow_id,
                    }
                    sealed_proof = self._keyring.seal(
                        purpose=TOKEN_VELOCITY_PROOF_PURPOSE,
                        payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
                            "utf-8"
                        ),
                    )

            if underreport_err is not None:
                self._record_anomaly(claims.tenant_id, f"velocity_input_underreport:{res_id}")
                raise VelocityUnderreportError(underreport_err)
            if output_cap_err is not None:
                self._record_anomaly(claims.tenant_id, f"velocity_output_cap_breach:{res_id}")
                raise TokenVelocityError(output_cap_err)

            settle(self.OP_COST_MICROS)
            return VelocitySettlementOutcome(
                reservation_id=res_id,
                tenant_id=claims.tenant_id,
                workflow_id=lease.workflow_id,
                priority_lane=lease.priority_lane,
                actual_input_tokens=int(actual_input_tokens),
                actual_output_tokens=int(actual_output_tokens),
                effective_charged_tokens=effective_charged,
                refunded_output_tokens=refund_output,
                fanout_units=lease.fanout_units,
                settled_at_ms=now_ms2,
                audit_seq=entry.seq,
                sealed_velocity_proof=sealed_proof,
            )

    def verify_velocity_settlement_proof(
        self,
        *,
        sealed_velocity_proof: str,
        expected_tenant_id: str,
        expected_workflow_id: str | None = None,
        expected_reservation_id: str | None = None,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `guards:token-velocity-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        if expected_workflow_id is not None:
            _validate_id(expected_workflow_id, "expected_workflow_id")
        if expected_reservation_id is not None:
            _validate_id(expected_reservation_id, "expected_reservation_id")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if not isinstance(sealed_velocity_proof, str) or not sealed_velocity_proof or len(sealed_velocity_proof) > 16_384:
            raise VelocitySettlementProofError("sealed_velocity_proof must be a non-empty bounded string.")

        self._ensure_active_key()
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_velocity_proof,
                expected_purpose=TOKEN_VELOCITY_PROOF_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 16)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, TokenVelocityError, UnicodeDecodeError, ValueError) as exc:
            raise VelocitySettlementProofError(f"Invalid or forged velocity settlement proof: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("tenant_id") != expected_tenant_id:
            raise VelocitySettlementProofError("Velocity settlement proof tenant_id mismatch.")
        if expected_workflow_id is not None and doc.get("workflow_id") != expected_workflow_id:
            raise VelocitySettlementProofError("Velocity settlement proof workflow_id mismatch.")
        if expected_reservation_id is not None and doc.get("reservation_id") != expected_reservation_id:
            raise VelocitySettlementProofError("Velocity settlement proof reservation_id mismatch.")

        audit_seq = doc.get("audit_seq")
        audit_hash = doc.get("audit_entry_hash")
        proof_nonce = doc.get("proof_nonce")
        if (
            not _is_strict_int(audit_seq)
            or int(audit_seq) <= 0
            or not _is_hex64(audit_hash)
            or not isinstance(proof_nonce, str)
            or len(proof_nonce) < 16
        ):
            raise VelocitySettlementProofError("Velocity settlement proof missing required anchor fields.")

        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise VelocitySettlementProofError(
                f"Audit ledger tamper detected during velocity proof check: {exc}"
            ) from exc
        idx = int(audit_seq) - 1
        if idx < 0 or idx >= len(entries):
            raise VelocitySettlementProofError("Velocity settlement proof audit_seq not present in ledger.")
        ledger_entry = entries[idx]
        if (
            ledger_entry.seq != int(audit_seq)
            or not hmac.compare_digest(ledger_entry.entry_hash, str(audit_hash))
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.actor != doc.get("actor_subject")
            or ledger_entry.action != "TOKEN_VELOCITY_SETTLED"
        ):
            raise VelocitySettlementProofError("Velocity settlement proof does not match ledger entry header.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, TokenVelocityError, ValueError) as exc:
            raise VelocitySettlementProofError(f"Invalid anchored ledger details on velocity proof: {exc}") from exc

        if (
            ledger_details.get("proof_nonce") != proof_nonce
            or ledger_details.get("reservation_id") != doc.get("reservation_id")
            or ledger_details.get("workflow_id") != doc.get("workflow_id")
            or ledger_details.get("priority_lane") != doc.get("priority_lane")
            or ledger_details.get("actual_input_tokens") != doc.get("actual_input_tokens")
            or ledger_details.get("actual_output_tokens") != doc.get("actual_output_tokens")
            or ledger_details.get("effective_charged_tokens") != doc.get("effective_charged_tokens")
            or ledger_details.get("refunded_output_tokens") != doc.get("refunded_output_tokens")
            or ledger_details.get("fanout_units") != doc.get("fanout_units")
            or ledger_details.get("settled_at_ms") != doc.get("settled_at_ms")
        ):
            raise VelocitySettlementProofError("Velocity settlement proof details do not match anchored ledger.")

        seq_int = int(audit_seq)
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if seq_int <= self._evicted_proof_seq_watermark or seq_int in self._consumed_proof_seqs:
                raise VelocitySettlementProofError("Replay blocked: velocity settlement proof already consumed.")
            if consume_once:
                if len(self._consumed_proof_seqs) >= 8_192:
                    evicted_seq = min(self._consumed_proof_seqs)
                    del self._consumed_proof_seqs[evicted_seq]
                    if evicted_seq > self._evicted_proof_seq_watermark:
                        self._evicted_proof_seq_watermark = evicted_seq
                self._consumed_proof_seqs[seq_int] = now_ms

        return MappingProxyType(dict(doc))


__all__ = [
    "ControlPlaneHeadroomProtectedError",
    "ExpiredVelocityReservationError",
    "TOKEN_VELOCITY_PROOF_PURPOSE",
    "TenantVelocityQuotaPolicy",
    "TokenVelocityBackpressureError",
    "TokenVelocityError",
    "VelocityPriorityLane",
    "VelocityReservationTicket",
    "VelocitySettlementOutcome",
    "VelocitySettlementProofError",
    "VelocityUnderreportError",
    "ZeroFloatTokenVelocityGovernor",
]
