"""Byzantine-Resilient Adaptive Concurrency & Anti-Slowloris Admission Controller.

Defeats agentic Slowloris long-poll thread-pool exhaustion, tail-latency queueing
cascades, intra-tenant subagent ticket hijacking, and 1ms baseline-RTT poisoning
using 100% zero-float integer Little's-Law / TCP-Vegas gradient control:
1. Exact Zero-Float Integer Vegas / Gradient2 AIMD Control with Congestion Slack Floor:
   - Tracks `min_rtt_ms`, `ewma_rtt_ms`, and `current_limit` (`[min_limit, max_limit]`)
     using exact integer milliseconds and cross-multiplication — zero floats.
   - Enforces `congestion_threshold_ms = max(base_rtt * 2, base_rtt + congestion_rtt_floor_ms)`
     so sub-millisecond `1ms` fast-path probes can NEVER cause healthy `10ms` calls
     to misclassify as congested and collapse the global concurrency limit!
   - Unconditionally rolls over `MIN_RTT_RESET_SAMPLES` even when boundary samples fail.
   - Utilization-gated additive increase (`inflight_at_acquire * 2 >= prev_limit`)
     prevents idle probe inflation.
2. Per-Tenant Anti-Slowloris Share Cap & Guaranteed Healthy-Tenant Headroom:
   - Caps any single tenant's concurrent in-flight slots at
     `max(min_guaranteed_per_tenant, (current_limit * max_tenant_share_pct) // 100)`.
3. Reap-Before-Release Slowloris Enforcement, Full Ticket MAC & `(actor, jti)` Ownership:
   - MACs all ticket fields including `inflight_at_acquire` and `limit_at_acquire`.
   - On `release_admission_ticket`, meters `WalletShield`, re-scans `operation_tag`
     against post-acquire registered secrets, verifies exact `(tenant_id, actor_subject,
     token_id)` ownership, and reaps expired/revoked tickets **BEFORE** popping
     `ticket.ticket_id` — charging `SlowlorisAdmissionTimeout` containment strikes and
     refusing to mint settlement proofs for expired Slowloris tickets!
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
import secrets
import threading
import time
from types import MappingProxyType
import unicodedata
import urllib.parse

from src.guards.wallet_shield import KillSwitchTrippedError, WalletShield
from src.resilience.containment import SelfHealingCoordinator
from src.security.ai_firewall import FirewallBlockedError, _precheck_json_nesting_depth
from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError, KeyLifecycleError, KeyState
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


ADMISSION_PROOF_PURPOSE = "admission:concurrency-proof-v1"

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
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


class ConcurrencyAdmissionError(PermissionError):
    """Base fail-closed error for adaptive concurrency admission control."""


class ConcurrencyBackpressureError(ConcurrencyAdmissionError):
    """Raised (`HTTP 429` equivalent) when global adaptive or per-tenant concurrency share is saturated."""


class AdmissionTicketError(ConcurrencyAdmissionError):
    """Raised when an admission ticket is forged, hijacked, revoked, expired, or double-released."""


class AdmissionProofVerificationError(ConcurrencyAdmissionError):
    """Raised when an `admission:concurrency-proof-v1` proof fails verification or is replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key '{k}' in admission proof JSON.")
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
    value.encode("utf-8")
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


def _scan_operation_tag(tag: str, *, registered_secrets: Sequence[str]) -> None:
    unq = urllib.parse.unquote(tag)
    if any(unicodedata.category(ch) == "Cf" for ch in unq):
        raise ConcurrencyAdmissionError("Unicode format/BiDi character blocked in operation_tag.")
    nfkc = unicodedata.normalize("NFKC", unq)
    poison = _detect_prompt_poisoning(unq) or _detect_prompt_poisoning(nfkc)
    if poison is not None:
        raise ConcurrencyAdmissionError(f"Prompt poisoning blocked in operation_tag ({poison}).")
    no_ws = _WS_RE.sub("", nfkc)
    low_no_ws = no_ws.lower()
    hex_collapsed = _NON_HEX_RE.sub("", low_no_ws)
    b64_collapsed = _NON_B64_RE.sub("", nfkc)[:4_096]
    secret_bytes_list = tuple(s.encode("utf-8") for s in registered_secrets)
    for spat in _HIGH_CONF_SECRET_PATTERNS:
        if spat.search(nfkc):
            raise ConcurrencyAdmissionError("Credential pattern blocked in operation_tag.")
    for sec, sec_b in zip(registered_secrets, secret_bytes_list):
        if sec in unq or sec in nfkc or sec in no_ws:
            raise ConcurrencyAdmissionError("Registered runtime secret blocked in operation_tag.")
        sec_hex = sec_b.hex()
        if len(sec_hex) >= 10 and (
            sec_hex in low_no_ws
            or sec_hex[1:-1] in low_no_ws
            or sec_hex in hex_collapsed
            or sec_hex[1:-1] in hex_collapsed
        ):
            raise ConcurrencyAdmissionError("Hex-encoded runtime secret blocked in operation_tag.")
        for bm in _b64_invariants(sec_b):
            if bm in no_ws or bm in b64_collapsed:
                raise ConcurrencyAdmissionError("Base64-encoded runtime secret blocked in operation_tag.")
    for cand in [m.group(0) for m in _B64_TOKEN_RE.finditer(no_ws)] + (
        [b64_collapsed] if len(b64_collapsed) >= 12 else []
    ):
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
                    raise ConcurrencyAdmissionError("Decoded Base64 runtime secret blocked in operation_tag.")
            dec_text = dec.decode("utf-8", errors="ignore")
            if dec_text and len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                raise ConcurrencyAdmissionError("Decoded Base64 prompt worm blocked in operation_tag.")


@dataclass(frozen=True)
class AdmissionLeaseTicket:
    """Single-use HMAC-authenticated concurrency lease ticket with hard `expires_at_ms` bound."""

    ticket_id: str
    tenant_id: str
    actor_subject: str
    token_id: str
    operation_tag: str
    acquired_at_ms: int
    expires_at_ms: int
    inflight_at_acquire: int
    limit_at_acquire: int
    ticket_mac_sha256: str


@dataclass(frozen=True)
class AdmissionSettlementOutcome:
    """Adaptive AIMD state transition and single-use proof emitted on ticket release."""

    ticket_id: str
    tenant_id: str
    operation_tag: str
    effective_rtt_ms: int
    min_rtt_ms: int
    ewma_rtt_ms: int
    previous_limit: int
    updated_limit: int
    congested: bool
    audit_seq: int
    sealed_admission_proof: str


class AdaptiveConcurrencyAdmissionGuard:
    """Zero-float integer Little's-Law / TCP-Vegas AIMD concurrency controller with Slowloris isolation."""

    MIN_RTT_RESET_SAMPLES = 128
    MAX_CONSUMED_PROOFS = 4_096
    OP_COST_MICROS = 1

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        initial_limit: int = 8,
        min_limit: int = 2,
        max_limit: int = 32,
        max_tenant_share_pct: int = 50,
        min_guaranteed_per_tenant: int = 1,
        max_hold_ms: int = 15_000,
        congestion_rtt_floor_ms: int = 25,
        ticket_secret: bytes | None = None,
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
        if not _is_strict_int(min_limit) or min_limit < 1 or min_limit > 1_024:
            raise ValueError("min_limit must be an integer in [1, 1024].")
        if not _is_strict_int(max_limit) or max_limit < min_limit or max_limit > 4_096:
            raise ValueError("max_limit must be an integer in [min_limit, 4096].")
        if not _is_strict_int(initial_limit) or initial_limit < min_limit or initial_limit > max_limit:
            raise ValueError("initial_limit must be in [min_limit, max_limit].")
        if not _is_strict_int(max_tenant_share_pct) or max_tenant_share_pct < 10 or max_tenant_share_pct > 100:
            raise ValueError("max_tenant_share_pct must be an integer in [10, 100].")
        if not _is_strict_int(min_guaranteed_per_tenant) or min_guaranteed_per_tenant < 1 or min_guaranteed_per_tenant > min_limit:
            raise ValueError("min_guaranteed_per_tenant must be in [1, min_limit].")
        if not _is_strict_int(max_hold_ms) or max_hold_ms < 50 or max_hold_ms > 300_000:
            raise ValueError("max_hold_ms must be an integer in [50, 300_000].")
        if not _is_strict_int(congestion_rtt_floor_ms) or congestion_rtt_floor_ms < 1 or congestion_rtt_floor_ms > 10_000:
            raise ValueError("congestion_rtt_floor_ms must be an integer in [1, 10_000].")
        if ticket_secret is not None and (not isinstance(ticket_secret, (bytes, bytearray)) or len(ticket_secret) < 32):
            raise ValueError("ticket_secret must be >= 32 bytes or None.")
        if not callable(clock):
            raise TypeError("clock must be callable.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._min_limit = min_limit
        self._max_limit = max_limit
        self._current_limit = initial_limit
        self._share_pct = max_tenant_share_pct
        self._min_per_tenant = min_guaranteed_per_tenant
        self._max_hold_ms = max_hold_ms
        self._congestion_floor_ms = congestion_rtt_floor_ms
        self._ticket_secret = secrets.token_bytes(32) if ticket_secret is None else bytes(ticket_secret)
        self._clock = clock

        self._lock = threading.Lock()
        self._last_now_ms: int = 0
        self._ticket_seq: int = 0
        self._sample_count: int = 0
        self._min_rtt_ms: int = 0
        self._window_min_rtt_ms: int = 0
        self._ewma_rtt_ms: int = 0
        self._active_tickets: OrderedDict[str, AdmissionLeaseTicket] = OrderedDict()
        self._tenant_inflight: dict[str, int] = {}
        self._tenant_consecutive_failures: dict[str, int] = {}
        self._registered_secrets: set[str] = set()
        self._consumed_proof_seqs: set[int] = set()
        self._evicted_proof_seq_watermark: int = 0

    @property
    def current_limit(self) -> int:
        with self._lock:
            return self._current_limit

    @property
    def total_inflight(self) -> int:
        with self._lock:
            return len(self._active_tickets)

    def tenant_inflight(self, tenant_id: str) -> int:
        with self._lock:
            return self._tenant_inflight.get(tenant_id, 0)

    def register_sensitive_value(self, secret_value: str) -> None:
        """Register a runtime secret so it can never be logged inside `operation_tag` metadata."""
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
            raise KeyLifecycleError("AdaptiveConcurrencyAdmissionGuard requires an ACTIVE key in CryptoAgileKeyRing.")

    def _compute_ticket_mac(
        self,
        *,
        ticket_id: str,
        tenant_id: str,
        actor_subject: str,
        token_id: str,
        operation_tag: str,
        acquired_at_ms: int,
        expires_at_ms: int,
        inflight_at_acquire: int,
        limit_at_acquire: int,
    ) -> str:
        fields = (
            "vsk-adm-ticket-v2",
            ticket_id,
            tenant_id,
            actor_subject,
            token_id,
            operation_tag,
            str(acquired_at_ms),
            str(expires_at_ms),
            str(inflight_at_acquire),
            str(limit_at_acquire),
        )
        framed = "|".join(f"{len(f)}:{f}" for f in fields).encode("utf-8")
        return hmac.new(self._ticket_secret, framed, hashlib.sha256).hexdigest()

    def _apply_aimd_update_locked(
        self,
        *,
        effective_rtt_ms: int,
        inflight_at_acquire: int,
        failed_or_timed_out: bool,
    ) -> tuple[int, int, bool]:
        prev_limit = self._current_limit
        rtt = max(1, effective_rtt_ms)
        self._sample_count += 1

        if self._ewma_rtt_ms == 0:
            self._ewma_rtt_ms = rtt
        else:
            self._ewma_rtt_ms = max(1, ((self._ewma_rtt_ms * 3) + rtt) // 4)

        if not failed_or_timed_out:
            if self._min_rtt_ms == 0 or rtt < self._min_rtt_ms:
                self._min_rtt_ms = rtt
            if self._window_min_rtt_ms == 0 or rtt < self._window_min_rtt_ms:
                self._window_min_rtt_ms = rtt
        elif self._min_rtt_ms == 0:
            self._min_rtt_ms = rtt

        # Unconditional window rollover every MIN_RTT_RESET_SAMPLES (even if boundary sample failed/timed out!)
        if self._sample_count % self.MIN_RTT_RESET_SAMPLES == 0:
            if self._window_min_rtt_ms > 0:
                self._min_rtt_ms = self._window_min_rtt_ms
            self._window_min_rtt_ms = 0 if failed_or_timed_out else rtt

        base_rtt = max(1, self._min_rtt_ms)
        # Congestion slack floor prevents a 1ms probe from causing normal 10ms calls to trigger false collapse!
        congestion_threshold_ms = max(base_rtt * 2, base_rtt + self._congestion_floor_ms)
        congested = failed_or_timed_out or (rtt >= congestion_threshold_ms)

        if congested:
            shrunk = (prev_limit * 3) // 4
            if shrunk == prev_limit and prev_limit > self._min_limit:
                shrunk = prev_limit - 1
            self._current_limit = max(self._min_limit, shrunk)
        elif (inflight_at_acquire * 2) >= prev_limit and (rtt * 10) <= max(base_rtt * 12, (base_rtt + 5) * 10):
            self._current_limit = min(self._max_limit, prev_limit + 1)

        return prev_limit, self._current_limit, congested

    def _reap_expired_or_revoked_tickets_locked(
        self,
        now_ms: int,
    ) -> list[tuple[AdmissionLeaseTicket, int, int]]:
        reaped: list[tuple[AdmissionLeaseTicket, int, int]] = []
        for tid_key, tk in list(self._active_tickets.items()):
            expired = now_ms >= tk.expires_at_ms
            revoked = self._policy.is_token_revoked(tk.token_id) or self._shield.is_kill_switch_active(tk.tenant_id)
            if expired or revoked:
                del self._active_tickets[tid_key]
                rem = self._tenant_inflight.get(tk.tenant_id, 1) - 1
                if rem <= 0:
                    self._tenant_inflight.pop(tk.tenant_id, None)
                else:
                    self._tenant_inflight[tk.tenant_id] = rem
                if expired:
                    prev_lim, new_lim, _ = self._apply_aimd_update_locked(
                        effective_rtt_ms=self._max_hold_ms,
                        inflight_at_acquire=tk.inflight_at_acquire,
                        failed_or_timed_out=True,
                    )
                    reaped.append((tk, prev_lim, new_lim))
        return reaped

    def _record_slowloris_reap_anomalies(
        self,
        reaped: Sequence[tuple[AdmissionLeaseTicket, int, int]],
    ) -> None:
        for tk, prev_lim, new_lim in reaped:
            self._audit.append(
                tenant_id=tk.tenant_id,
                actor=tk.actor_subject,
                action="ADMISSION_TICKET_LEASE_TIMEOUT_REAPED",
                details={
                    "max_hold_ms": self._max_hold_ms,
                    "operation_tag": tk.operation_tag,
                    "previous_limit": prev_lim,
                    "ticket_id": tk.ticket_id,
                    "updated_limit": new_lim,
                },
            )
            self._containment.record_tenant_anomaly(
                tenant_id=tk.tenant_id,
                reason=f"SlowlorisAdmissionTimeout:{tk.operation_tag}",
            )

    def acquire_admission_ticket(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        operation_tag: str,
        required_scope: str = "admission:acquire",
    ) -> AdmissionLeaseTicket:
        """Authenticate caller, reap expired Slowloris leases, enforce per-tenant & global caps, and issue ticket."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(operation_tag, "operation_tag")
        _validate_clean_str(required_scope, "required_scope", max_len=64)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_operation_tag(operation_tag, registered_secrets=secrets_snap)

            reaped: list[tuple[AdmissionLeaseTicket, int, int]] = []
            reject_reason: str | None = None
            ticket: AdmissionLeaseTicket | None = None

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                reaped = self._reap_expired_or_revoked_tickets_locked(now_ms)

                cur_lim = self._current_limit
                total_inf = len(self._active_tickets)
                ten_inf = self._tenant_inflight.get(claims.tenant_id, 0)
                tenant_cap = min(cur_lim, max(self._min_per_tenant, (cur_lim * self._share_pct) // 100))

                if ten_inf >= tenant_cap:
                    reject_reason = (
                        f"Per-tenant concurrency share saturated for '{claims.tenant_id}' "
                        f"({ten_inf}/{tenant_cap} slots, global_limit={cur_lim})."
                    )
                elif total_inf >= cur_lim:
                    reject_reason = f"Global adaptive concurrency limit saturated ({total_inf}/{cur_lim} in-flight)."
                else:
                    self._ticket_seq += 1
                    tid_str = f"adm-tkt-{self._ticket_seq}"
                    exp_ms = now_ms + self._max_hold_ms
                    new_total_inf = total_inf + 1
                    t_mac = self._compute_ticket_mac(
                        ticket_id=tid_str,
                        tenant_id=claims.tenant_id,
                        actor_subject=claims.subject,
                        token_id=claims.token_id,
                        operation_tag=operation_tag,
                        acquired_at_ms=now_ms,
                        expires_at_ms=exp_ms,
                        inflight_at_acquire=new_total_inf,
                        limit_at_acquire=cur_lim,
                    )
                    ticket = AdmissionLeaseTicket(
                        ticket_id=tid_str,
                        tenant_id=claims.tenant_id,
                        actor_subject=claims.subject,
                        token_id=claims.token_id,
                        operation_tag=operation_tag,
                        acquired_at_ms=now_ms,
                        expires_at_ms=exp_ms,
                        inflight_at_acquire=new_total_inf,
                        limit_at_acquire=cur_lim,
                        ticket_mac_sha256=t_mac,
                    )
                    self._active_tickets[tid_str] = ticket
                    self._tenant_inflight[claims.tenant_id] = ten_inf + 1

            self._record_slowloris_reap_anomalies(reaped)
            if reject_reason is not None:
                raise ConcurrencyBackpressureError(reject_reason)
            assert ticket is not None
            settle(self.OP_COST_MICROS)
            return ticket

    def release_admission_ticket(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        ticket: AdmissionLeaseTicket,
        observed_rtt_ms: int | None = None,
        failed_or_timed_out: bool = False,
        required_scope: str = "admission:acquire",
    ) -> AdmissionSettlementOutcome:
        """Meter WalletShield, verify full ticket MAC & `(actor, token_id)` ownership, reap expired first, and settle."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(ticket, AdmissionLeaseTicket):
            raise TypeError("ticket must be an AdmissionLeaseTicket.")
        if not isinstance(failed_or_timed_out, bool):
            raise TypeError("failed_or_timed_out must be a bool.")
        if observed_rtt_ms is not None and (
            not _is_strict_int(observed_rtt_ms) or observed_rtt_ms < 1 or observed_rtt_ms > 600_000
        ):
            raise ValueError("observed_rtt_ms must be an integer in [1, 600_000] or None.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            if not hmac.compare_digest(ticket.tenant_id.encode("utf-8"), claims.tenant_id.encode("utf-8")):
                raise AdmissionTicketError("Cross-tenant admission ticket release denied!")
            if not hmac.compare_digest(ticket.actor_subject.encode("utf-8"), claims.subject.encode("utf-8")):
                raise AdmissionTicketError("Intra-tenant cross-actor admission ticket hijack denied!")
            if not hmac.compare_digest(ticket.token_id.encode("utf-8"), claims.token_id.encode("utf-8")):
                raise AdmissionTicketError("Admission ticket must be released by the exact capability token_id that acquired it!")

            expected_mac = self._compute_ticket_mac(
                ticket_id=ticket.ticket_id,
                tenant_id=ticket.tenant_id,
                actor_subject=ticket.actor_subject,
                token_id=ticket.token_id,
                operation_tag=ticket.operation_tag,
                acquired_at_ms=ticket.acquired_at_ms,
                expires_at_ms=ticket.expires_at_ms,
                inflight_at_acquire=ticket.inflight_at_acquire,
                limit_at_acquire=ticket.limit_at_acquire,
            )
            if not hmac.compare_digest(expected_mac.encode("ascii"), ticket.ticket_mac_sha256.encode("ascii")):
                raise AdmissionTicketError("Forged or tampered AdmissionLeaseTicket MAC!")

            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_operation_tag(ticket.operation_tag, registered_secrets=secrets_snap)

            reaped: list[tuple[AdmissionLeaseTicket, int, int]] = []
            record_grief_anomaly = False
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                # CRITICAL: Reap expired Slowloris or revoked-token tickets BEFORE popping `ticket.ticket_id`!
                reaped = self._reap_expired_or_revoked_tickets_locked(now_ms)
                live_tk = self._active_tickets.pop(ticket.ticket_id, None)
                if live_tk is not None:
                    rem = self._tenant_inflight.get(claims.tenant_id, 1) - 1
                    if rem <= 0:
                        self._tenant_inflight.pop(claims.tenant_id, None)
                    else:
                        self._tenant_inflight[claims.tenant_id] = rem

                if live_tk is None:
                    # Flush any Slowloris reap strikes before raising!
                    pass
                else:
                    wall_elapsed_ms = max(1, now_ms - live_tk.acquired_at_ms)
                    # Clamp caller-reported RTT against unelapsed 1ms lies (`600_000ms` claimed on a `1ms` hold!)
                    if observed_rtt_ms is None:
                        eff_rtt = wall_elapsed_ms
                    else:
                        max_credible_rtt = max(wall_elapsed_ms * 4, wall_elapsed_ms + 20)
                        eff_rtt = max(wall_elapsed_ms, min(observed_rtt_ms, max_credible_rtt))

                    if failed_or_timed_out:
                        streak = self._tenant_consecutive_failures.get(claims.tenant_id, 0) + 1
                        self._tenant_consecutive_failures[claims.tenant_id] = streak
                        if streak >= 2:
                            record_grief_anomaly = True
                    else:
                        self._tenant_consecutive_failures.pop(claims.tenant_id, None)

                    prev_lim, new_lim, congested = self._apply_aimd_update_locked(
                        effective_rtt_ms=eff_rtt,
                        inflight_at_acquire=live_tk.inflight_at_acquire,
                        failed_or_timed_out=failed_or_timed_out,
                    )
                    min_rtt_snap = self._min_rtt_ms
                    ewma_rtt_snap = self._ewma_rtt_ms

                    entry = self._audit.append(
                        tenant_id=claims.tenant_id,
                        actor=claims.subject,
                        action="ADAPTIVE_ADMISSION_TICKET_SETTLED",
                        details={
                            "congested": congested,
                            "effective_rtt_ms": eff_rtt,
                            "ewma_rtt_ms": ewma_rtt_snap,
                            "min_rtt_ms": min_rtt_snap,
                            "operation_tag": live_tk.operation_tag,
                            "previous_limit": prev_lim,
                            "ticket_id": live_tk.ticket_id,
                            "updated_limit": new_lim,
                        },
                    )
                    proof_doc = {
                        "actor_subject": claims.subject,
                        "audit_entry_hash": entry.entry_hash,
                        "audit_seq": entry.seq,
                        "congested": congested,
                        "effective_rtt_ms": eff_rtt,
                        "ewma_rtt_ms": ewma_rtt_snap,
                        "min_rtt_ms": min_rtt_snap,
                        "operation_tag": live_tk.operation_tag,
                        "previous_limit": prev_lim,
                        "tenant_id": claims.tenant_id,
                        "ticket_id": live_tk.ticket_id,
                        "updated_limit": new_lim,
                    }
                    sealed = self._keyring.seal(
                        payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
                        purpose=ADMISSION_PROOF_PURPOSE,
                    )

            self._record_slowloris_reap_anomalies(reaped)
            if live_tk is None:
                raise AdmissionTicketError(
                    f"Admission ticket '{ticket.ticket_id}' was already released, revoked, or expired past max_hold_ms."
                )
            if record_grief_anomaly:
                self._containment.record_tenant_anomaly(
                    tenant_id=claims.tenant_id,
                    reason=f"RepeatedAdmissionFailureReport:{live_tk.operation_tag}",
                )

            settle(self.OP_COST_MICROS)
            return AdmissionSettlementOutcome(
                ticket_id=live_tk.ticket_id,
                tenant_id=claims.tenant_id,
                operation_tag=live_tk.operation_tag,
                effective_rtt_ms=eff_rtt,
                min_rtt_ms=min_rtt_snap,
                ewma_rtt_ms=ewma_rtt_snap,
                previous_limit=prev_lim,
                updated_limit=new_lim,
                congested=congested,
                audit_seq=entry.seq,
                sealed_admission_proof=sealed,
            )

    def verify_admission_proof(
        self,
        *,
        sealed_admission_proof: str,
        expected_tenant_id: str,
        expected_ticket_id: str,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify ledger anchoring, details_json claims, and single-use consumption of an admission proof."""
        if not isinstance(sealed_admission_proof, str) or not sealed_admission_proof:
            raise AdmissionProofVerificationError("sealed_admission_proof must be a non-empty string.")
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(expected_ticket_id, "expected_ticket_id")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise AdmissionProofVerificationError(f"Kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw = self._keyring.open(
                envelope=sealed_admission_proof,
                expected_purpose=ADMISSION_PROOF_PURPOSE,
            )
            text = raw.decode("utf-8")
            _precheck_json_nesting_depth(text, 10)
            doc = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise AdmissionProofVerificationError(f"Admission proof envelope check failed: {exc}") from exc

        if not isinstance(doc, dict):
            raise AdmissionProofVerificationError("Malformed admission proof JSON.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise AdmissionProofVerificationError("Admission proof tenant_id mismatch.")
        if not hmac.compare_digest(str(doc.get("ticket_id", "")).encode("utf-8"), expected_ticket_id.encode("utf-8")):
            raise AdmissionProofVerificationError("Admission proof ticket_id mismatch.")

        seq = doc.get("audit_seq")
        entry_hash = doc.get("audit_entry_hash")
        if not _is_strict_int(seq) or int(seq) <= 0 or not _is_hex64(entry_hash):
            raise AdmissionProofVerificationError("Admission proof missing valid audit_seq or audit_entry_hash.")
        assert isinstance(entry_hash, str)

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise AdmissionProofVerificationError(f"Audit chain integrity failed: {exc}") from exc
        if int(seq) > len(entries):
            raise AdmissionProofVerificationError("Admission proof audit_seq exceeds ledger length.")
        ledger_entry = entries[int(seq) - 1]
        if (
            ledger_entry.action != "ADAPTIVE_ADMISSION_TICKET_SETTLED"
            or not hmac.compare_digest(ledger_entry.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            or not hmac.compare_digest(
                ledger_entry.actor.encode("utf-8"),
                str(doc.get("actor_subject", "")).encode("utf-8"),
            )
            or not hmac.compare_digest(ledger_entry.entry_hash.encode("ascii"), entry_hash.encode("ascii"))
        ):
            raise AdmissionProofVerificationError("Admission proof failed ledger hash/tenant/actor check.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 10)
            details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ValueError, json.JSONDecodeError) as exc:
            raise AdmissionProofVerificationError(f"Corrupted admission audit details_json: {exc}") from exc

        if (
            not isinstance(details, dict)
            or details.get("ticket_id") != expected_ticket_id
            or details.get("operation_tag") != doc.get("operation_tag")
            or details.get("effective_rtt_ms") != doc.get("effective_rtt_ms")
            or details.get("previous_limit") != doc.get("previous_limit")
            or details.get("updated_limit") != doc.get("updated_limit")
            or details.get("congested") != doc.get("congested")
        ):
            raise AdmissionProofVerificationError("Admission proof claims diverge from live audit details_json!")

        with self._lock:
            if int(seq) <= self._evicted_proof_seq_watermark or int(seq) in self._consumed_proof_seqs:
                raise AdmissionProofVerificationError(f"Replay detected for admission proof at seq={seq}.")
            if consume_once:
                self._consumed_proof_seqs.add(int(seq))
                if len(self._consumed_proof_seqs) > self.MAX_CONSUMED_PROOFS:
                    lowest = min(self._consumed_proof_seqs)
                    self._consumed_proof_seqs.remove(lowest)
                    self._evicted_proof_seq_watermark = max(self._evicted_proof_seq_watermark, lowest)

        return MappingProxyType(doc)
