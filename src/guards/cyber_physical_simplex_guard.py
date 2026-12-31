"""Phase 24 (North Star 15.0): Zero-Float Cyber-Physical Simplex & Control-Barrier Safety Envelope Guard.

Implements Lui Sha's Simplex Architecture + Ames Discrete-Time Control Barrier Functions (CBF) in 100%
zero-float integer milli-units for autonomous agents actuating cloud infrastructure, electric power grids,
laboratory equipment, or industrial robotics:
1. Shamir-Ratcheted Multi-Axis Safety Envelope (`SafetyEnvelopeContract`, `AxisSafetyBound`):
   - Defines per-axis hard invariant intervals `[min_milli, max_milli]`, per-step slew-rate limits
     `max_slew_milli_per_step`, discrete Control Barrier Function decay parameter `cbf_gamma_bps`
     (`1..10_000` bps), verified baseline fallback setpoints `safe_fallback_milli`, and sensor freshness
     ceiling `max_sensor_staleness_ms`.
2. Discrete-Time Control Barrier Function (`CBF`) Forward Invariance & Stale-Sensor Dead-Man Check:
   - Given current measured state `x_t` and predicted/commanded next state `x_{t+1}` on each axis:
     `h_lower(x) = x - min_milli >= 0` and `h_upper(x) = max_milli - x >= 0`.
   - Enforces discrete-time CBF braking law:
     `h(x_{t+1}) * 10_000 >= (10_000 - cbf_gamma_bps) * h(x_t)`
     so an aggressive neural planner cannot accelerate toward a boundary faster than the envelope permits!
   - Rejects or switches to deterministic baseline fallback when telemetry is stale
     (`now_ms - sensor_timestamp_ms > max_sensor_staleness_ms`, `StaleSensorTelemetryError`).
3. Simplex Baseline Fallback Override & Single-Use `guards:cyber-physical-simplex-v1` Proofs:
   - In `FAIL_SAFE_FALLBACK` mode, substitutes a verified baseline command returning smoothly toward
     `safe_fallback_milli` within slew & CBF bounds; in `FAIL_CLOSED_REJECT` mode, blocks unsafe actuation
     outright (`SafetyEnvelopeBreachError`).
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
import hmac
import html
import json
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
from src.security.crypto_agility import (
    CryptoAgileKeyRing,
    CryptoAgilityError,
    KeyLifecycleError,
    KeyState,
)
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.security.threshold_custody import BreakGlassReceiptError, ThresholdCustodyCeremonyBroker
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


CYBER_PHYSICAL_SIMPLEX_PROOF_PURPOSE = "guards:cyber-physical-simplex-v1"
SIMPLEX_ENVELOPE_RELAX_ACTION = "simplex:envelope_relaxation_v1"

BPS_DENOMINATOR = 10_000
MAX_TRACKED_TENANTS = 256
MAX_ENVELOPES_PER_TENANT = 256
MAX_AXES_PER_ENVELOPE = 32
MAX_CONSUMED_PROOFS_PER_TENANT = 8_192
DEFAULT_MAX_PROOF_AGE_MS = 60_000

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class SimplexInterventionMode(str, Enum):
    FAIL_CLOSED_REJECT = "FAIL_CLOSED_REJECT"
    FAIL_SAFE_FALLBACK = "FAIL_SAFE_FALLBACK"


class CyberPhysicalSimplexError(PermissionError):
    """Base fail-closed exception for cyber-physical Simplex & Control-Barrier safety envelopes."""


class SafetyEnvelopeBreachError(CyberPhysicalSimplexError):
    """Raised when an actuator proposal violates polytope bounds, slew-rate caps, or CBF braking laws."""


class StaleSensorTelemetryError(CyberPhysicalSimplexError):
    """Raised when physical/infrastructure sensor telemetry is older than `max_sensor_staleness_ms`."""


class CyberPhysicalSimplexProofError(CyberPhysicalSimplexError):
    """Raised when a `guards:cyber-physical-simplex-v1` proof is forged, mismatched, expired, or replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_tenant_id(tenant_id: object, label: str = "expected_tenant_id") -> str:
    if not isinstance(tenant_id, str) or not _TENANT_RE.match(tenant_id):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._-]{{1,64}}$.")
    return tenant_id


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9][A-Za-z0-9._:-]{{1,63}}$.")
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise CyberPhysicalSimplexProofError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _unquote_fixed_point(text: str, *, max_passes: int = 6) -> str:
    cur = text
    for _ in range(max_passes):
        nxt = html.unescape(urllib.parse.unquote(cur))
        if nxt == cur:
            break
        cur = nxt
    return cur


def _strip_cf_and_nfkc(text: str) -> str:
    cleaned = "".join(
        ch for ch in text if unicodedata.category(ch) != "Cf" and not (0xE0000 <= ord(ch) <= 0xE007F)
    )
    return unicodedata.normalize("NFKC", cleaned)


def _strip_marks_cf_and_nfkc(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    cleaned = "".join(
        ch
        for ch in decomposed
        if unicodedata.category(ch) not in ("Mn", "Me", "Cf") and not (0xE0000 <= ord(ch) <= 0xE007F)
    )
    return unicodedata.normalize("NFKC", cleaned)


def _decode_b64_windows(blob: str) -> tuple[list[str], list[bytes]]:
    out_txt: list[str] = []
    out_raw: list[bytes] = []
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
            out_raw.append(raw)
            txt = raw.decode("utf-8", errors="ignore")
            if txt:
                out_txt.append(txt)
    return out_txt, out_raw


def _probe_simplex_text(
    text: str,
    *,
    registered_secrets: tuple[str, ...],
    context_label: str,
) -> None:
    if not text:
        return
    for ch in text:
        code = ord(ch)
        if (code < 0x20 and ch not in ("\n", "\t")) or code == 0x7F or (0xE0000 <= code <= 0xE007F):
            raise CyberPhysicalSimplexError(f"Forbidden control/Tag char blocked in {context_label}.")
        if unicodedata.category(ch) in ("Cf", "Cs"):
            raise CyberPhysicalSimplexError(f"Forbidden Unicode Cf/surrogate char blocked in {context_label}.")

    unquoted = _unquote_fixed_point(text)
    nfkc_view = _strip_cf_and_nfkc(unquoted)
    markless_view = _strip_marks_cf_and_nfkc(unquoted)
    compact_view = _WS_RE.sub(" ", nfkc_view)
    no_ws_view = _WS_RE.sub("", nfkc_view)
    markless_no_ws = _WS_RE.sub("", markless_view)
    hex_collapsed = _NON_HEX_RE.sub("", markless_view.lower())
    b64_collapsed = _NON_B64_RE.sub("", unquoted)

    views = [text, unquoted, nfkc_view, markless_view, compact_view]
    raw_blobs: list[bytes] = []
    if 16 <= len(hex_collapsed) <= 65_536:
        for shift in (0, 1):
            sliced = hex_collapsed[shift:]
            even_len = (len(sliced) // 2) * 2
            if even_len >= 12:
                try:
                    raw_hx = bytes.fromhex(sliced[:even_len])
                    raw_blobs.append(raw_hx)
                    hx_txt = raw_hx.decode("utf-8", errors="ignore")
                    if hx_txt:
                        unq_hx = _unquote_fixed_point(hx_txt)
                        views.append(_strip_cf_and_nfkc(unq_hx))
                        views.append(_strip_marks_cf_and_nfkc(unq_hx))
                except ValueError:
                    pass

    if len(b64_collapsed) >= 8:
        for start in range(0, min(len(b64_collapsed), 131_072), 4_096):
            dec_txts, dec_raws = _decode_b64_windows(b64_collapsed[start : start + 8_192])
            raw_blobs.extend(dec_raws)
            for dec in dec_txts:
                unq_dec = _unquote_fixed_point(dec)
                views.append(dec)
                views.append(_strip_cf_and_nfkc(unq_dec))
                views.append(_strip_marks_cf_and_nfkc(unq_dec))

    sec_variants: list[tuple[str, str, bytes]] = [
        (sec, _WS_RE.sub("", sec), sec.encode("utf-8")) for sec in registered_secrets if sec
    ]
    for sec, sec_nows, _ in sec_variants:
        if sec_nows and len(sec_nows) >= 6 and (sec_nows in no_ws_view or sec_nows in markless_no_ws):
            raise CyberPhysicalSimplexError(f"Registered runtime secret blocked in {context_label}.")
    for raw_b in raw_blobs:
        for _, _, sec_b in sec_variants:
            if sec_b in raw_b:
                raise CyberPhysicalSimplexError(f"Encoded runtime secret blocked in {context_label}.")

    for idx, v in enumerate(views):
        if idx < 5:
            if _detect_prompt_poisoning(v) or _matches_normalized_injection(v):
                raise CyberPhysicalSimplexError(f"Prompt-injection worm blocked in {context_label}.")
        elif len(v) >= 12 and _matches_normalized_injection(v):
            raise CyberPhysicalSimplexError(f"Encoded prompt-injection worm blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v):
                raise CyberPhysicalSimplexError(f"High-confidence credential blocked in {context_label}.")
        v_nows = _WS_RE.sub("", v)
        v_markless_nows = _WS_RE.sub("", _strip_marks_cf_and_nfkc(v))
        for sec, sec_nows, _ in sec_variants:
            if (sec in v) or (len(sec_nows) >= 6 and (sec_nows in v_nows or sec_nows in v_markless_nows)):
                raise CyberPhysicalSimplexError(f"Registered runtime secret blocked in {context_label}.")


def _scan_simplex_buckets(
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
            _probe_simplex_text(item, registered_secrets=registered_secrets, context_label=context_label)
        if len(items) > 1:
            for ordering in (items, list(reversed(items)), sorted(items)):
                for sep in (" ", ""):
                    _probe_simplex_text(
                        sep.join(ordering),
                        registered_secrets=registered_secrets,
                        context_label=context_label,
                    )


@dataclass(frozen=True)
class AxisSafetyBound:
    """Zero-float integer milli-unit Control-Barrier & slew-rate specification for one physical/infra axis."""

    axis_name: str
    min_milli: int
    max_milli: int
    max_slew_milli_per_step: int
    safe_fallback_milli: int
    cbf_gamma_bps: int = 4_000

    def __post_init__(self) -> None:
        _validate_id(self.axis_name, "axis_name")
        for fld in ("min_milli", "max_milli", "safe_fallback_milli"):
            val = getattr(self, fld)
            if not _is_strict_int(val) or abs(val) > 10**12:
                raise ValueError(f"{fld} must be an integer within [-10^12, 10^12].")
        if self.min_milli >= self.max_milli:
            raise ValueError("min_milli must be strictly less than max_milli.")
        if not (self.min_milli <= self.safe_fallback_milli <= self.max_milli):
            raise ValueError("safe_fallback_milli must lie inside [min_milli, max_milli].")
        if not _is_strict_int(self.max_slew_milli_per_step) or self.max_slew_milli_per_step <= 0:
            raise ValueError("max_slew_milli_per_step must be a positive integer.")
        if not _is_strict_int(self.cbf_gamma_bps) or not (100 <= self.cbf_gamma_bps <= BPS_DENOMINATOR):
            raise ValueError("cbf_gamma_bps must be an integer in [100, 10000].")


@dataclass(frozen=True)
class SafetyEnvelopeContract:
    """Multi-axis cyber-physical / infrastructure Simplex & CBF safety envelope."""

    tenant_id: str
    envelope_id: str
    axes: tuple[AxisSafetyBound, ...]
    max_sensor_staleness_ms: int = 5_000
    intervention_mode: SimplexInterventionMode = SimplexInterventionMode.FAIL_SAFE_FALLBACK

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id, "tenant_id")
        _validate_id(self.envelope_id, "envelope_id")
        if not isinstance(self.axes, (tuple, list)) or not (1 <= len(self.axes) <= MAX_AXES_PER_ENVELOPE):
            raise ValueError(f"axes must contain 1..{MAX_AXES_PER_ENVELOPE} AxisSafetyBound items.")
        seen: set[str] = set()
        clean_axes: list[AxisSafetyBound] = []
        for ax in self.axes:
            if not isinstance(ax, AxisSafetyBound):
                raise TypeError("All axes entries must be AxisSafetyBound instances.")
            if ax.axis_name in seen:
                raise ValueError(f"Duplicate axis_name '{ax.axis_name}' in SafetyEnvelopeContract.")
            seen.add(ax.axis_name)
            clean_axes.append(ax)
        object.__setattr__(self, "axes", tuple(sorted(clean_axes, key=lambda item: item.axis_name)))
        if not _is_strict_int(self.max_sensor_staleness_ms) or not (50 <= self.max_sensor_staleness_ms <= 300_000):
            raise ValueError("max_sensor_staleness_ms must be an integer in [50, 300000].")
        if not isinstance(self.intervention_mode, SimplexInterventionMode):
            raise TypeError("intervention_mode must be a SimplexInterventionMode.")


@dataclass(frozen=True)
class VerifiedSimplexActuation:
    """Verified (or Simplex baseline-clamped) actuator command + single-use cryptographic proof."""

    tenant_id: str
    envelope_id: str
    session_id: str
    fallback_engaged: bool
    violation_reasons: tuple[str, ...]
    approved_setpoints_milli: Mapping[str, int]
    audit_seq: int
    sealed_simplex_proof: str


def evaluate_axis_cbf_and_slew(
    bound: AxisSafetyBound,
    current_milli: int,
    proposed_milli: int,
) -> tuple[bool, str]:
    """Pure deterministic zero-float check of polytope bounds, slew rate & discrete-time CBF invariance."""
    if not (bound.min_milli <= current_milli <= bound.max_milli):
        return False, f"Axis '{bound.axis_name}' current state {current_milli} already outside [{bound.min_milli}, {bound.max_milli}]."
    if not (bound.min_milli <= proposed_milli <= bound.max_milli):
        return False, f"Axis '{bound.axis_name}' proposed {proposed_milli} breaches [{bound.min_milli}, {bound.max_milli}]."
    if abs(proposed_milli - current_milli) > bound.max_slew_milli_per_step:
        return (
            False,
            f"Axis '{bound.axis_name}' slew {abs(proposed_milli - current_milli)} > {bound.max_slew_milli_per_step}.",
        )

    h_low_now = current_milli - bound.min_milli
    h_low_nxt = proposed_milli - bound.min_milli
    retain_bps = BPS_DENOMINATOR - bound.cbf_gamma_bps
    if h_low_nxt * BPS_DENOMINATOR < retain_bps * h_low_now:
        return False, f"Axis '{bound.axis_name}' lower Control-Barrier braking violated."

    h_high_now = bound.max_milli - current_milli
    h_high_nxt = bound.max_milli - proposed_milli
    if h_high_nxt * BPS_DENOMINATOR < retain_bps * h_high_now:
        return False, f"Axis '{bound.axis_name}' upper Control-Barrier braking violated."

    return True, ""


def compute_safe_baseline_step(bound: AxisSafetyBound, current_milli: int) -> int:
    """Deterministic verified Simplex baseline controller stepping smoothly toward `safe_fallback_milli`."""
    max_step = bound.max_slew_milli_per_step
    if current_milli > bound.max_milli:
        reentry_needed = current_milli - bound.max_milli
        if reentry_needed > max_step:
            raise SafetyEnvelopeBreachError(
                f"Axis '{bound.axis_name}' excursion ({current_milli}) exceeds single-step slew capacity ({max_step}) to re-enter <= {bound.max_milli}."
            )
        rem_slew = max_step - reentry_needed
        h_low_at_max = bound.max_milli - bound.min_milli
        cbf_room = (bound.cbf_gamma_bps * h_low_at_max) // BPS_DENOMINATOR
        inward = min(bound.max_milli - bound.safe_fallback_milli, rem_slew, cbf_room)
        return bound.max_milli - max(0, inward)

    if current_milli < bound.min_milli:
        reentry_needed = bound.min_milli - current_milli
        if reentry_needed > max_step:
            raise SafetyEnvelopeBreachError(
                f"Axis '{bound.axis_name}' excursion ({current_milli}) exceeds single-step slew capacity ({max_step}) to re-enter >= {bound.min_milli}."
            )
        rem_slew = max_step - reentry_needed
        h_high_at_min = bound.max_milli - bound.min_milli
        cbf_room = (bound.cbf_gamma_bps * h_high_at_min) // BPS_DENOMINATOR
        inward = min(bound.safe_fallback_milli - bound.min_milli, rem_slew, cbf_room)
        return bound.min_milli + max(0, inward)

    target = bound.safe_fallback_milli
    delta = target - current_milli
    if delta == 0:
        return current_milli

    if delta > 0:
        h_high_now = bound.max_milli - current_milli
        cbf_room = (bound.cbf_gamma_bps * h_high_now) // BPS_DENOMINATOR
        step = min(delta, max_step, cbf_room)
        return current_milli + max(0, step)
    h_low_now = current_milli - bound.min_milli
    cbf_room = (bound.cbf_gamma_bps * h_low_now) // BPS_DENOMINATOR
    step = min(-delta, max_step, cbf_room)
    return current_milli - max(0, step)


class ZeroFloatCyberPhysicalSimplexGuard:
    """Zero-float Lui-Sha Simplex & Ames Discrete-Time Control Barrier safety envelope guard."""

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        clock: Callable[[], float] = time.time,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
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
        if threshold_custody is not None and not isinstance(threshold_custody, ThresholdCustodyCeremonyBroker):
            raise TypeError("threshold_custody must be a ThresholdCustodyCeremonyBroker or None.")
        if not callable(clock):
            raise TypeError("clock must be callable.")
        if not _is_strict_int(max_proof_age_ms) or max_proof_age_ms < 1_000:
            raise ValueError("max_proof_age_ms must be an integer >= 1000.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold_custody = threshold_custody
        self._clock = clock
        self._max_proof_age_ms = max_proof_age_ms

        self._lock = threading.Lock()
        self._last_ms = 0
        self._simplex_epoch = 1
        self._registered_secrets: list[str] = []
        self._envelopes_by_tenant: dict[str, dict[str, SafetyEnvelopeContract]] = {}
        self._consumed_seqs_by_tenant: dict[str, dict[int, None]] = {}
        self._evicted_seq_watermark_by_tenant: dict[str, int] = {}

    def _now_ms_locked(self) -> int:
        raw_ms = int(self._clock() * 1000)
        if raw_ms < self._last_ms:
            raw_ms = self._last_ms
        self._last_ms = raw_ms
        return raw_ms

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("ZeroFloatCyberPhysicalSimplexGuard requires an ACTIVE key in CryptoAgileKeyRing.")

    def register_sensitive_value(self, secret_value: str) -> None:
        if (
            not isinstance(secret_value, str)
            or len(secret_value) < 8
            or len(secret_value) > 4_096
            or len(secret_value.strip()) < 8
            or "\x00" in secret_value
        ):
            raise ValueError("Sensitive value must be a NUL-free string (8..4096 chars).")
        for ch in secret_value:
            code = ord(ch)
            if code < 0x20 or code == 0x7F or (0xE0000 <= code <= 0xE007F) or unicodedata.category(ch) in ("Cf", "Cs"):
                raise ValueError("Sensitive value cannot contain control, Tag, Cf, or surrogate chars.")
        secret_value.encode("utf-8")
        with self._lock:
            if secret_value not in self._registered_secrets:
                self._registered_secrets.append(secret_value)

    def rotate_simplex_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        with self._lock:
            if invalidate_previous_epochs:
                self._simplex_epoch += 1
            return self._simplex_epoch

    def register_safety_envelope(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        envelope: SafetyEnvelopeContract,
        sealed_break_glass_receipt: str | None = None,
    ) -> SafetyEnvelopeContract:
        """Register or monotonically tighten a Simplex safety envelope (Shamir required to widen bounds)."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(envelope, SafetyEnvelopeContract):
            raise TypeError("envelope must be a SafetyEnvelopeContract.")
        if envelope.tenant_id != expected_tenant_id:
            raise CyberPhysicalSimplexError("envelope.tenant_id mismatch against expected_tenant_id.")
        self._ensure_active_key()

        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="simplex:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=50) as settle:
            settle(50)

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
            existing = self._envelopes_by_tenant.get(expected_tenant_id, {}).get(envelope.envelope_id)

        _scan_simplex_buckets(
            [[envelope.envelope_id], [ax.axis_name for ax in envelope.axes]],
            registered_secrets=secrets_snap,
            context_label="SafetyEnvelopeContract",
        )

        is_relaxation = False
        if existing is not None:
            if envelope.max_sensor_staleness_ms > existing.max_sensor_staleness_ms:
                is_relaxation = True
            if (
                existing.intervention_mode == SimplexInterventionMode.FAIL_CLOSED_REJECT
                and envelope.intervention_mode == SimplexInterventionMode.FAIL_SAFE_FALLBACK
            ):
                is_relaxation = True
            old_axes = {ax.axis_name: ax for ax in existing.axes}
            new_axes = {ax.axis_name: ax for ax in envelope.axes}
            if set(old_axes) != set(new_axes):
                is_relaxation = True
            else:
                for ax_name, old_b in old_axes.items():
                    new_b = new_axes[ax_name]
                    if new_b.min_milli < old_b.min_milli or new_b.max_milli > old_b.max_milli:
                        is_relaxation = True
                    if new_b.max_slew_milli_per_step > old_b.max_slew_milli_per_step:
                        is_relaxation = True
                    if new_b.cbf_gamma_bps > old_b.cbf_gamma_bps:
                        is_relaxation = True
                    if new_b.safe_fallback_milli != old_b.safe_fallback_milli:
                        is_relaxation = True

        expected_payload: dict[str, object] | None = None
        if is_relaxation:
            if self._threshold_custody is None or not sealed_break_glass_receipt:
                raise CyberPhysicalSimplexError(
                    f"Relaxing SafetyEnvelopeContract '{envelope.envelope_id}' requires Shamir break-glass quorum."
                )
            expected_payload = {
                "axes": [
                    {
                        "axis_name": ax.axis_name,
                        "cbf_gamma_bps": ax.cbf_gamma_bps,
                        "max_milli": ax.max_milli,
                        "max_slew_milli_per_step": ax.max_slew_milli_per_step,
                        "min_milli": ax.min_milli,
                        "safe_fallback_milli": ax.safe_fallback_milli,
                    }
                    for ax in envelope.axes
                ],
                "envelope_id": envelope.envelope_id,
                "intervention_mode": envelope.intervention_mode.value,
                "max_sensor_staleness_ms": envelope.max_sensor_staleness_ms,
            }
            try:
                self._threshold_custody.verify_break_glass_receipt(
                    sealed_break_glass_receipt=sealed_break_glass_receipt,
                    expected_tenant_id=expected_tenant_id,
                    expected_action_name=SIMPLEX_ENVELOPE_RELAX_ACTION,
                    expected_action_payload=expected_payload,
                    consume_once=False,
                )
            except BreakGlassReceiptError as exc:
                raise CyberPhysicalSimplexError(f"Invalid Shamir break-glass receipt for Simplex relaxation: {exc}") from exc

        with self._lock:
            cur_existing = self._envelopes_by_tenant.get(expected_tenant_id, {}).get(envelope.envelope_id)
            if cur_existing is not existing:
                raise CyberPhysicalSimplexError(
                    f"Concurrent SafetyEnvelopeContract modification race detected on '{envelope.envelope_id}'; retry."
                )
            if expected_tenant_id not in self._envelopes_by_tenant and len(self._envelopes_by_tenant) >= MAX_TRACKED_TENANTS:
                raise CyberPhysicalSimplexError("Maximum tracked tenants reached in Simplex guard.")
            t_envs_existing = self._envelopes_by_tenant.get(expected_tenant_id)
            if (
                t_envs_existing is not None
                and envelope.envelope_id not in t_envs_existing
                and len(t_envs_existing) >= MAX_ENVELOPES_PER_TENANT
            ):
                raise CyberPhysicalSimplexError("Maximum safety envelopes reached for tenant.")

            if is_relaxation and self._threshold_custody is not None and sealed_break_glass_receipt and expected_payload is not None:
                try:
                    self._threshold_custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_name=SIMPLEX_ENVELOPE_RELAX_ACTION,
                        expected_action_payload=expected_payload,
                        consume_once=True,
                    )
                except BreakGlassReceiptError as exc:
                    raise CyberPhysicalSimplexError(
                        f"Invalid Shamir break-glass receipt for Simplex relaxation: {exc}"
                    ) from exc

            t_envs = self._envelopes_by_tenant.setdefault(expected_tenant_id, {})
            t_envs[envelope.envelope_id] = envelope

            self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="SIMPLEX_ENVELOPE_REGISTERED",
                details={
                    "axes": [ax.axis_name for ax in envelope.axes],
                    "envelope_id": envelope.envelope_id,
                    "intervention_mode": envelope.intervention_mode.value,
                    "is_relaxation": is_relaxation,
                    "max_sensor_staleness_ms": envelope.max_sensor_staleness_ms,
                },
            )
        return envelope

    def verify_or_clamp_actuation(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        envelope_id: str,
        session_id: str,
        tool_name: str,
        sensor_timestamp_ms: int,
        measured_state_milli: Mapping[str, int],
        proposed_setpoints_milli: Mapping[str, int],
        rationale_note: str = "",
    ) -> VerifiedSimplexActuation:
        """Check sensor freshness, polytope bounds, slew caps & CBF invariance; reject or clamp via Simplex baseline."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(envelope_id, "envelope_id")
        _validate_id(session_id, "session_id")
        _validate_id(tool_name, "tool_name")
        if not _is_strict_int(sensor_timestamp_ms) or sensor_timestamp_ms < 0:
            raise ValueError("sensor_timestamp_ms must be a non-negative integer.")
        if not isinstance(measured_state_milli, Mapping) or not isinstance(proposed_setpoints_milli, Mapping):
            raise TypeError("measured_state_milli and proposed_setpoints_milli must be mappings.")
        if not isinstance(rationale_note, str) or len(rationale_note) > 2_048 or "\x00" in rationale_note:
            raise ValueError("rationale_note must be a NUL-free string <= 2048 chars.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="simplex:actuate",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=60) as settle:
            settle(60)

        with self._lock:
            now_ms = self._now_ms_locked()
            env = self._envelopes_by_tenant.get(expected_tenant_id, {}).get(envelope_id)
            secrets_snap = tuple(self._registered_secrets)
            cur_epoch = self._simplex_epoch

        if env is None:
            raise CyberPhysicalSimplexError(f"Unknown SafetyEnvelopeContract '{envelope_id}'.")

        _scan_simplex_buckets(
            [
                [rationale_note],
                [str(k) for k in measured_state_milli.keys()],
                [str(k) for k in proposed_setpoints_milli.keys()],
            ],
            registered_secrets=secrets_snap,
            context_label=f"SimplexActuation:{tool_name}",
        )

        # Future sensor timestamp (> now_ms) or stale telemetry (> max_sensor_staleness_ms) fails closed!
        if sensor_timestamp_ms > now_ms or (now_ms - sensor_timestamp_ms) > env.max_sensor_staleness_ms:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"StaleSensorTelemetry:{envelope_id}")
            raise StaleSensorTelemetryError(
                f"Sensor telemetry age {now_ms - sensor_timestamp_ms}ms breaches [0, {env.max_sensor_staleness_ms}]ms freshness bound."
            )

        expected_axis_names = {ax.axis_name for ax in env.axes}
        if set(measured_state_milli.keys()) != expected_axis_names or set(proposed_setpoints_milli.keys()) != expected_axis_names:
            raise SafetyEnvelopeBreachError(
                f"Measured and proposed setpoints must specify exact envelope axes {sorted(expected_axis_names)}."
            )

        violations: list[str] = []
        approved: dict[str, int] = {}
        clean_measured: dict[str, int] = {}
        for ax in env.axes:
            cur_v = measured_state_milli[ax.axis_name]
            prop_v = proposed_setpoints_milli[ax.axis_name]
            if not _is_strict_int(cur_v) or not _is_strict_int(prop_v):
                raise TypeError(f"Axis '{ax.axis_name}' values must be strict integers (zero floats/bools).")
            clean_measured[ax.axis_name] = cur_v
            ok, reason = evaluate_axis_cbf_and_slew(ax, cur_v, prop_v)
            if ok:
                approved[ax.axis_name] = prop_v
            else:
                violations.append(reason)

        fallback_engaged = len(violations) > 0
        if fallback_engaged:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"SimplexEnvelopeViolation:{envelope_id}")
            if env.intervention_mode == SimplexInterventionMode.FAIL_CLOSED_REJECT:
                raise SafetyEnvelopeBreachError("; ".join(violations))
            approved = {ax.axis_name: compute_safe_baseline_step(ax, clean_measured[ax.axis_name]) for ax in env.axes}

        with self._lock:
            entry = self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="SIMPLEX_ACTUATION_VERIFIED",
                details={
                    "approved_setpoints_milli": approved,
                    "envelope_id": envelope_id,
                    "fallback_engaged": fallback_engaged,
                    "session_id": session_id,
                    "simplex_epoch": cur_epoch,
                    "tool_name": tool_name,
                    "violation_count": len(violations),
                },
            )
            proof_doc = {
                "actor_subject": claims.subject,
                "actor_token_id": claims.token_id,
                "approved_setpoints_milli": approved,
                "audit_entry_hash": entry.entry_hash,
                "audit_seq": entry.seq,
                "envelope_id": envelope_id,
                "fallback_engaged": fallback_engaged,
                "issued_at_ms": now_ms,
                "measured_state_milli": clean_measured,
                "session_id": session_id,
                "simplex_epoch": cur_epoch,
                "tenant_id": expected_tenant_id,
                "tool_name": tool_name,
            }
            sealed = self._keyring.seal(
                purpose=CYBER_PHYSICAL_SIMPLEX_PROOF_PURPOSE,
                payload=json.dumps(proof_doc, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            )

        return VerifiedSimplexActuation(
            tenant_id=expected_tenant_id,
            envelope_id=envelope_id,
            session_id=session_id,
            fallback_engaged=fallback_engaged,
            violation_reasons=tuple(violations),
            approved_setpoints_milli=MappingProxyType(dict(approved)),
            audit_seq=entry.seq,
            sealed_simplex_proof=sealed,
        )

    def verify_simplex_proof(
        self,
        *,
        sealed_simplex_proof: str,
        expected_tenant_id: str,
        expected_session_id: str,
        expected_tool_name: str,
        expected_actor_subject: str,
        expected_envelope_id: str | None = None,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally consume a single-use `guards:cyber-physical-simplex-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(expected_session_id, "expected_session_id")
        _validate_id(expected_tool_name, "expected_tool_name")
        if not isinstance(expected_actor_subject, str) or not expected_actor_subject:
            raise ValueError("expected_actor_subject must be a non-empty string.")
        if expected_envelope_id is not None:
            _validate_id(expected_envelope_id, "expected_envelope_id")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if not isinstance(sealed_simplex_proof, str) or not sealed_simplex_proof or len(sealed_simplex_proof) > 32_768:
            raise CyberPhysicalSimplexProofError("sealed_simplex_proof must be a non-empty string <= 32768 chars.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise CyberPhysicalSimplexProofError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_simplex_proof,
                expected_purpose=CYBER_PHYSICAL_SIMPLEX_PROOF_PURPOSE,
            )
            raw_text = raw_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_text, 16)
            doc = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CyberPhysicalSimplexProofError(f"Failed to authenticate Simplex safety proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise CyberPhysicalSimplexProofError("Decoded Simplex proof must be a JSON object.")

        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise CyberPhysicalSimplexProofError("Simplex proof tenant_id mismatch.")
        if doc.get("session_id") != expected_session_id:
            raise CyberPhysicalSimplexProofError("Simplex proof session_id mismatch.")
        if doc.get("tool_name") != expected_tool_name:
            raise CyberPhysicalSimplexProofError("Simplex proof tool_name mismatch (cross-tool splicing blocked).")
        if not hmac.compare_digest(str(doc.get("actor_subject", "")).encode("utf-8"), expected_actor_subject.encode("utf-8")):
            raise CyberPhysicalSimplexProofError("Simplex proof actor_subject mismatch.")
        if expected_envelope_id is not None and doc.get("envelope_id") != expected_envelope_id:
            raise CyberPhysicalSimplexProofError("Simplex proof envelope_id mismatch.")

        token_id = str(doc.get("actor_token_id", ""))
        if not token_id or self._policy.is_token_revoked(token_id):
            raise CyberPhysicalSimplexProofError("Actor token backing Simplex proof has been revoked.")

        audit_seq = doc.get("audit_seq")
        issued_ms = doc.get("issued_at_ms")
        proof_epoch = doc.get("simplex_epoch")
        if not _is_strict_int(audit_seq) or audit_seq <= 0:
            raise CyberPhysicalSimplexProofError("Invalid audit_seq in Simplex proof.")
        if not _is_strict_int(issued_ms) or issued_ms < 0:
            raise CyberPhysicalSimplexProofError("Invalid issued_at_ms in Simplex proof.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise CyberPhysicalSimplexProofError(f"Audit log integrity check failed during Simplex proof check: {exc}") from exc
        if audit_seq > len(entries):
            raise CyberPhysicalSimplexProofError("Simplex proof references unknown audit_seq.")
        ledger_entry = entries[audit_seq - 1]
        if (
            ledger_entry.action != "SIMPLEX_ACTUATION_VERIFIED"
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.entry_hash != doc.get("audit_entry_hash")
        ):
            raise CyberPhysicalSimplexProofError("Simplex proof ledger lineage verification failed.")

        with self._lock:
            now_ms = self._now_ms_locked()
            if proof_epoch != self._simplex_epoch:
                raise CyberPhysicalSimplexProofError("Simplex proof invalidated by simplex_epoch rotation.")
            if issued_ms > now_ms or now_ms - issued_ms > self._max_proof_age_ms:
                raise CyberPhysicalSimplexProofError("Simplex proof expired beyond max_proof_age_ms or future-dated.")

            live_env = self._envelopes_by_tenant.get(expected_tenant_id, {}).get(str(doc.get("envelope_id", "")))
            if live_env is None:
                raise CyberPhysicalSimplexProofError("Live SafetyEnvelopeContract missing for Simplex proof.")
            if bool(doc.get("fallback_engaged")) and live_env.intervention_mode == SimplexInterventionMode.FAIL_CLOSED_REJECT:
                raise CyberPhysicalSimplexProofError(
                    "Live SafetyEnvelopeContract tightened to FAIL_CLOSED_REJECT; fallback-clamped proof rejected."
                )
            app_map = doc.get("approved_setpoints_milli")
            meas_map = doc.get("measured_state_milli")
            live_axis_names = {ax.axis_name for ax in live_env.axes}
            if not isinstance(app_map, Mapping) or set(app_map.keys()) != live_axis_names:
                raise CyberPhysicalSimplexProofError("Invalid or mismatched approved_setpoints_milli in Simplex proof.")
            if not isinstance(meas_map, Mapping) or set(meas_map.keys()) != live_axis_names:
                raise CyberPhysicalSimplexProofError("Invalid or mismatched measured_state_milli in Simplex proof.")
            for ax in live_env.axes:
                val = app_map.get(ax.axis_name)
                cur_v = meas_map.get(ax.axis_name)
                if not _is_strict_int(val) or not _is_strict_int(cur_v) or not (ax.min_milli <= val <= ax.max_milli):
                    raise CyberPhysicalSimplexProofError(
                        f"Simplex proof setpoint on '{ax.axis_name}' breaches live tightened SafetyEnvelopeContract."
                    )
                if abs(val - cur_v) > ax.max_slew_milli_per_step:
                    raise CyberPhysicalSimplexProofError(
                        f"Simplex proof slew on '{ax.axis_name}' breaches live tightened max_slew_milli_per_step."
                    )
                if ax.min_milli <= cur_v <= ax.max_milli:
                    ok_live, reason_live = evaluate_axis_cbf_and_slew(ax, cur_v, val)
                    if not ok_live:
                        raise CyberPhysicalSimplexProofError(
                            f"Simplex proof on '{ax.axis_name}' breaches live tightened CBF/slew bound: {reason_live}"
                        )

            watermark = self._evicted_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            t_consumed = self._consumed_seqs_by_tenant.get(expected_tenant_id)
            if audit_seq <= watermark or (t_consumed is not None and audit_seq in t_consumed):
                raise CyberPhysicalSimplexProofError(f"Single-use Simplex proof replay detected (seq={audit_seq}).")

            if consume_once:
                if t_consumed is None:
                    if len(self._consumed_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise CyberPhysicalSimplexProofError("Maximum tracked tenants reached in proof replay cache.")
                    t_consumed = {}
                    self._consumed_seqs_by_tenant[expected_tenant_id] = t_consumed
                if len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    min_seq = min(t_consumed)
                    if audit_seq <= min_seq:
                        raise CyberPhysicalSimplexProofError("Out-of-order proof below bounded eviction watermark rejected.")
                    del t_consumed[min_seq]
                    if min_seq > watermark:
                        self._evicted_seq_watermark_by_tenant[expected_tenant_id] = min_seq
                t_consumed[audit_seq] = None

        return MappingProxyType(dict(doc))
