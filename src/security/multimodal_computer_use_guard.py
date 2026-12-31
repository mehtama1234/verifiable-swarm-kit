"""Phase 24 (North Star 15.0): Cryptographic Computer-Use, Browser-DOM & Multimodal Injection Guard.

Defeats browser-GUI clickjacking, invisible 1%-opacity CSS overlays, 1x1/off-viewport DOM traps,
zero-contrast hidden text, 50ms JavaScript TOCTOU overlay swaps between screenshot and mouse click,
and multimodal OCR / audio-ASR / aria-label prompt-injection & secret exfiltration:
1. Zero-Float Integer Viewport, Opacity, Contrast & Z-Index Visibility Gate (`DomElementObservation`):
   - Rejects or blocks interactive actions targeting elements with `opacity_bps < min_visible_opacity_bps`,
     `contrast_delta_milli < min_contrast_delta_milli`, dimensions smaller than `min_target_dim_px`,
     bounding boxes extending outside `(viewport_width_px, viewport_height_px)`, or `pointer_events_hidden`.
   - Rejects cross-origin `<iframe>` or higher-`z_index` transparent overlay elements overlapping the
     target element's `(x_px, y_px, width_px, height_px)` bounding box (`ClickjackOverlayBlockedError`).
2. Multimodal OCR / Audio-ASR / Accessibility Text Sanitization & 44-Engine Secret Scrubbing:
   - Scans every DOM element's visible text, `aria_label`, `alt_text`, image/PDF `ocr_transcript`, and
     voice/video `asr_transcript` across 6-pass HTML/URL unquoting, NFKD mark/`Cf`/Tag-stripped views,
     `kv_bucket` joins, and 4-offset URL-safe Base64 windows against prompt-injection worms and all
     registered runtime secrets (`MultimodalInjectionBlockedError`).
3. RFC 6962 Visible-DOM Merkle Action-to-Origin Binding (`security:computer-use-dom-v1`):
   - Commits all sanitized DOM elements in deterministic order into an RFC 6962 `0x00`/`0x01` SHA-256
     Merkle tree (`dom_tree_merkle_root`) paired with `viewport_sha256` and `origin_host`.
   - Requires the live pre-click `live_dom_tree_merkle_root` and `live_viewport_sha256` to match the
     observed snapshot (`DomToctouDesyncError`), defeating 50ms JavaScript popup swaps, and mints
     ledger-anchored single-use `security:computer-use-dom-v1` proofs with per-tenant minimum-sequence
     eviction watermarks and Shamir-guarded origin/visibility policy ratchets.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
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


COMPUTER_USE_DOM_PROOF_PURPOSE = "security:computer-use-dom-v1"
COMPUTER_USE_POLICY_RELAX_ACTION = "computer_use:policy_relaxation_v1"

BPS_DENOMINATOR = 10_000
MAX_TRACKED_TENANTS = 256
MAX_POLICIES_PER_TENANT = 256
MAX_DOM_ELEMENTS_PER_SNAPSHOT = 512
MAX_CONSUMED_PROOFS_PER_TENANT = 8_192
DEFAULT_MAX_PROOF_AGE_MS = 60_000

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_ALLOWED_UI_ACTIONS = frozenset({"CLICK", "TYPE", "SELECT", "SUBMIT", "SCROLL_READ"})
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class ComputerUseDomError(PermissionError):
    """Base fail-closed exception for browser-DOM, computer-use & multimodal observation guards."""


class ClickjackOverlayBlockedError(ComputerUseDomError):
    """Raised when an invisible, tiny, off-viewport, low-contrast, or cross-origin overlay targets UI actions."""


class MultimodalInjectionBlockedError(ComputerUseDomError):
    """Raised when DOM, aria-label, OCR, or ASR transcripts carry prompt-injection worms or runtime secrets."""


class DomToctouDesyncError(ComputerUseDomError):
    """Raised when the live DOM Merkle root or viewport digest changes between observation and UI action."""


class ComputerUseProofError(ComputerUseDomError):
    """Raised when a `security:computer-use-dom-v1` proof is forged, mismatched, expired, or replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_hex64(value: object, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or not all(ch in _HEX_CHARS for ch in value):
        raise ValueError(f"{label} must be canonical 64-character lowercase SHA-256 hex.")
    return value


def _validate_tenant_id(tenant_id: object, label: str = "expected_tenant_id") -> str:
    if not isinstance(tenant_id, str) or not _TENANT_RE.match(tenant_id):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._-]{{1,64}}$.")
    return tenant_id


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9][A-Za-z0-9._:-]{{1,63}}$.")
    return value


def _normalize_origin_host(host: object, label: str = "origin_host") -> str:
    if not isinstance(host, str) or not host or len(host) > 253:
        raise ValueError(f"{label} must be a non-empty hostname <= 253 chars.")
    norm = unicodedata.normalize("NFKC", host.strip()).casefold()
    if not _HOST_RE.match(norm):
        raise ValueError(f"{label} '{host!r}' is not a valid canonical DNS hostname.")
    for dns_label in norm.split("."):
        if dns_label.startswith("xn--"):
            raise ValueError(f"{label} '{host!r}' contains forbidden Punycode homograph label '{dns_label}'.")
    return norm


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ComputerUseProofError(f"Duplicate JSON key '{k}' rejected.")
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


def _probe_multimodal_text(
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
            raise MultimodalInjectionBlockedError(f"Forbidden control/Tag char blocked in {context_label}.")
        if unicodedata.category(ch) in ("Cf", "Cs"):
            raise MultimodalInjectionBlockedError(f"Forbidden Unicode Cf/surrogate char blocked in {context_label}.")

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
            raise MultimodalInjectionBlockedError(f"Registered runtime secret blocked in {context_label}.")
    for raw_b in raw_blobs:
        for _, _, sec_b in sec_variants:
            if sec_b in raw_b:
                raise MultimodalInjectionBlockedError(f"Encoded runtime secret blocked in {context_label}.")

    for idx, v in enumerate(views):
        if idx < 5:
            if _detect_prompt_poisoning(v) or _matches_normalized_injection(v):
                raise MultimodalInjectionBlockedError(f"Multimodal prompt-injection worm blocked in {context_label}.")
        elif len(v) >= 12 and _matches_normalized_injection(v):
            raise MultimodalInjectionBlockedError(f"Encoded multimodal prompt-injection blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v):
                raise MultimodalInjectionBlockedError(f"High-confidence credential blocked in {context_label}.")
        v_nows = _WS_RE.sub("", v)
        v_markless_nows = _WS_RE.sub("", _strip_marks_cf_and_nfkc(v))
        for sec, sec_nows, _ in sec_variants:
            if (sec in v) or (len(sec_nows) >= 6 and (sec_nows in v_nows or sec_nows in v_markless_nows)):
                raise MultimodalInjectionBlockedError(f"Registered runtime secret blocked in {context_label}.")


def _scan_multimodal_buckets(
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
            _probe_multimodal_text(item, registered_secrets=registered_secrets, context_label=context_label)
        if len(items) > 1:
            for ordering in (items, list(reversed(items)), sorted(items)):
                for sep in (" ", ""):
                    _probe_multimodal_text(
                        sep.join(ordering),
                        registered_secrets=registered_secrets,
                        context_label=context_label,
                    )


def _largest_power_of_two_less_than(n: int) -> int:
    p = 1
    while (p << 1) < n:
        p <<= 1
    return p


def _rfc6962_merkle_root(leaf_payloads: Sequence[bytes]) -> str:
    if not leaf_payloads:
        return hashlib.sha256(b"").hexdigest()
    leaves = [hashlib.sha256(b"\x00" + leaf).digest() for leaf in leaf_payloads]

    def _rec(lo: int, hi: int) -> bytes:
        span = hi - lo
        if span == 1:
            return leaves[lo]
        mid = lo + _largest_power_of_two_less_than(span)
        left = _rec(lo, mid)
        right = _rec(mid, hi)
        return hashlib.sha256(b"\x01" + left + right).digest()

    return _rec(0, len(leaves)).hex()


def _boxes_overlap(
    ax: int,
    ay: int,
    aw: int,
    ah: int,
    bx: int,
    by: int,
    bw: int,
    bh: int,
) -> bool:
    return (ax < bx + bw) and (ax + aw > bx) and (ay < by + bh) and (ay + ah > by)


@dataclass(frozen=True)
class ComputerUseSurfacePolicy:
    """Zero-float visibility, contrast, viewport, and origin policy for browser/GUI computer-use agents."""

    tenant_id: str
    policy_id: str
    allowed_origin_hosts: frozenset[str]
    min_visible_opacity_bps: int = 4_000
    min_contrast_delta_milli: int = 1_500
    min_target_dim_px: int = 12
    allow_cross_origin_subframes: bool = False
    allow_mutating_ui_actions: bool = True

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id, "tenant_id")
        _validate_id(self.policy_id, "policy_id")
        if not isinstance(self.allowed_origin_hosts, (frozenset, set, list, tuple)) or not self.allowed_origin_hosts:
            raise ValueError("allowed_origin_hosts must be a non-empty collection of hostnames.")
        norm_hosts = frozenset(_normalize_origin_host(h, "allowed_origin_hosts entry") for h in self.allowed_origin_hosts)
        object.__setattr__(self, "allowed_origin_hosts", norm_hosts)
        if not _is_strict_int(self.min_visible_opacity_bps) or not (1_000 <= self.min_visible_opacity_bps <= BPS_DENOMINATOR):
            raise ValueError("min_visible_opacity_bps must be an integer in [1000, 10000].")
        if not _is_strict_int(self.min_contrast_delta_milli) or not (200 <= self.min_contrast_delta_milli <= 21_000):
            raise ValueError("min_contrast_delta_milli must be an integer in [200, 21000].")
        if not _is_strict_int(self.min_target_dim_px) or not (4 <= self.min_target_dim_px <= 1_024):
            raise ValueError("min_target_dim_px must be an integer in [4, 1024].")
        if not isinstance(self.allow_cross_origin_subframes, bool):
            raise TypeError("allow_cross_origin_subframes must be a bool.")
        if not isinstance(self.allow_mutating_ui_actions, bool):
            raise TypeError("allow_mutating_ui_actions must be a bool.")


@dataclass(frozen=True)
class DomElementObservation:
    """Single observed browser/GUI DOM element with zero-float geometry, opacity, contrast & text."""

    element_id: str
    tag_name: str
    frame_origin_host: str
    x_px: int
    y_px: int
    width_px: int
    height_px: int
    z_index: int
    opacity_bps: int
    contrast_delta_milli: int
    visible_text: str = ""
    aria_label: str = ""
    alt_text: str = ""
    pointer_events_none: bool = False

    def __post_init__(self) -> None:
        _validate_id(self.element_id, "element_id")
        _validate_id(self.tag_name, "tag_name")
        object.__setattr__(self, "frame_origin_host", _normalize_origin_host(self.frame_origin_host, "frame_origin_host"))
        for fld in ("x_px", "y_px", "z_index"):
            val = getattr(self, fld)
            if not _is_strict_int(val) or abs(val) > 1_000_000:
                raise ValueError(f"{fld} must be an integer within [-1000000, 1000000].")
        for fld in ("width_px", "height_px"):
            val = getattr(self, fld)
            if not _is_strict_int(val) or val < 0 or val > 100_000:
                raise ValueError(f"{fld} must be a non-negative integer <= 100000.")
        if not _is_strict_int(self.opacity_bps) or not (0 <= self.opacity_bps <= BPS_DENOMINATOR):
            raise ValueError("opacity_bps must be an integer in [0, 10000].")
        if not _is_strict_int(self.contrast_delta_milli) or not (0 <= self.contrast_delta_milli <= 21_000):
            raise ValueError("contrast_delta_milli must be an integer in [0, 21000].")
        for tf in ("visible_text", "aria_label", "alt_text"):
            tv = getattr(self, tf)
            if not isinstance(tv, str) or len(tv) > 4_096 or "\x00" in tv:
                raise ValueError(f"{tf} must be a NUL-free string <= 4096 chars.")
        if not isinstance(self.pointer_events_none, bool):
            raise TypeError("pointer_events_none must be a bool.")

    def canonical_leaf_bytes(self) -> bytes:
        doc = {
            "alt_text": self.alt_text,
            "aria_label": self.aria_label,
            "contrast_delta_milli": self.contrast_delta_milli,
            "element_id": self.element_id,
            "frame_origin_host": self.frame_origin_host,
            "height_px": self.height_px,
            "opacity_bps": self.opacity_bps,
            "pointer_events_none": self.pointer_events_none,
            "tag_name": self.tag_name.lower(),
            "visible_text": self.visible_text,
            "width_px": self.width_px,
            "x_px": self.x_px,
            "y_px": self.y_px,
            "z_index": self.z_index,
        }
        return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True)
class VerifiedComputerUseAction:
    """Sealed single-use proof outcome for a verified browser/GUI/multimodal action."""

    tenant_id: str
    policy_id: str
    session_id: str
    origin_host: str
    target_element_id: str
    action_kind: str
    dom_tree_merkle_root: str
    viewport_sha256: str
    audit_seq: int
    sealed_computer_use_proof: str


class CryptographicComputerUseDomGuard:
    """Zero-float computer-use DOM visibility, anti-clickjacking, OCR/ASR & TOCTOU origin guard."""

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
        self._surface_epoch = 1
        self._registered_secrets: list[str] = []
        self._policies_by_tenant: dict[str, dict[str, ComputerUseSurfacePolicy]] = {}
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
            raise KeyLifecycleError("CryptographicComputerUseDomGuard requires an ACTIVE key in CryptoAgileKeyRing.")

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

    def rotate_computer_use_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        with self._lock:
            if invalidate_previous_epochs:
                self._surface_epoch += 1
            return self._surface_epoch

    def register_surface_policy(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy: ComputerUseSurfacePolicy,
        sealed_break_glass_receipt: str | None = None,
    ) -> ComputerUseSurfacePolicy:
        """Register or monotonically tighten a browser/GUI surface policy (Shamir required to relax)."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(policy, ComputerUseSurfacePolicy):
            raise TypeError("policy must be a ComputerUseSurfacePolicy.")
        if policy.tenant_id != expected_tenant_id:
            raise ComputerUseDomError("policy.tenant_id mismatch against expected_tenant_id.")
        self._ensure_active_key()

        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="computer_use:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=50) as settle:
            settle(50)

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
        _scan_multimodal_buckets(
            [sorted(policy.allowed_origin_hosts), [policy.policy_id]],
            registered_secrets=secrets_snap,
            context_label="ComputerUseSurfacePolicy",
        )

        with self._lock:
            t_map = self._policies_by_tenant.get(expected_tenant_id)
            existing = t_map.get(policy.policy_id) if t_map is not None else None

        is_relaxation = False
        if existing is not None:
            if not policy.allowed_origin_hosts.issubset(existing.allowed_origin_hosts):
                is_relaxation = True
            if policy.min_visible_opacity_bps < existing.min_visible_opacity_bps:
                is_relaxation = True
            if policy.min_contrast_delta_milli < existing.min_contrast_delta_milli:
                is_relaxation = True
            if policy.min_target_dim_px < existing.min_target_dim_px:
                is_relaxation = True
            if policy.allow_cross_origin_subframes and not existing.allow_cross_origin_subframes:
                is_relaxation = True
            if policy.allow_mutating_ui_actions and not existing.allow_mutating_ui_actions:
                is_relaxation = True

        expected_payload: dict[str, object] | None = None
        if is_relaxation:
            if self._threshold_custody is None or not sealed_break_glass_receipt:
                raise ComputerUseDomError(
                    f"Relaxing ComputerUseSurfacePolicy '{policy.policy_id}' requires a Shamir break-glass receipt."
                )
            expected_payload = {
                "allow_cross_origin_subframes": policy.allow_cross_origin_subframes,
                "allow_mutating_ui_actions": policy.allow_mutating_ui_actions,
                "allowed_origin_hosts": sorted(policy.allowed_origin_hosts),
                "min_contrast_delta_milli": policy.min_contrast_delta_milli,
                "min_target_dim_px": policy.min_target_dim_px,
                "min_visible_opacity_bps": policy.min_visible_opacity_bps,
                "policy_id": policy.policy_id,
            }
            try:
                self._threshold_custody.verify_break_glass_receipt(
                    sealed_break_glass_receipt=sealed_break_glass_receipt,
                    expected_tenant_id=expected_tenant_id,
                    expected_action_name=COMPUTER_USE_POLICY_RELAX_ACTION,
                    expected_action_payload=expected_payload,
                    consume_once=False,
                )
            except BreakGlassReceiptError as exc:
                raise ComputerUseDomError(f"Invalid Shamir break-glass receipt for surface relaxation: {exc}") from exc

        with self._lock:
            cur_existing = self._policies_by_tenant.get(expected_tenant_id, {}).get(policy.policy_id)
            if cur_existing is not existing:
                raise ComputerUseDomError(
                    f"Concurrent ComputerUseSurfacePolicy modification race detected on '{policy.policy_id}'; retry."
                )
            if expected_tenant_id not in self._policies_by_tenant and len(self._policies_by_tenant) >= MAX_TRACKED_TENANTS:
                raise ComputerUseDomError("Maximum tracked tenants reached in CryptographicComputerUseDomGuard.")
            t_pols_existing = self._policies_by_tenant.get(expected_tenant_id)
            if (
                t_pols_existing is not None
                and policy.policy_id not in t_pols_existing
                and len(t_pols_existing) >= MAX_POLICIES_PER_TENANT
            ):
                raise ComputerUseDomError("Maximum computer-use policies reached for tenant.")

            if is_relaxation and self._threshold_custody is not None and sealed_break_glass_receipt and expected_payload is not None:
                try:
                    self._threshold_custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_name=COMPUTER_USE_POLICY_RELAX_ACTION,
                        expected_action_payload=expected_payload,
                        consume_once=True,
                    )
                except BreakGlassReceiptError as exc:
                    raise ComputerUseDomError(
                        f"Invalid Shamir break-glass receipt for surface relaxation: {exc}"
                    ) from exc

            t_pols = self._policies_by_tenant.setdefault(expected_tenant_id, {})
            t_pols[policy.policy_id] = policy

            self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="COMPUTER_USE_POLICY_REGISTERED",
                details={
                    "allowed_origin_hosts": sorted(policy.allowed_origin_hosts),
                    "is_relaxation": is_relaxation,
                    "min_contrast_delta_milli": policy.min_contrast_delta_milli,
                    "min_target_dim_px": policy.min_target_dim_px,
                    "min_visible_opacity_bps": policy.min_visible_opacity_bps,
                    "policy_id": policy.policy_id,
                },
            )
        return policy

    def verify_and_bind_ui_action(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy_id: str,
        session_id: str,
        tool_name: str,
        origin_host: str,
        viewport_width_px: int,
        viewport_height_px: int,
        viewport_sha256: str,
        dom_elements: Sequence[DomElementObservation],
        target_element_id: str,
        action_kind: str,
        typed_text: str = "",
        ocr_transcript: str = "",
        asr_transcript: str = "",
        live_dom_tree_merkle_root: str | None = None,
        live_viewport_sha256: str | None = None,
    ) -> VerifiedComputerUseAction:
        """Validate DOM visibility/overlays, multimodal transcripts, and TOCTOU DOM root before minting UI proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(policy_id, "policy_id")
        _validate_id(session_id, "session_id")
        _validate_id(tool_name, "tool_name")
        norm_origin = _normalize_origin_host(origin_host, "origin_host")
        _validate_hex64(viewport_sha256, "viewport_sha256")
        _validate_id(target_element_id, "target_element_id")
        if not isinstance(action_kind, str) or action_kind not in _ALLOWED_UI_ACTIONS:
            raise ValueError(f"action_kind must be one of {sorted(_ALLOWED_UI_ACTIONS)}.")
        if not _is_strict_int(viewport_width_px) or not (64 <= viewport_width_px <= 16_384):
            raise ValueError("viewport_width_px must be an integer in [64, 16384].")
        if not _is_strict_int(viewport_height_px) or not (64 <= viewport_height_px <= 16_384):
            raise ValueError("viewport_height_px must be an integer in [64, 16384].")
        for s_lbl, s_val in (
            ("typed_text", typed_text),
            ("ocr_transcript", ocr_transcript),
            ("asr_transcript", asr_transcript),
        ):
            if not isinstance(s_val, str) or len(s_val) > 8_192 or "\x00" in s_val:
                raise ValueError(f"{s_lbl} must be a NUL-free string <= 8192 chars.")
        if (
            not isinstance(dom_elements, Sequence)
            or isinstance(dom_elements, (str, bytes))
            or not dom_elements
            or len(dom_elements) > MAX_DOM_ELEMENTS_PER_SNAPSHOT
        ):
            raise ValueError(f"dom_elements must contain 1..{MAX_DOM_ELEMENTS_PER_SNAPSHOT} DomElementObservation items.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="computer_use:act",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=75) as settle:
            settle(75)

        with self._lock:
            pol = self._policies_by_tenant.get(expected_tenant_id, {}).get(policy_id)
            secrets_snap = tuple(self._registered_secrets)
            cur_epoch = self._surface_epoch
            now_ms = self._now_ms_locked()

        if pol is None:
            raise ComputerUseDomError(f"Unknown ComputerUseSurfacePolicy '{policy_id}' for tenant '{expected_tenant_id}'.")
        if norm_origin not in pol.allowed_origin_hosts:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"DisallowedBrowserOrigin:{norm_origin}")
            raise ClickjackOverlayBlockedError(f"Disallowed top-level browser origin '{norm_origin}'.")
        if action_kind != "SCROLL_READ" and not pol.allow_mutating_ui_actions:
            raise ClickjackOverlayBlockedError(
                f"Policy '{policy_id}' forbids mutating UI action '{action_kind}' (SCROLL_READ only)."
            )

        by_id: dict[str, DomElementObservation] = {}
        scan_buckets: list[list[str]] = [
            [typed_text, ocr_transcript, asr_transcript],
            [ocr_transcript, asr_transcript, typed_text],
        ]
        input_order_dom_stream: list[str] = []
        for elem in dom_elements:
            if not isinstance(elem, DomElementObservation):
                raise TypeError("All dom_elements entries must be DomElementObservation instances.")
            if elem.element_id in by_id:
                raise ValueError(f"Duplicate DomElementObservation element_id '{elem.element_id}'.")
            by_id[elem.element_id] = elem
            # Test all 3 cyclic rotations (plus reverse inside _scan_multimodal_buckets => all 6 permutations of 3 text fields!)
            scan_buckets.append([elem.element_id])
            scan_buckets.append([elem.visible_text, elem.aria_label, elem.alt_text])
            scan_buckets.append([elem.aria_label, elem.alt_text, elem.visible_text])
            scan_buckets.append([elem.alt_text, elem.visible_text, elem.aria_label])
            for piece in (elem.visible_text, elem.aria_label, elem.alt_text):
                if piece:
                    input_order_dom_stream.append(piece)

        sorted_dom_stream: list[str] = []
        for eid in sorted(by_id):
            e_cur = by_id[eid]
            for piece in (e_cur.visible_text, e_cur.aria_label, e_cur.alt_text):
                if piece:
                    sorted_dom_stream.append(piece)

        # Cross-element sibling `<span>` & cross-channel (DOM + OCR/ASR/typed_text) stream buckets
        if input_order_dom_stream:
            scan_buckets.append(input_order_dom_stream)
        if sorted_dom_stream and sorted_dom_stream != input_order_dom_stream:
            scan_buckets.append(sorted_dom_stream)
        cross_channel = [s for s in (*input_order_dom_stream, ocr_transcript, asr_transcript, typed_text) if s]
        if len(cross_channel) > 1:
            scan_buckets.append(cross_channel)

        try:
            _scan_multimodal_buckets(
                scan_buckets,
                registered_secrets=secrets_snap,
                context_label=f"ComputerUseSnapshot:{tool_name}",
            )
        except MultimodalInjectionBlockedError:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"MultimodalInjectionBlocked:{tool_name}")
            raise

        target = by_id.get(target_element_id)
        if target is None:
            raise ClickjackOverlayBlockedError(f"Target element '{target_element_id}' missing from observed DOM.")

        if target.frame_origin_host != norm_origin:
            if not pol.allow_cross_origin_subframes or target.frame_origin_host not in pol.allowed_origin_hosts:
                self._containment.record_tenant_anomaly(expected_tenant_id, f"CrossOriginTarget:{target.frame_origin_host}")
                raise ClickjackOverlayBlockedError(
                    f"Target '{target_element_id}' resides in untrusted/cross-origin frame '{target.frame_origin_host}'."
                )
        if target.pointer_events_none:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"PointerEventsNoneTarget:{target_element_id}")
            raise ClickjackOverlayBlockedError(f"Target '{target_element_id}' has pointer_events_none=True.")
        if target.opacity_bps < pol.min_visible_opacity_bps:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"LowOpacityClickjack:{target.opacity_bps}")
            raise ClickjackOverlayBlockedError(
                f"Target '{target_element_id}' opacity {target.opacity_bps} bps < {pol.min_visible_opacity_bps} bps floor."
            )
        if target.contrast_delta_milli < pol.min_contrast_delta_milli:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"ZeroContrastDomTrap:{target.contrast_delta_milli}")
            raise ClickjackOverlayBlockedError(
                f"Target '{target_element_id}' contrast {target.contrast_delta_milli} < {pol.min_contrast_delta_milli} floor."
            )
        if target.width_px < pol.min_target_dim_px or target.height_px < pol.min_target_dim_px:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"PixelTrapTarget:{target_element_id}")
            raise ClickjackOverlayBlockedError(
                f"Target '{target_element_id}' ({target.width_px}x{target.height_px}px) smaller than {pol.min_target_dim_px}px."
            )
        if (
            target.x_px < 0
            or target.y_px < 0
            or (target.x_px + target.width_px) > viewport_width_px
            or (target.y_px + target.height_px) > viewport_height_px
        ):
            self._containment.record_tenant_anomaly(expected_tenant_id, f"OffViewportTarget:{target_element_id}")
            raise ClickjackOverlayBlockedError(f"Target '{target_element_id}' extends outside viewport bounds.")

        # Reject ANY overlapping higher/equal-z-index click-intercepting element, cross-origin overlay,
        # OR visible `pointer-events: none` bait-and-switch lure cover!
        for other in by_id.values():
            if other.element_id == target.element_id or other.width_px == 0 or other.height_px == 0:
                continue
            if not _boxes_overlap(
                target.x_px,
                target.y_px,
                target.width_px,
                target.height_px,
                other.x_px,
                other.y_px,
                other.width_px,
                other.height_px,
            ):
                continue
            if other.z_index >= target.z_index:
                if other.frame_origin_host != target.frame_origin_host or other.frame_origin_host not in pol.allowed_origin_hosts:
                    self._containment.record_tenant_anomaly(
                        expected_tenant_id, f"CrossOriginClickjackOverlay:{other.element_id}"
                    )
                    raise ClickjackOverlayBlockedError(
                        f"Cross-origin element '{other.element_id}' ({other.frame_origin_host}) overlaps '{target.element_id}'."
                    )
                if not other.pointer_events_none:
                    self._containment.record_tenant_anomaly(
                        expected_tenant_id, f"OccludingOverlayTrap:{other.element_id}"
                    )
                    raise ClickjackOverlayBlockedError(
                        f"Overlapping element '{other.element_id}' (z={other.z_index}, opacity={other.opacity_bps} bps) occludes/intercepts '{target.element_id}'."
                    )
                if other.opacity_bps > 0:
                    self._containment.record_tenant_anomaly(
                        expected_tenant_id, f"PointerEventsNoneVisualLure:{other.element_id}"
                    )
                    raise ClickjackOverlayBlockedError(
                        f"Visible pointer_events_none cover '{other.element_id}' ({other.opacity_bps} bps) masks '{target.element_id}'."
                    )

        ordered_elements = [by_id[eid] for eid in sorted(by_id)]
        dom_merkle_root = _rfc6962_merkle_root([e.canonical_leaf_bytes() for e in ordered_elements])

        if live_dom_tree_merkle_root is not None:
            _validate_hex64(live_dom_tree_merkle_root, "live_dom_tree_merkle_root")
            if not hmac.compare_digest(live_dom_tree_merkle_root.encode("ascii"), dom_merkle_root.encode("ascii")):
                self._containment.record_tenant_anomaly(expected_tenant_id, f"DomToctouRootMismatch:{tool_name}")
                raise DomToctouDesyncError("Live DOM Merkle root mutated between screenshot and UI action (TOCTOU).")
        if live_viewport_sha256 is not None:
            _validate_hex64(live_viewport_sha256, "live_viewport_sha256")
            if not hmac.compare_digest(live_viewport_sha256.encode("ascii"), viewport_sha256.encode("ascii")):
                self._containment.record_tenant_anomaly(expected_tenant_id, f"ViewportToctouMismatch:{tool_name}")
                raise DomToctouDesyncError("Live viewport digest mutated between screenshot and UI action (TOCTOU).")

        typed_text_sha256 = hashlib.sha256(typed_text.encode("utf-8")).hexdigest()

        with self._lock:
            entry = self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="COMPUTER_USE_UI_ACTION_VERIFIED",
                details={
                    "action_kind": action_kind,
                    "dom_tree_merkle_root": dom_merkle_root,
                    "origin_host": norm_origin,
                    "policy_id": policy_id,
                    "session_id": session_id,
                    "surface_epoch": cur_epoch,
                    "target_element_id": target_element_id,
                    "tool_name": tool_name,
                    "typed_text_sha256": typed_text_sha256,
                    "viewport_sha256": viewport_sha256,
                },
            )
            proof_doc = {
                "action_kind": action_kind,
                "actor_subject": claims.subject,
                "actor_token_id": claims.token_id,
                "audit_entry_hash": entry.entry_hash,
                "audit_seq": entry.seq,
                "dom_tree_merkle_root": dom_merkle_root,
                "issued_at_ms": now_ms,
                "origin_host": norm_origin,
                "policy_id": policy_id,
                "session_id": session_id,
                "surface_epoch": cur_epoch,
                "target_contrast_delta_milli": target.contrast_delta_milli,
                "target_element_id": target_element_id,
                "target_frame_origin_host": target.frame_origin_host,
                "target_height_px": target.height_px,
                "target_opacity_bps": target.opacity_bps,
                "target_width_px": target.width_px,
                "tenant_id": expected_tenant_id,
                "tool_name": tool_name,
                "typed_text_sha256": typed_text_sha256,
                "viewport_sha256": viewport_sha256,
            }
            sealed = self._keyring.seal(
                purpose=COMPUTER_USE_DOM_PROOF_PURPOSE,
                payload=json.dumps(proof_doc, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            )

        return VerifiedComputerUseAction(
            tenant_id=expected_tenant_id,
            policy_id=policy_id,
            session_id=session_id,
            origin_host=norm_origin,
            target_element_id=target_element_id,
            action_kind=action_kind,
            dom_tree_merkle_root=dom_merkle_root,
            viewport_sha256=viewport_sha256,
            audit_seq=entry.seq,
            sealed_computer_use_proof=sealed,
        )

    def verify_computer_use_proof(
        self,
        *,
        sealed_computer_use_proof: str,
        expected_tenant_id: str,
        expected_session_id: str,
        expected_tool_name: str,
        expected_actor_subject: str,
        expected_policy_id: str | None = None,
        tool_is_mutating: bool = False,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally consume a single-use `security:computer-use-dom-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(expected_session_id, "expected_session_id")
        _validate_id(expected_tool_name, "expected_tool_name")
        if not isinstance(expected_actor_subject, str) or not expected_actor_subject:
            raise ValueError("expected_actor_subject must be a non-empty string.")
        if expected_policy_id is not None:
            _validate_id(expected_policy_id, "expected_policy_id")
        if not isinstance(tool_is_mutating, bool):
            raise TypeError("tool_is_mutating must be a bool.")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if not isinstance(sealed_computer_use_proof, str) or not sealed_computer_use_proof or len(sealed_computer_use_proof) > 32_768:
            raise ComputerUseProofError("sealed_computer_use_proof must be a non-empty string <= 32768 chars.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise ComputerUseProofError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_computer_use_proof,
                expected_purpose=COMPUTER_USE_DOM_PROOF_PURPOSE,
            )
            raw_text = raw_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_text, 16)
            doc = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ComputerUseProofError(f"Failed to authenticate computer-use DOM proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise ComputerUseProofError("Decoded computer-use proof must be a JSON object.")

        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise ComputerUseProofError("Computer-use proof tenant_id mismatch.")
        if doc.get("session_id") != expected_session_id:
            raise ComputerUseProofError("Computer-use proof session_id mismatch.")
        if doc.get("tool_name") != expected_tool_name:
            raise ComputerUseProofError("Computer-use proof tool_name mismatch (cross-tool splicing blocked).")
        if not hmac.compare_digest(str(doc.get("actor_subject", "")).encode("utf-8"), expected_actor_subject.encode("utf-8")):
            raise ComputerUseProofError("Computer-use proof actor_subject mismatch.")
        if expected_policy_id is not None and doc.get("policy_id") != expected_policy_id:
            raise ComputerUseProofError("Computer-use proof policy_id mismatch.")

        token_id = str(doc.get("actor_token_id", ""))
        if not token_id or self._policy.is_token_revoked(token_id):
            raise ComputerUseProofError("Actor token backing computer-use proof has been revoked.")

        audit_seq = doc.get("audit_seq")
        issued_ms = doc.get("issued_at_ms")
        proof_epoch = doc.get("surface_epoch")
        if not _is_strict_int(audit_seq) or audit_seq <= 0:
            raise ComputerUseProofError("Invalid audit_seq in computer-use proof.")
        if not _is_strict_int(issued_ms) or issued_ms < 0:
            raise ComputerUseProofError("Invalid issued_at_ms in computer-use proof.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise ComputerUseProofError(f"Audit log integrity check failed during computer-use proof verification: {exc}") from exc
        if audit_seq > len(entries):
            raise ComputerUseProofError("Computer-use proof references unknown audit_seq.")
        ledger_entry = entries[audit_seq - 1]
        if (
            ledger_entry.action != "COMPUTER_USE_UI_ACTION_VERIFIED"
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.entry_hash != doc.get("audit_entry_hash")
        ):
            raise ComputerUseProofError("Computer-use proof ledger lineage verification failed.")

        with self._lock:
            now_ms = self._now_ms_locked()
            if proof_epoch != self._surface_epoch:
                raise ComputerUseProofError("Computer-use proof invalidated by surface_epoch rotation.")
            if issued_ms > now_ms or now_ms - issued_ms > self._max_proof_age_ms:
                raise ComputerUseProofError("Computer-use proof expired beyond max_proof_age_ms or future-dated.")
            live_pol = self._policies_by_tenant.get(expected_tenant_id, {}).get(str(doc.get("policy_id", "")))
            proof_origin = str(doc.get("origin_host", ""))
            if live_pol is None or proof_origin not in live_pol.allowed_origin_hosts:
                raise ComputerUseProofError("Live ComputerUseSurfacePolicy revoked or disallowed proof origin_host.")
            proof_action_kind = str(doc.get("action_kind", ""))
            if tool_is_mutating and proof_action_kind == "SCROLL_READ":
                raise ComputerUseProofError(
                    "Read-only SCROLL_READ computer-use proof cannot authorize a mutating governed tool."
                )
            if (tool_is_mutating or proof_action_kind != "SCROLL_READ") and not live_pol.allow_mutating_ui_actions:
                raise ComputerUseProofError("Live ComputerUseSurfacePolicy forbids mutating UI actions.")

            t_frame = str(doc.get("target_frame_origin_host", proof_origin))
            if t_frame not in live_pol.allowed_origin_hosts or (
                t_frame != proof_origin and not live_pol.allow_cross_origin_subframes
            ):
                raise ComputerUseProofError("Live ComputerUseSurfacePolicy forbids cross-origin target subframe.")
            t_op = doc.get("target_opacity_bps")
            t_ct = doc.get("target_contrast_delta_milli")
            t_w = doc.get("target_width_px")
            t_h = doc.get("target_height_px")
            if (
                not _is_strict_int(t_op)
                or not _is_strict_int(t_ct)
                or not _is_strict_int(t_w)
                or not _is_strict_int(t_h)
                or t_op < live_pol.min_visible_opacity_bps
                or t_ct < live_pol.min_contrast_delta_milli
                or t_w < live_pol.min_target_dim_px
                or t_h < live_pol.min_target_dim_px
            ):
                raise ComputerUseProofError(
                    "Computer-use proof target visibility/dimension metrics breach live tightened surface policy."
                )

            watermark = self._evicted_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            t_consumed = self._consumed_seqs_by_tenant.get(expected_tenant_id)
            if audit_seq <= watermark or (t_consumed is not None and audit_seq in t_consumed):
                raise ComputerUseProofError(f"Single-use computer-use proof replay detected (seq={audit_seq}).")

            if consume_once:
                if t_consumed is None:
                    if len(self._consumed_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise ComputerUseProofError("Maximum tracked tenants reached in proof replay cache.")
                    t_consumed = {}
                    self._consumed_seqs_by_tenant[expected_tenant_id] = t_consumed
                if len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    min_seq = min(t_consumed)
                    if audit_seq <= min_seq:
                        raise ComputerUseProofError("Out-of-order proof below bounded eviction watermark rejected.")
                    del t_consumed[min_seq]
                    if min_seq > watermark:
                        self._evicted_seq_watermark_by_tenant[expected_tenant_id] = min_seq
                t_consumed[audit_seq] = None

        return MappingProxyType(dict(doc))
