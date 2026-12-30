"""Phase 23 (North Star 14.0): Cryptographic Multi-Tenant KV-Cache & Prefix-Sharing Side-Channel Isolation Guard.

Defeats GPU/VRAM prefix KV-cache bleed (`LeftoverLocals` CVE-2023-4969), cross-tenant/cross-principal/cross-clearance
prefix-sharing timing side-channel oracles, untrusted-to-trusted prompt-lock cache contamination, stale revoked-token /
rotated-model KV reuse, and post-erasure GDPR Right-to-Be-Forgotten warm KV-cache resurrection:
1. HKDF-SHA512 Domain-Separated `kvblk1` Prefix Keys (`derive_isolated_kv_block_key`, `materialize_kv_prefix_block`):
   - Derives a 256-bit HKDF-SHA512 isolated cache key bound to `(tenant_id, principal_subject_or_shared,
     int(clearance_tier), model_id, model_pin_generation, dataset_id, dataset_pin_generation, mutating_tools_locked,
     kv_epoch, prefix_tokens_sha256)`.
   - Eliminates cross-tenant, cross-principal, cross-clearance, and untrusted-lock timing side-channel probes while
     storing volatile `bytearray(32)` key buffers zeroized in place upon eviction, expiry, or GDPR erasure.
2. Worker VRAM Page-Integrity Receipts (`kvrec1`) & Live Revocation / GDPR Tombstone Barrier (`verify_kv_prefix_reuse`):
   - Verifies HKDF-authenticated `kvrec1.<payload_b64>.<mac_b64>` receipts binding `kv_state_commitment_sha256` to
     `(session_id, tool_name, block_handle_id)` so dirty/unzeroized GPU VRAM pages fail closed before inference reuse.
   - Re-evaluates live `PolicyEngine.is_token_revoked(owner_token_id)` AND live `CryptographicErasureLifecycleGuard`
     `(tombstone_gen, max_valid_gen)` bounds across NFKC+casefold HKDF-blinded subjects on BOTH cache reuse AND
     single-use `security:kv-cache-isolation-v1` proof consumption!
"""

from __future__ import annotations

import base64
from collections import OrderedDict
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
from src.security.policy import PolicyEngine
from src.security.threshold_custody import BreakGlassReceiptError, ThresholdCustodyCeremonyBroker
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


KV_CACHE_ISOLATION_PROOF_PURPOSE = "security:kv-cache-isolation-v1"
KV_CACHE_POLICY_RELAX_ACTION = "kv_cache:policy_relaxation_v1"
KV_RECEIPT_PREFIX = "kvrec1"

MAX_TRACKED_TENANTS = 256
MAX_BLOCKS_PER_TENANT_HARD_CAP = 2_048
MAX_SUBJECTS_PER_KV_BLOCK = 128
MAX_CONSUMED_KV_RECEIPT_NONCES_PER_TENANT = 16_384
DEFAULT_MAX_PROOF_AGE_MS = 120_000

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_CANONICAL_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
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


class KvCacheClearanceTier(IntEnum):
    """Monotonic confidentiality/isolation tiers for prefix KV-cache partitions."""

    PUBLIC_UNTRUSTED = 10
    INTERNAL_TENANT = 20
    CONFIDENTIAL_PII = 30
    SOVEREIGN_RESTRICTED = 40


class KvCacheIsolationError(PermissionError):
    """Base fail-closed exception for multi-tenant KV-cache & prefix-sharing side-channel isolation."""


class KvCacheBleedBlockedError(KvCacheIsolationError):
    """Raised on cross-tenant, cross-principal, cross-clearance, lock-mismatch, or LeftoverLocals VRAM integrity bleed."""


class KvCacheGdprContaminationError(KvCacheIsolationError):
    """Raised when a KV-cache prefix contains a shredded GDPR tombstone subject or unissued future key generation."""


class KvCacheStaleLineageError(KvCacheIsolationError):
    """Raised when a KV-cache block references a revoked owner token, expired TTL, or rotated model/dataset pin."""


class KvCacheProofError(KvCacheIsolationError):
    """Raised when a `security:kv-cache-isolation-v1` proof is forged, contaminated, expired, or replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _validate_hex64(value: object, label: str) -> str:
    if not _is_hex64(value):
        raise ValueError(f"{label} must be canonical 64-character lowercase SHA-256 hex.")
    return str(value)


def _validate_tenant_id(tenant_id: object, label: str = "expected_tenant_id") -> str:
    if not isinstance(tenant_id, str) or not _TENANT_RE.match(tenant_id):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._-]{{1,64}}$.")
    return tenant_id


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9][A-Za-z0-9._:-]{{1,63}}$.")
    return value


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode_canonical(token: str, label: str) -> bytes:
    if not isinstance(token, str) or not token or not _CANONICAL_B64URL_RE.match(token) or len(token) % 4 == 1:
        raise KvCacheBleedBlockedError(f"Non-canonical base64url segment in {label}.")
    pad = "=" * ((4 - (len(token) % 4)) % 4)
    raw = base64.urlsafe_b64decode((token + pad).encode("ascii"))
    if _b64url_encode(raw) != token:
        raise KvCacheBleedBlockedError(f"Non-canonical padding/bits in {label}.")
    return raw


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise KvCacheIsolationError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _normalize_subject_for_blinding(raw_subject_id: object) -> str:
    if not isinstance(raw_subject_id, str):
        raise ValueError("subject_id must be a string.")
    trimmed = raw_subject_id.strip()
    if not trimmed or len(trimmed) > 128:
        raise ValueError("subject_id must be 1..128 non-whitespace chars.")
    for ch in trimmed:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or (0xE0000 <= code <= 0xE007F):
            raise ValueError("subject_id contains forbidden control or Unicode Tag characters.")
        if unicodedata.category(ch) in ("Cf", "Cs"):
            raise ValueError("subject_id contains forbidden Unicode Cf/surrogate characters.")
    folded = unicodedata.normalize("NFKC", trimmed).casefold()
    if not folded or any(unicodedata.category(c) in ("Cf", "Cs") or ord(c) < 0x20 for c in folded):
        raise ValueError("Normalized subject_id is empty or contains control characters.")
    return folded


def _unquote_and_unescape_fixed_point(text: str, *, max_passes: int = 6) -> str:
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


def _decode_possible_b64_blobs(blob: str) -> tuple[list[str], list[bytes]]:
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


def _probe_text_for_secrets_and_worms(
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
            raise KvCacheIsolationError(f"Forbidden control/Tag character blocked in {context_label}.")
        if unicodedata.category(ch) in ("Cf", "Cs"):
            raise KvCacheIsolationError(f"Forbidden Unicode Cf/surrogate character blocked in {context_label}.")

    unquoted = _unquote_and_unescape_fixed_point(text)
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
        for nibble_shift in (0, 1):
            sliced = hex_collapsed[nibble_shift:]
            even_len = (len(sliced) // 2) * 2
            if even_len >= 12:
                try:
                    raw_hx = bytes.fromhex(sliced[:even_len])
                    raw_blobs.append(raw_hx)
                    hx_txt = raw_hx.decode("utf-8", errors="ignore")
                    if hx_txt:
                        unq_hx = _unquote_and_unescape_fixed_point(hx_txt)
                        views.append(_strip_cf_and_nfkc(unq_hx))
                        views.append(_strip_marks_cf_and_nfkc(unq_hx))
                except ValueError:
                    pass

    if len(b64_collapsed) >= 8:
        step = 4_096
        win = 8_192
        limit = min(len(b64_collapsed), 131_072)
        for start in range(0, limit, step):
            chunk = b64_collapsed[start : start + win]
            dec_txts, dec_raws = _decode_possible_b64_blobs(chunk)
            raw_blobs.extend(dec_raws)
            for dec in dec_txts:
                unq_dec = _unquote_and_unescape_fixed_point(dec)
                views.append(dec)
                views.append(_strip_cf_and_nfkc(unq_dec))
                views.append(_strip_marks_cf_and_nfkc(unq_dec))

    sec_variants: list[tuple[str, str, bytes]] = [
        (sec, _WS_RE.sub("", sec), sec.encode("utf-8")) for sec in registered_secrets if sec
    ]
    for sec, sec_nows, _ in sec_variants:
        if sec_nows and len(sec_nows) >= 6 and (sec_nows in no_ws_view or sec_nows in markless_no_ws):
            raise KvCacheIsolationError(f"Registered runtime secret blocked in {context_label}.")
    for raw_b in raw_blobs:
        for _, _, sec_b in sec_variants:
            if sec_b in raw_b:
                raise KvCacheIsolationError(f"Encoded runtime secret blocked in {context_label}.")

    for idx, v in enumerate(views):
        if idx < 5:
            if _detect_prompt_poisoning(v) or _matches_normalized_injection(v):
                raise KvCacheIsolationError(f"Prompt-injection worm blocked in {context_label}.")
        else:
            if len(v) >= 12 and _matches_normalized_injection(v):
                raise KvCacheIsolationError(f"Encoded prompt-injection worm blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v):
                raise KvCacheIsolationError(f"High-confidence credential exfiltration blocked in {context_label}.")
        v_nows = _WS_RE.sub("", v)
        v_markless_nows = _WS_RE.sub("", _strip_marks_cf_and_nfkc(v))
        for sec, sec_nows, _ in sec_variants:
            if (sec in v) or (
                len(sec_nows) >= 6 and (sec_nows in v_nows or sec_nows in v_markless_nows)
            ):
                raise KvCacheIsolationError(f"Registered runtime secret blocked in {context_label}.")


def _scan_kv_buckets(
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
class KvCacheIsolationPolicy:
    """Zero-float integer per-tenant prefix KV-cache isolation & TTL policy."""

    tenant_id: str
    min_clearance_tier: KvCacheClearanceTier = KvCacheClearanceTier.INTERNAL_TENANT
    max_blocks_per_tenant: int = 256
    max_block_ttl_ms: int = 300_000
    require_principal_isolation: bool = True
    forbid_reuse_across_mutating_lock: bool = True

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id, "tenant_id")
        if not isinstance(self.min_clearance_tier, KvCacheClearanceTier):
            raise TypeError("min_clearance_tier must be a KvCacheClearanceTier.")
        if not _is_strict_int(self.max_blocks_per_tenant) or not (
            1 <= self.max_blocks_per_tenant <= MAX_BLOCKS_PER_TENANT_HARD_CAP
        ):
            raise ValueError(f"max_blocks_per_tenant must be a strict int in 1..{MAX_BLOCKS_PER_TENANT_HARD_CAP}.")
        if not _is_strict_int(self.max_block_ttl_ms) or not (1_000 <= self.max_block_ttl_ms <= 3_600_000):
            raise ValueError("max_block_ttl_ms must be a strict int in 1_000..3_600_000.")
        if not isinstance(self.require_principal_isolation, bool) or not isinstance(
            self.forbid_reuse_across_mutating_lock, bool
        ):
            raise TypeError("require_principal_isolation and forbid_reuse_across_mutating_lock must be bools.")


@dataclass(frozen=True)
class MaterializedKvPrefixBlock:
    """Immutable metadata receipt for a newly materialized HKDF-isolated prefix KV-cache block."""

    tenant_id: str
    block_handle_id: str
    isolated_block_key: str
    owner_subject: str
    clearance_tier: KvCacheClearanceTier
    model_id: str
    model_pin_generation: int
    dataset_id: str
    dataset_pin_generation: int
    mutating_tools_locked: bool
    prefix_tokens_sha256: str
    kv_state_commitment_sha256: str
    token_count: int
    kv_epoch: int
    expires_at_ms: int
    retained_blinded_subjects_count: int
    audit_seq: int


@dataclass(frozen=True)
class VerifiedKvCacheReuseOutcome:
    """Verified side-channel-isolated KV-cache reuse outcome & single-use runtime proof."""

    tenant_id: str
    session_id: str
    tool_name: str
    block_handle_id: str
    isolated_block_key: str
    clearance_tier: KvCacheClearanceTier
    model_id: str
    model_pin_generation: int
    kv_state_commitment_sha256: str
    reused_token_count: int
    audit_seq: int
    sealed_kv_cache_proof: str


@dataclass
class _MutableKvBlockSlot:
    block_handle_id: str
    block_key_buf: bytearray
    materialized_kid: str
    owner_subject: str
    owner_token_id: str
    principal_scope_tag: str
    clearance_tier: KvCacheClearanceTier
    model_id: str
    model_pin_generation: int
    dataset_id: str
    dataset_pin_generation: int
    mutating_tools_locked: bool
    prefix_tokens_sha256: str
    kv_state_commitment_sha256: str
    token_count: int
    kv_epoch: int
    created_at_ms: int
    expires_at_ms: int
    blinded_subject_generations: Mapping[str, int]
    evicted: bool = False

    def shred_in_place(self) -> None:
        for i in range(len(self.block_key_buf)):
            self.block_key_buf[i] = 0
        self.evicted = True


class CryptographicKvCacheIsolationGuard:
    """Enforces HKDF-isolated prefix KV-cache keys, `kvrec1` VRAM page integrity, and live GDPR/token invalidation."""

    OP_COST_MICROS = 35

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        kv_root_secret: bytes | None = None,
        containment: SelfHealingCoordinator | None = None,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        subject_blinder: Callable[..., str] | None = None,
        tombstoned_generation_lookup: Callable[..., int] | None = None,
        subject_generation_bounds_lookup: Callable[..., tuple[int, int]] | None = None,
        clock: Callable[[], int | float] | None = None,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
    ) -> None:
        if kv_root_secret is not None and (not isinstance(kv_root_secret, (bytes, bytearray)) or len(kv_root_secret) < 64):
            raise ValueError("kv_root_secret must be >= 64 bytes when provided.")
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
        if threshold_custody is not None and not isinstance(threshold_custody, ThresholdCustodyCeremonyBroker):
            raise TypeError("threshold_custody must be a ThresholdCustodyCeremonyBroker or None.")
        if subject_blinder is not None and not callable(subject_blinder):
            raise TypeError("subject_blinder must be callable or None.")
        if tombstoned_generation_lookup is not None and not callable(tombstoned_generation_lookup):
            raise TypeError("tombstoned_generation_lookup must be callable or None.")
        if subject_generation_bounds_lookup is not None and not callable(subject_generation_bounds_lookup):
            raise TypeError("subject_generation_bounds_lookup must be callable or None.")
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None.")
        if not _is_strict_int(max_proof_age_ms) or not (1_000 <= max_proof_age_ms <= 3_600_000):
            raise ValueError("max_proof_age_ms must be a strict int in 1_000..3_600_000.")

        self._root_secret = secrets.token_bytes(64) if kv_root_secret is None else bytes(kv_root_secret)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold = threshold_custody
        self._subject_blinder = subject_blinder
        self._tombstone_lookup = tombstoned_generation_lookup
        self._subject_bounds_lookup = subject_generation_bounds_lookup
        self._clock = clock
        self._max_proof_age_ms = int(max_proof_age_ms)

        self._lock = threading.Lock()
        self._last_ms = 0
        self._kv_epoch = 1
        self._min_valid_kv_epoch = 1
        self._registered_secrets: set[str] = set()
        self._tenant_policies: dict[str, KvCacheIsolationPolicy] = {}
        self._blocks: dict[str, dict[str, _MutableKvBlockSlot]] = {}
        self._consumed_receipt_nonces_by_tenant: dict[str, OrderedDict[str, int]] = {}
        self._consumed_proof_seqs_by_tenant: dict[str, dict[int, int]] = {}
        self._evicted_proof_seq_watermark_by_tenant: dict[str, int] = {}

    def register_sensitive_value(self, secret_value: str) -> None:
        if not isinstance(secret_value, str) or len(secret_value.strip()) < 6 or "\x00" in secret_value:
            raise ValueError("Registered sensitive secret must be a non-empty string >= 6 chars.")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def rotate_kv_cache_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        """Advance the KV-cache isolation epoch and zeroize invalidated block keys (`<=30s` rollback)."""
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        self._ensure_active_key()
        with self._lock:
            self._kv_epoch += 1
            shredded_count = 0
            if invalidate_previous_epochs:
                self._min_valid_kv_epoch = self._kv_epoch
                for t_blocks in self._blocks.values():
                    for slot in t_blocks.values():
                        if slot.kv_epoch < self._min_valid_kv_epoch and not slot.evicted:
                            slot.shred_in_place()
                            shredded_count += 1
            new_epoch = self._kv_epoch
            min_valid = self._min_valid_kv_epoch
            self._audit.append(
                tenant_id="system",
                actor="system:kv_cache_guard",
                action="KV_CACHE_EPOCH_ROTATED",
                details={
                    "invalidate_previous_epochs": invalidate_previous_epochs,
                    "min_valid_kv_epoch": min_valid,
                    "new_kv_epoch": new_epoch,
                    "shredded_block_count": shredded_count,
                },
            )
            return new_epoch

    def _ensure_active_key(self) -> str:
        active_kid = self._keyring.active_kid
        if active_kid is None or self._keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("CryptographicKvCacheIsolationGuard requires an ACTIVE key in CryptoAgileKeyRing.")
        return active_kid

    def _ensure_verifiable_kid(self, kid: str) -> str:
        try:
            st = self._keyring.key_state(kid)
        except CryptoAgilityError as exc:
            raise KvCacheStaleLineageError(f"Unknown keyring kid '{kid}' on KV-cache artifact.") from exc
        if st not in (KeyState.ACTIVE, KeyState.VERIFY_ONLY):
            raise KvCacheStaleLineageError(f"KV-cache key '{kid}' has been revoked ({st.value})!")
        return kid

    def _monotonic_now_ms_locked(self) -> int:
        if self._clock is None or self._clock is time.time:
            now_ms = time.time_ns() // 1_000_000
        else:
            raw = self._clock()
            if isinstance(raw, bool):
                raise KvCacheIsolationError("Clock returned boolean instead of timestamp.")
            if _is_strict_int(raw):
                if int(raw) < 0:
                    raise KvCacheIsolationError("Clock returned negative integer timestamp.")
                raw_int = int(raw)
                now_ms = raw_int if raw_int >= 100_000_000_000 else raw_int * 1_000
            elif isinstance(raw, float) and math.isfinite(raw) and raw >= 0:
                now_ms = int(raw * 1_000)
            else:
                raise KvCacheIsolationError("Clock returned invalid timestamp.")
        if now_ms < self._last_ms:
            now_ms = self._last_ms
        else:
            self._last_ms = now_ms
        return now_ms

    def _record_anomaly(self, tenant_id: str, reason: str) -> None:
        if self._containment is not None:
            self._containment.record_tenant_anomaly(tenant_id=tenant_id, reason=reason)

    def _blind_subject_id(self, tenant_id: str, raw_subject_id: str) -> str:
        norm_subj = _normalize_subject_for_blinding(raw_subject_id)
        if self._subject_blinder is not None:
            blinded = self._subject_blinder(tenant_id=tenant_id, subject_id=norm_subj)
            if not _is_hex64(blinded):
                raise KvCacheIsolationError("Configured subject_blinder returned non-hex64 digest.")
            return blinded
        self._ensure_active_key()
        subkey = hkdf_extract_and_expand(
            ikm=self._root_secret,
            salt=hashlib.sha512(f"vsk-kv-subject-blind-salt-v1|{tenant_id}".encode("utf-8")).digest(),
            info=f"vsk-kv-subject-blind-key-v1|{tenant_id}".encode("utf-8"),
            length=32,
            hash_name="sha512",
        )
        return hmac.new(subkey, norm_subj.encode("utf-8"), hashlib.sha256).hexdigest()

    def _check_blinded_subjects_live(
        self,
        *,
        tenant_id: str,
        blinded_subject_generations: Mapping[str, int],
        block_handle_id: str,
    ) -> None:
        if not blinded_subject_generations:
            return
        if self._subject_bounds_lookup is None and self._tombstone_lookup is None:
            raise KvCacheGdprContaminationError(
                "KV-cache block tracks subject PII generations, but no live GDPR tombstone/bounds lookup is wired!"
            )
        for b_subj, s_gen in blinded_subject_generations.items():
            if self._subject_bounds_lookup is not None:
                tomb_gen, max_valid_gen = self._subject_bounds_lookup(
                    tenant_id=tenant_id,
                    blinded_subject_id=b_subj,
                )
                if not _is_strict_int(tomb_gen) or int(tomb_gen) < 0 or not _is_strict_int(max_valid_gen):
                    raise KvCacheGdprContaminationError("Invalid subject generation bounds returned.")
                if int(s_gen) <= int(tomb_gen):
                    raise KvCacheGdprContaminationError(
                        f"GDPR KV-cache bleed blocked: block '{block_handle_id}' contains tombstoned subject "
                        f"generation {s_gen} <= shredded generation {tomb_gen}!"
                    )
                if int(s_gen) > int(max_valid_gen):
                    raise KvCacheGdprContaminationError(
                        f"Unissued future subject_key_generation={s_gen} > max_authorized_gen={max_valid_gen} "
                        f"blocked on KV-cache block '{block_handle_id}'!"
                    )
            else:
                assert self._tombstone_lookup is not None
                tomb_gen = self._tombstone_lookup(tenant_id=tenant_id, blinded_subject_id=b_subj)
                if not _is_strict_int(tomb_gen) or int(tomb_gen) < 0:
                    raise KvCacheGdprContaminationError("Invalid tombstoned generation returned.")
                if int(s_gen) <= int(tomb_gen):
                    raise KvCacheGdprContaminationError(
                        f"GDPR KV-cache bleed blocked: block '{block_handle_id}' contains tombstoned subject "
                        f"generation {s_gen} <= shredded generation {tomb_gen}!"
                    )

    def _derive_block_key_bytes(
        self,
        *,
        tenant_id: str,
        principal_scope_tag: str,
        clearance_tier: KvCacheClearanceTier,
        model_id: str,
        model_pin_generation: int,
        dataset_id: str,
        dataset_pin_generation: int,
        mutating_tools_locked: bool,
        kv_epoch: int,
        prefix_tokens_sha256: str,
        kid: str | None = None,
    ) -> bytes:
        bound_kid = self._ensure_active_key() if kid is None else self._ensure_verifiable_kid(kid)
        ctx_doc = {
            "active_kid": bound_kid,
            "clearance_tier": int(clearance_tier),
            "dataset_id": dataset_id,
            "dataset_pin_generation": int(dataset_pin_generation),
            "kv_epoch": int(kv_epoch),
            "model_id": model_id,
            "model_pin_generation": int(model_pin_generation),
            "mutating_tools_locked": bool(mutating_tools_locked),
            "prefix_tokens_sha256": prefix_tokens_sha256,
            "principal_scope_tag": principal_scope_tag,
            "schema": "vsk-kv-cache-block-key-v1",
            "tenant_id": tenant_id,
        }
        ctx_bytes = json.dumps(ctx_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        return hkdf_extract_and_expand(
            ikm=self._root_secret,
            salt=hashlib.sha512(f"vsk-kvblk1-salt-v1|{tenant_id}|{kv_epoch}".encode("utf-8")).digest(),
            info=ctx_bytes,
            length=32,
            hash_name="sha512",
        )

    def _derive_receipt_mac_key(self, *, tenant_id: str, kv_epoch: int, kid: str | None = None) -> bytes:
        bound_kid = self._ensure_active_key() if kid is None else self._ensure_verifiable_kid(kid)
        return hkdf_extract_and_expand(
            ikm=self._root_secret,
            salt=hashlib.sha512(f"vsk-kvrec1-salt-v1|{tenant_id}|{kv_epoch}".encode("utf-8")).digest(),
            info=f"vsk-kvrec1-vram-mac-v1|{bound_kid}|{tenant_id}|epoch:{kv_epoch}".encode("utf-8"),
            length=32,
            hash_name="sha512",
        )

    def configure_kv_cache_policy(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy: KvCacheIsolationPolicy,
        sealed_break_glass_receipt: str | None = None,
        min_threshold_k: int = 2,
    ) -> KvCacheIsolationPolicy:
        """Configure or monotonically tighten `KvCacheIsolationPolicy` (`kvcache:admin`)."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(policy, KvCacheIsolationPolicy):
            raise TypeError("policy must be a KvCacheIsolationPolicy.")
        if policy.tenant_id != expected_tenant_id:
            raise KvCacheIsolationError("policy.tenant_id must match expected_tenant_id.")
        if not _is_strict_int(min_threshold_k) or min_threshold_k < 2:
            raise ValueError("min_threshold_k must be a strict int >= 2.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="kvcache:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                existing = self._tenant_policies.get(claims.tenant_id)
            _scan_kv_buckets(
                ([claims.subject, claims.tenant_id],),
                registered_secrets=secrets_snap,
                context_label="KV-cache policy configuration",
            )

            is_relaxation = False
            if existing is not None:
                if (
                    int(policy.min_clearance_tier) < int(existing.min_clearance_tier)
                    or policy.max_blocks_per_tenant > existing.max_blocks_per_tenant
                    or policy.max_block_ttl_ms > existing.max_block_ttl_ms
                    or (existing.require_principal_isolation and not policy.require_principal_isolation)
                    or (existing.forbid_reuse_across_mutating_lock and not policy.forbid_reuse_across_mutating_lock)
                ):
                    is_relaxation = True

            bg_payload = {
                "forbid_reuse_across_mutating_lock": policy.forbid_reuse_across_mutating_lock,
                "max_block_ttl_ms": policy.max_block_ttl_ms,
                "max_blocks_per_tenant": policy.max_blocks_per_tenant,
                "min_clearance_tier": int(policy.min_clearance_tier),
                "require_principal_isolation": policy.require_principal_isolation,
                "tenant_id": claims.tenant_id,
            }
            if is_relaxation:
                if not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                    raise KvCacheBleedBlockedError(
                        "Monotonic KV-cache isolation ratchet blocks lowering clearance floors, disabling principal/"
                        "lock isolation, or expanding TTL/block caps without Shamir break-glass quorum!"
                    )
                if self._threshold is None:
                    raise KvCacheBleedBlockedError("No ThresholdCustodyCeremonyBroker configured.")
                try:
                    self._threshold.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=claims.tenant_id,
                        expected_action_name=KV_CACHE_POLICY_RELAX_ACTION,
                        expected_action_payload=bg_payload,
                        min_threshold_k=min_threshold_k,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise KvCacheBleedBlockedError(f"Invalid Shamir break-glass receipt: {exc}") from exc

            with self._lock:
                if self._tenant_policies.get(claims.tenant_id) is not existing:
                    raise KvCacheIsolationError("Concurrent KV-cache policy update; retry sequentially.")
                if claims.tenant_id not in self._tenant_policies and len(self._tenant_policies) >= MAX_TRACKED_TENANTS:
                    raise KvCacheIsolationError("Maximum tracked tenants reached.")
                if is_relaxation:
                    assert sealed_break_glass_receipt is not None and self._threshold is not None
                    try:
                        self._threshold.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_tenant_id=claims.tenant_id,
                            expected_action_name=KV_CACHE_POLICY_RELAX_ACTION,
                            expected_action_payload=bg_payload,
                            min_threshold_k=min_threshold_k,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise KvCacheBleedBlockedError(f"Shamir break-glass replay blocked: {exc}") from exc
                self._tenant_policies[claims.tenant_id] = policy
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="KV_CACHE_POLICY_CONFIGURED",
                    details=bg_payload,
                )
            settle(self.OP_COST_MICROS)
            return policy

    def _prune_stale_tenant_blocks_locked(self, tenant_id: str, now_ms: int) -> None:
        t_blocks = self._blocks.get(tenant_id)
        if not t_blocks:
            return
        to_delete: list[str] = []
        for bh_id, slot in t_blocks.items():
            key_revoked = False
            try:
                self._ensure_verifiable_kid(slot.materialized_kid)
            except KvCacheStaleLineageError:
                key_revoked = True
            stale = (
                slot.evicted
                or key_revoked
                or now_ms > slot.expires_at_ms
                or slot.kv_epoch < self._min_valid_kv_epoch
                or self._policy.is_token_revoked(slot.owner_token_id)
            )
            if not stale and slot.blinded_subject_generations:
                try:
                    self._check_blinded_subjects_live(
                        tenant_id=tenant_id,
                        blinded_subject_generations=slot.blinded_subject_generations,
                        block_handle_id=bh_id,
                    )
                except KvCacheGdprContaminationError:
                    stale = True
            if stale:
                slot.shred_in_place()
                to_delete.append(bh_id)
        for bh_id in to_delete:
            del t_blocks[bh_id]

    def materialize_kv_prefix_block(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        block_handle_id: str,
        clearance_tier: KvCacheClearanceTier,
        model_id: str,
        model_pin_generation: int,
        prefix_tokens_sha256: str,
        kv_state_commitment_sha256: str,
        token_count: int,
        mutating_tools_locked: bool,
        dataset_id: str | None = None,
        dataset_pin_generation: int = 0,
        retained_subject_generations: Mapping[str, int] | None = None,
        ttl_ms: int = 60_000,
    ) -> MaterializedKvPrefixBlock:
        """Materialize a warm prefix KV-cache slot under an HKDF-isolated `kvblk1` partition (`kvcache:write`)."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(block_handle_id, "block_handle_id")
        if not isinstance(clearance_tier, KvCacheClearanceTier):
            raise TypeError("clearance_tier must be a KvCacheClearanceTier.")
        _validate_id(model_id, "model_id")
        if not _is_strict_int(model_pin_generation) or model_pin_generation <= 0:
            raise ValueError("model_pin_generation must be a positive strict integer.")
        _validate_hex64(prefix_tokens_sha256, "prefix_tokens_sha256")
        _validate_hex64(kv_state_commitment_sha256, "kv_state_commitment_sha256")
        if not _is_strict_int(token_count) or not (1 <= token_count <= 131_072):
            raise ValueError("token_count must be a strict integer in 1..131_072.")
        if not isinstance(mutating_tools_locked, bool):
            raise TypeError("mutating_tools_locked must be a bool.")
        raw_dataset_id = ""
        clean_dataset_id = ""
        if dataset_id is not None:
            raw_dataset_id = _validate_id(dataset_id, "dataset_id")
            clean_dataset_id = raw_dataset_id.lower()
            if not _is_strict_int(dataset_pin_generation) or dataset_pin_generation <= 0:
                raise ValueError("dataset_pin_generation must be >= 1 when dataset_id is specified.")
        elif not _is_strict_int(dataset_pin_generation) or dataset_pin_generation != 0:
            raise ValueError("dataset_pin_generation must be 0 when dataset_id is None.")
        if not _is_strict_int(ttl_ms) or ttl_ms < 1_000:
            raise ValueError("ttl_ms must be a strict integer >= 1_000.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="kvcache:write",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)

            raw_subj_list: list[str] = []
            blinded_gens: dict[str, int] = {}
            if retained_subject_generations is not None:
                if (
                    not isinstance(retained_subject_generations, Mapping)
                    or len(retained_subject_generations) > MAX_SUBJECTS_PER_KV_BLOCK
                ):
                    raise ValueError(
                        f"retained_subject_generations must be a Mapping of <= {MAX_SUBJECTS_PER_KV_BLOCK} entries."
                    )
                for raw_subj, s_gen in retained_subject_generations.items():
                    if not isinstance(raw_subj, str):
                        raise TypeError("Every retained_subject_generations key must be a string.")
                    if not _is_strict_int(s_gen) or int(s_gen) <= 0:
                        raise ValueError("Every subject_key_generation must be a positive strict integer.")
                    raw_subj_list.append(raw_subj)
                    b_id = self._blind_subject_id(claims.tenant_id, raw_subj)
                    prev_g = blinded_gens.get(b_id)
                    if prev_g is not None and prev_g != int(s_gen):
                        raise KvCacheGdprContaminationError(
                            "Conflicting NFKC/casefold-equivalent subject generations in single KV-cache block!"
                        )
                    blinded_gens[b_id] = int(s_gen)

            _scan_kv_buckets(
                ([claims.subject, block_handle_id, model_id, raw_dataset_id, clean_dataset_id, *raw_subj_list],),
                registered_secrets=secrets_snap,
                context_label="KV-cache block materialization",
            )

            with self._lock:
                mat_kid = self._ensure_active_key()
                now_ms = self._monotonic_now_ms_locked()
                kv_ep = self._kv_epoch
                pol = self._tenant_policies.get(claims.tenant_id) or KvCacheIsolationPolicy(tenant_id=claims.tenant_id)
                if int(clearance_tier) < int(pol.min_clearance_tier):
                    raise KvCacheBleedBlockedError(
                        f"KV-cache clearance {clearance_tier.name} < tenant min_clearance_tier={pol.min_clearance_tier.name}!"
                    )
                if ttl_ms > pol.max_block_ttl_ms:
                    raise KvCacheIsolationError(
                        f"ttl_ms={ttl_ms} exceeds policy max_block_ttl_ms={pol.max_block_ttl_ms}!"
                    )

                self._check_blinded_subjects_live(
                    tenant_id=claims.tenant_id,
                    blinded_subject_generations=blinded_gens,
                    block_handle_id=block_handle_id,
                )

                principal_tag = f"principal:{claims.subject}" if pol.require_principal_isolation else "tenant-shared:*"
                self._prune_stale_tenant_blocks_locked(claims.tenant_id, now_ms)

                t_blocks = self._blocks.get(claims.tenant_id)
                if t_blocks is None:
                    if len(self._blocks) >= MAX_TRACKED_TENANTS:
                        raise KvCacheIsolationError("Maximum tracked tenants reached.")
                    t_blocks = {}
                    self._blocks[claims.tenant_id] = t_blocks
                if block_handle_id in t_blocks:
                    raise KvCacheIsolationError(
                        f"Active KV-cache block '{block_handle_id}' already exists; evict or allocate a fresh handle."
                    )
                if len(t_blocks) >= pol.max_blocks_per_tenant:
                    raise KvCacheIsolationError(
                        f"Per-tenant non-evicting KV-cache quota ({pol.max_blocks_per_tenant} blocks) exhausted!"
                    )

                key_bytes = self._derive_block_key_bytes(
                    tenant_id=claims.tenant_id,
                    principal_scope_tag=principal_tag,
                    clearance_tier=clearance_tier,
                    model_id=model_id,
                    model_pin_generation=model_pin_generation,
                    dataset_id=clean_dataset_id,
                    dataset_pin_generation=dataset_pin_generation,
                    mutating_tools_locked=mutating_tools_locked,
                    kv_epoch=kv_ep,
                    prefix_tokens_sha256=prefix_tokens_sha256,
                    kid=mat_kid,
                )
                key_buf = bytearray(key_bytes)
                isolated_key_str = f"kvblk1-{bytes(key_buf).hex()}"
                expires_at_ms = now_ms + int(ttl_ms)

                slot = _MutableKvBlockSlot(
                    block_handle_id=block_handle_id,
                    block_key_buf=key_buf,
                    materialized_kid=mat_kid,
                    owner_subject=claims.subject,
                    owner_token_id=claims.token_id,
                    principal_scope_tag=principal_tag,
                    clearance_tier=clearance_tier,
                    model_id=model_id,
                    model_pin_generation=int(model_pin_generation),
                    dataset_id=clean_dataset_id,
                    dataset_pin_generation=int(dataset_pin_generation),
                    mutating_tools_locked=mutating_tools_locked,
                    prefix_tokens_sha256=prefix_tokens_sha256,
                    kv_state_commitment_sha256=kv_state_commitment_sha256,
                    token_count=int(token_count),
                    kv_epoch=kv_ep,
                    created_at_ms=now_ms,
                    expires_at_ms=expires_at_ms,
                    blinded_subject_generations=MappingProxyType(dict(blinded_gens)),
                    evicted=False,
                )
                t_blocks[block_handle_id] = slot
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="KV_CACHE_BLOCK_MATERIALIZED",
                    details={
                        "blinded_subject_count": len(blinded_gens),
                        "block_handle_id": block_handle_id,
                        "clearance_tier": int(clearance_tier),
                        "created_at_ms": now_ms,
                        "dataset_id": clean_dataset_id,
                        "dataset_pin_generation": int(dataset_pin_generation),
                        "expires_at_ms": expires_at_ms,
                        "kv_epoch": kv_ep,
                        "kv_state_commitment_sha256": kv_state_commitment_sha256,
                        "materialized_kid": mat_kid,
                        "model_id": model_id,
                        "model_pin_generation": int(model_pin_generation),
                        "mutating_tools_locked": mutating_tools_locked,
                        "prefix_tokens_sha256": prefix_tokens_sha256,
                        "token_count": int(token_count),
                    },
                )

            settle(self.OP_COST_MICROS)
            return MaterializedKvPrefixBlock(
                tenant_id=claims.tenant_id,
                block_handle_id=block_handle_id,
                isolated_block_key=isolated_key_str,
                owner_subject=claims.subject,
                clearance_tier=clearance_tier,
                model_id=model_id,
                model_pin_generation=int(model_pin_generation),
                dataset_id=clean_dataset_id,
                dataset_pin_generation=int(dataset_pin_generation),
                mutating_tools_locked=mutating_tools_locked,
                prefix_tokens_sha256=prefix_tokens_sha256,
                kv_state_commitment_sha256=kv_state_commitment_sha256,
                token_count=int(token_count),
                kv_epoch=kv_ep,
                expires_at_ms=expires_at_ms,
                retained_blinded_subjects_count=len(blinded_gens),
                audit_seq=entry.seq,
            )

    def evict_kv_prefix_block(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        block_handle_id: str,
        reason: str,
    ) -> None:
        """Explicitly evict a KV-cache block and zeroize its `bytearray(32)` key in place (`kvcache:write`)."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(block_handle_id, "block_handle_id")
        _validate_id(reason, "reason")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="kvcache:write",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_kv_buckets(
                ([claims.subject, block_handle_id, reason],),
                registered_secrets=secrets_snap,
                context_label="KV-cache block eviction",
            )
            with self._lock:
                pol = self._tenant_policies.get(claims.tenant_id) or KvCacheIsolationPolicy(tenant_id=claims.tenant_id)
                t_blocks = self._blocks.get(claims.tenant_id) or {}
                slot = t_blocks.get(block_handle_id)
                if slot is None or slot.evicted:
                    raise KvCacheIsolationError(f"Active KV-cache block '{block_handle_id}' not found.")
                if pol.require_principal_isolation and slot.owner_subject != claims.subject and not claims.has_scope(
                    "kvcache:admin"
                ):
                    raise KvCacheBleedBlockedError(
                        "Principal isolation blocks non-admin eviction of another principal's KV-cache block!"
                    )
                slot.shred_in_place()
                del t_blocks[block_handle_id]
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="KV_CACHE_BLOCK_EVICTED",
                    details={"block_handle_id": block_handle_id, "reason": reason},
                )
            settle(self.OP_COST_MICROS)

    def sign_kv_reuse_receipt(
        self,
        *,
        tenant_id: str,
        block_handle_id: str,
        isolated_block_key: str,
        observed_kv_state_commitment_sha256: str,
        session_id: str,
        tool_name: str,
        kv_epoch: int | None = None,
    ) -> str:
        """Sign an HKDF-SHA512 `kvrec1` worker VRAM page-integrity receipt proving zero `LeftoverLocals` corruption."""
        _validate_tenant_id(tenant_id, "tenant_id")
        _validate_id(block_handle_id, "block_handle_id")
        if (
            not isinstance(isolated_block_key, str)
            or not isolated_block_key.startswith("kvblk1-")
            or not _is_hex64(isolated_block_key[7:])
        ):
            raise ValueError("isolated_block_key must match kvblk1-<64_hex>.")
        _validate_hex64(observed_kv_state_commitment_sha256, "observed_kv_state_commitment_sha256")
        _validate_id(session_id, "session_id")
        _validate_id(tool_name, "tool_name")

        active_kid = self._ensure_active_key()
        with self._lock:
            ep = self._kv_epoch if kv_epoch is None else kv_epoch
        if not _is_strict_int(ep) or int(ep) <= 0:
            raise ValueError("kv_epoch must be a positive strict integer.")

        mac_key = self._derive_receipt_mac_key(tenant_id=tenant_id, kv_epoch=int(ep), kid=active_kid)
        payload_doc = {
            "block_handle_id": block_handle_id,
            "isolated_block_key": isolated_block_key,
            "kid": active_kid,
            "kv_epoch": int(ep),
            "observed_kv_state_commitment_sha256": observed_kv_state_commitment_sha256,
            "receipt_nonce": secrets.token_hex(16),
            "schema": "vsk-kvrec1-v1",
            "session_id": session_id,
            "tenant_id": tenant_id,
            "tool_name": tool_name,
        }
        payload_raw = json.dumps(payload_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        payload_b64 = _b64url_encode(payload_raw)

        mac_bytes = hmac.new(
            mac_key,
            f"{KV_RECEIPT_PREFIX}.{payload_b64}".encode("ascii"),
            hashlib.sha512,
        ).digest()
        return f"{KV_RECEIPT_PREFIX}.{payload_b64}.{_b64url_encode(mac_bytes)}"

    def verify_kv_prefix_reuse(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        tool_name: str,
        block_handle_id: str,
        clearance_tier: KvCacheClearanceTier,
        model_id: str,
        model_pin_generation: int,
        prefix_tokens_sha256: str,
        mutating_tools_locked: bool,
        kv_reuse_receipt: str,
        dataset_id: str | None = None,
        dataset_pin_generation: int = 0,
    ) -> VerifiedKvCacheReuseOutcome:
        """Verify tenant/principal/clearance/lock/VRAM isolation & live GDPR/token freshness, minting a single-use proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(session_id, "session_id")
        _validate_id(tool_name, "tool_name")
        _validate_id(block_handle_id, "block_handle_id")
        if not isinstance(clearance_tier, KvCacheClearanceTier):
            raise TypeError("clearance_tier must be a KvCacheClearanceTier.")
        _validate_id(model_id, "model_id")
        if not _is_strict_int(model_pin_generation) or model_pin_generation <= 0:
            raise ValueError("model_pin_generation must be a positive strict integer.")
        _validate_hex64(prefix_tokens_sha256, "prefix_tokens_sha256")
        if not isinstance(mutating_tools_locked, bool):
            raise TypeError("mutating_tools_locked must be a bool.")
        raw_dataset_id = ""
        clean_dataset_id = ""
        if dataset_id is not None:
            raw_dataset_id = _validate_id(dataset_id, "dataset_id")
            clean_dataset_id = raw_dataset_id.lower()
            if not _is_strict_int(dataset_pin_generation) or dataset_pin_generation <= 0:
                raise ValueError("dataset_pin_generation must be >= 1 when dataset_id is specified.")
        elif not _is_strict_int(dataset_pin_generation) or dataset_pin_generation != 0:
            raise ValueError("dataset_pin_generation must be 0 when dataset_id is None.")
        if not isinstance(kv_reuse_receipt, str) or not kv_reuse_receipt or len(kv_reuse_receipt) > 16_384:
            raise KvCacheBleedBlockedError("kv_reuse_receipt must be a non-empty bounded kvrec1 receipt.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="kvcache:read",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_kv_buckets(
                ([claims.subject, session_id, tool_name, block_handle_id, model_id, raw_dataset_id, clean_dataset_id],),
                registered_secrets=secrets_snap,
                context_label="KV-cache prefix reuse verification",
            )

            parts = kv_reuse_receipt.split(".")
            if len(parts) != 3 or parts[0] != KV_RECEIPT_PREFIX:
                raise KvCacheBleedBlockedError("Malformed kvrec1 worker VRAM receipt.")
            rec_payload_raw = _b64url_decode_canonical(parts[1], "kvrec1 payload")
            rec_mac_raw = _b64url_decode_canonical(parts[2], "kvrec1 mac")
            if len(rec_mac_raw) != 64:
                raise KvCacheBleedBlockedError("Invalid kvrec1 HMAC-SHA512 digest length.")
            try:
                rec_payload_txt = rec_payload_raw.decode("utf-8")
                _precheck_json_nesting_depth(rec_payload_txt, 12)
                rec_doc = json.loads(rec_payload_txt, object_pairs_hook=_reject_duplicate_json_keys)
            except (FirewallBlockedError, KvCacheIsolationError, UnicodeDecodeError, ValueError) as exc:
                raise KvCacheBleedBlockedError(f"Corrupted kvrec1 payload JSON: {exc}") from exc
            if not isinstance(rec_doc, dict) or rec_doc.get("schema") != "vsk-kvrec1-v1":
                raise KvCacheBleedBlockedError("Unsupported kvrec1 receipt schema.")
            _probe_text_for_secrets_and_worms(
                rec_payload_txt,
                registered_secrets=secrets_snap,
                context_label="kvrec1 receipt payload",
            )
            rec_nonce = rec_doc.get("receipt_nonce")
            rec_kid = rec_doc.get("kid")
            if (
                not isinstance(rec_nonce, str)
                or not (16 <= len(rec_nonce) <= 128)
                or not isinstance(rec_kid, str)
                or not rec_kid
            ):
                raise KvCacheBleedBlockedError("kvrec1 receipt missing valid receipt_nonce or kid.")

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                pol = self._tenant_policies.get(claims.tenant_id) or KvCacheIsolationPolicy(tenant_id=claims.tenant_id)
                t_blocks = self._blocks.get(claims.tenant_id) or {}
                slot = t_blocks.get(block_handle_id)
                if slot is None or slot.evicted:
                    raise KvCacheBleedBlockedError(
                        f"KV-cache miss or cross-tenant isolation barrier for block '{block_handle_id}'!"
                    )

                if (
                    slot.kv_epoch < self._min_valid_kv_epoch
                    or now_ms > slot.expires_at_ms
                    or (now_ms - slot.created_at_ms) > pol.max_block_ttl_ms
                ):
                    slot.shred_in_place()
                    del t_blocks[block_handle_id]
                    raise KvCacheStaleLineageError(f"KV-cache block '{block_handle_id}' has expired or rotated epoch!")

                if self._policy.is_token_revoked(slot.owner_token_id):
                    slot.shred_in_place()
                    del t_blocks[block_handle_id]
                    self._record_anomaly(claims.tenant_id, f"kv_cache_revoked_owner_token:{block_handle_id}")
                    raise KvCacheStaleLineageError(
                        f"KV-cache block '{block_handle_id}' invalidated because materializing token was revoked!"
                    )

                # 1. Principal, clearance & mutating-lock partition checks!
                if pol.require_principal_isolation and (
                    claims.subject != slot.owner_subject or slot.principal_scope_tag != f"principal:{claims.subject}"
                ):
                    self._record_anomaly(claims.tenant_id, f"kv_cache_cross_principal_bleed:{block_handle_id}")
                    raise KvCacheBleedBlockedError(
                        f"Cross-principal KV-cache bleed blocked on '{block_handle_id}' "
                        f"('{claims.subject}' != '{slot.owner_subject}')!"
                    )
                if clearance_tier != slot.clearance_tier or int(clearance_tier) < int(pol.min_clearance_tier):
                    self._record_anomaly(claims.tenant_id, f"kv_cache_cross_clearance_bleed:{block_handle_id}")
                    raise KvCacheBleedBlockedError(
                        f"Cross-clearance KV-cache bleed blocked on '{block_handle_id}' "
                        f"(requested={clearance_tier.name}, block={slot.clearance_tier.name})!"
                    )
                if pol.forbid_reuse_across_mutating_lock and bool(mutating_tools_locked) != slot.mutating_tools_locked:
                    self._record_anomaly(claims.tenant_id, f"kv_cache_mutating_lock_bleed:{block_handle_id}")
                    raise KvCacheBleedBlockedError(
                        f"Untrusted-to-trusted prompt-lock KV-cache contamination blocked on '{block_handle_id}'!"
                    )

                # 2. Model & dataset supply-chain pin generation checks!
                if model_id != slot.model_id or int(model_pin_generation) != slot.model_pin_generation:
                    raise KvCacheStaleLineageError(
                        f"KV-cache block '{block_handle_id}' model lineage mismatch "
                        f"({model_id}@{model_pin_generation} != {slot.model_id}@{slot.model_pin_generation})!"
                    )
                if clean_dataset_id != slot.dataset_id or int(dataset_pin_generation) != slot.dataset_pin_generation:
                    raise KvCacheStaleLineageError(
                        f"KV-cache block '{block_handle_id}' dataset lineage mismatch!"
                    )
                if not hmac.compare_digest(prefix_tokens_sha256, slot.prefix_tokens_sha256):
                    self._record_anomaly(claims.tenant_id, f"kv_cache_prefix_hash_mismatch:{block_handle_id}")
                    raise KvCacheBleedBlockedError(
                        f"Prefix token SHA-256 mismatch on KV-cache block '{block_handle_id}'!"
                    )

                # 3. Cryptographic HKDF block-key & `kvrec1` VRAM page-commitment check!
                try:
                    expected_key_bytes = self._derive_block_key_bytes(
                        tenant_id=claims.tenant_id,
                        principal_scope_tag=slot.principal_scope_tag,
                        clearance_tier=clearance_tier,
                        model_id=model_id,
                        model_pin_generation=int(model_pin_generation),
                        dataset_id=clean_dataset_id,
                        dataset_pin_generation=int(dataset_pin_generation),
                        mutating_tools_locked=slot.mutating_tools_locked,
                        kv_epoch=slot.kv_epoch,
                        prefix_tokens_sha256=prefix_tokens_sha256,
                        kid=slot.materialized_kid,
                    )
                except KvCacheStaleLineageError:
                    slot.shred_in_place()
                    del t_blocks[block_handle_id]
                    raise
                if not hmac.compare_digest(bytes(slot.block_key_buf), expected_key_bytes):
                    raise KvCacheBleedBlockedError("HKDF isolated block key derivation mismatch!")
                isolated_key_str = f"kvblk1-{bytes(slot.block_key_buf).hex()}"

                mac_key = self._derive_receipt_mac_key(
                    tenant_id=claims.tenant_id,
                    kv_epoch=slot.kv_epoch,
                    kid=rec_kid,
                )
                expected_mac = hmac.new(
                    mac_key,
                    f"{KV_RECEIPT_PREFIX}.{parts[1]}".encode("ascii"),
                    hashlib.sha512,
                ).digest()
                if not hmac.compare_digest(rec_mac_raw, expected_mac):
                    self._record_anomaly(claims.tenant_id, f"forged_kvrec1_receipt:{block_handle_id}")
                    raise KvCacheBleedBlockedError("Forged kvrec1 worker VRAM receipt signature!")

                obs_vram_sha = rec_doc.get("observed_kv_state_commitment_sha256")
                if (
                    rec_doc.get("tenant_id") != claims.tenant_id
                    or rec_doc.get("block_handle_id") != block_handle_id
                    or rec_doc.get("session_id") != session_id
                    or rec_doc.get("tool_name") != tool_name
                    or rec_doc.get("kv_epoch") != slot.kv_epoch
                    or not isinstance(rec_doc.get("isolated_block_key"), str)
                    or not hmac.compare_digest(str(rec_doc.get("isolated_block_key")), isolated_key_str)
                    or not _is_hex64(obs_vram_sha)
                    or not hmac.compare_digest(str(obs_vram_sha), slot.kv_state_commitment_sha256)
                ):
                    self._record_anomaly(claims.tenant_id, f"leftoverlocals_vram_mismatch:{block_handle_id}")
                    raise KvCacheBleedBlockedError(
                        "LeftoverLocals / dirty VRAM page or cross-session kvrec1 receipt mismatch blocked!"
                    )

                # 4. Live GDPR Right-to-Be-Forgotten tombstone check (auto-shreds block if tombstoned)!
                try:
                    self._check_blinded_subjects_live(
                        tenant_id=claims.tenant_id,
                        blinded_subject_generations=slot.blinded_subject_generations,
                        block_handle_id=block_handle_id,
                    )
                except KvCacheGdprContaminationError:
                    slot.shred_in_place()
                    del t_blocks[block_handle_id]
                    self._record_anomaly(claims.tenant_id, f"kv_cache_gdpr_tombstone_shredded:{block_handle_id}")
                    raise

                # 5. Single-use `kvrec1` receipt_nonce burn AFTER all authorization/HMAC/GDPR checks succeed!
                r_nonces = self._consumed_receipt_nonces_by_tenant.get(claims.tenant_id)
                if r_nonces is not None and rec_nonce in r_nonces:
                    self._record_anomaly(claims.tenant_id, f"replayed_kvrec1_receipt:{block_handle_id}")
                    raise KvCacheBleedBlockedError(
                        "Replay blocked: kvrec1 worker VRAM receipt_nonce already consumed!"
                    )
                if r_nonces is None:
                    if len(self._consumed_receipt_nonces_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise KvCacheIsolationError("Maximum tracked tenants reached.")
                    r_nonces = OrderedDict()
                    self._consumed_receipt_nonces_by_tenant[claims.tenant_id] = r_nonces
                if len(r_nonces) >= MAX_CONSUMED_KV_RECEIPT_NONCES_PER_TENANT:
                    r_nonces.popitem(last=False)
                r_nonces[rec_nonce] = now_ms

                proof_nonce = secrets.token_hex(16)
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="KV_CACHE_ISOLATION_PROVEN",
                    details={
                        "block_handle_id": block_handle_id,
                        "clearance_tier": int(clearance_tier),
                        "dataset_id": clean_dataset_id,
                        "dataset_pin_generation": int(dataset_pin_generation),
                        "issued_at_ms": now_ms,
                        "kv_epoch": slot.kv_epoch,
                        "kv_state_commitment_sha256": slot.kv_state_commitment_sha256,
                        "model_id": model_id,
                        "model_pin_generation": int(model_pin_generation),
                        "mutating_tools_locked": slot.mutating_tools_locked,
                        "prefix_tokens_sha256": slot.prefix_tokens_sha256,
                        "proof_nonce": proof_nonce,
                        "requested_mutating_tools_locked": bool(mutating_tools_locked),
                        "reused_token_count": slot.token_count,
                        "session_id": session_id,
                        "tool_name": tool_name,
                    },
                )
                proof_doc = {
                    "actor_subject": claims.subject,
                    "audit_entry_hash": entry.entry_hash,
                    "audit_seq": entry.seq,
                    "block_handle_id": block_handle_id,
                    "clearance_tier": int(clearance_tier),
                    "dataset_id": clean_dataset_id,
                    "dataset_pin_generation": int(dataset_pin_generation),
                    "issued_at_ms": now_ms,
                    "kv_epoch": slot.kv_epoch,
                    "kv_state_commitment_sha256": slot.kv_state_commitment_sha256,
                    "model_id": model_id,
                    "model_pin_generation": int(model_pin_generation),
                    "mutating_tools_locked": slot.mutating_tools_locked,
                    "prefix_tokens_sha256": slot.prefix_tokens_sha256,
                    "proof_nonce": proof_nonce,
                    "requested_mutating_tools_locked": bool(mutating_tools_locked),
                    "reused_token_count": slot.token_count,
                    "session_id": session_id,
                    "tenant_id": claims.tenant_id,
                    "tool_name": tool_name,
                }
                sealed_proof = self._keyring.seal(
                    purpose=KV_CACHE_ISOLATION_PROOF_PURPOSE,
                    payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
                        "utf-8"
                    ),
                )
                out = VerifiedKvCacheReuseOutcome(
                    tenant_id=claims.tenant_id,
                    session_id=session_id,
                    tool_name=tool_name,
                    block_handle_id=block_handle_id,
                    isolated_block_key=isolated_key_str,
                    clearance_tier=clearance_tier,
                    model_id=model_id,
                    model_pin_generation=int(model_pin_generation),
                    kv_state_commitment_sha256=slot.kv_state_commitment_sha256,
                    reused_token_count=slot.token_count,
                    audit_seq=entry.seq,
                    sealed_kv_cache_proof=sealed_proof,
                )

            settle(self.OP_COST_MICROS)
            return out

    def verify_kv_cache_isolation_proof(
        self,
        *,
        sealed_kv_cache_proof: str,
        expected_tenant_id: str,
        expected_session_id: str | None = None,
        expected_tool_name: str | None = None,
        expected_actor_subject: str | None = None,
        expected_model_id: str | None = None,
        expected_model_pin_generation: int | None = None,
        expected_dataset_id: str | None = None,
        expected_dataset_pin_generation: int | None = None,
        expected_prefix_tokens_sha256: str | None = None,
        enforce_live_revocation_and_gdpr: bool = True,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `security:kv-cache-isolation-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        if expected_session_id is not None:
            _validate_id(expected_session_id, "expected_session_id")
        if expected_tool_name is not None:
            _validate_id(expected_tool_name, "expected_tool_name")
        if expected_model_id is not None:
            _validate_id(expected_model_id, "expected_model_id")
        if expected_model_pin_generation is not None and (
            not _is_strict_int(expected_model_pin_generation) or expected_model_pin_generation <= 0
        ):
            raise ValueError("expected_model_pin_generation must be a positive strict integer when specified.")
        clean_expected_dataset_id: str | None = None
        if expected_dataset_id is not None:
            clean_expected_dataset_id = (
                "" if expected_dataset_id == "" else _validate_id(expected_dataset_id, "expected_dataset_id").lower()
            )
        if expected_dataset_pin_generation is not None and (
            not _is_strict_int(expected_dataset_pin_generation) or expected_dataset_pin_generation < 0
        ):
            raise ValueError("expected_dataset_pin_generation must be a non-negative strict integer when specified.")
        if expected_prefix_tokens_sha256 is not None:
            _validate_hex64(expected_prefix_tokens_sha256, "expected_prefix_tokens_sha256")
        if expected_actor_subject is not None and (
            not isinstance(expected_actor_subject, str) or not expected_actor_subject
        ):
            raise ValueError("expected_actor_subject must be a non-empty string when specified.")
        if not isinstance(enforce_live_revocation_and_gdpr, bool) or not isinstance(consume_once, bool):
            raise TypeError("enforce_live_revocation_and_gdpr and consume_once must be bools.")
        if (
            not isinstance(sealed_kv_cache_proof, str)
            or not sealed_kv_cache_proof
            or len(sealed_kv_cache_proof) > 32_768
        ):
            raise KvCacheProofError("sealed_kv_cache_proof must be a non-empty bounded string.")

        self._ensure_active_key()
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_kv_cache_proof,
                expected_purpose=KV_CACHE_ISOLATION_PROOF_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 16)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (
            CryptoAgilityError,
            FirewallBlockedError,
            KvCacheIsolationError,
            UnicodeDecodeError,
            ValueError,
        ) as exc:
            raise KvCacheProofError(f"Invalid or forged KV-cache isolation proof: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("tenant_id") != expected_tenant_id:
            raise KvCacheProofError("KV-cache proof tenant_id mismatch.")
        if expected_session_id is not None and doc.get("session_id") != expected_session_id:
            raise KvCacheProofError("KV-cache proof session_id mismatch.")
        if expected_tool_name is not None and doc.get("tool_name") != expected_tool_name:
            raise KvCacheProofError("KV-cache proof tool_name mismatch.")
        if expected_actor_subject is not None and doc.get("actor_subject") != expected_actor_subject:
            raise KvCacheProofError("KV-cache proof actor_subject mismatch.")
        if expected_model_id is not None and doc.get("model_id") != expected_model_id:
            raise KvCacheProofError("KV-cache proof model_id mismatch.")
        if expected_model_pin_generation is not None and doc.get("model_pin_generation") != expected_model_pin_generation:
            raise KvCacheProofError("KV-cache proof model_pin_generation mismatch.")
        if clean_expected_dataset_id is not None and doc.get("dataset_id") != clean_expected_dataset_id:
            raise KvCacheProofError("KV-cache proof dataset_id mismatch.")
        if (
            expected_dataset_pin_generation is not None
            and doc.get("dataset_pin_generation") != expected_dataset_pin_generation
        ):
            raise KvCacheProofError("KV-cache proof dataset_pin_generation mismatch.")
        if expected_prefix_tokens_sha256 is not None and not hmac.compare_digest(
            str(doc.get("prefix_tokens_sha256", "")), expected_prefix_tokens_sha256
        ):
            raise KvCacheProofError("KV-cache proof prefix_tokens_sha256 mismatch.")

        audit_seq = doc.get("audit_seq")
        audit_hash = doc.get("audit_entry_hash")
        proof_nonce = doc.get("proof_nonce")
        bh_id = doc.get("block_handle_id")
        kv_ep = doc.get("kv_epoch")
        issued_at_ms = doc.get("issued_at_ms")
        vram_sha = doc.get("kv_state_commitment_sha256")
        if (
            not _is_strict_int(audit_seq)
            or int(audit_seq) <= 0
            or not _is_hex64(audit_hash)
            or not isinstance(proof_nonce, str)
            or len(proof_nonce) < 16
            or not isinstance(bh_id, str)
            or not _is_strict_int(kv_ep)
            or int(kv_ep) <= 0
            or not _is_strict_int(issued_at_ms)
            or int(issued_at_ms) <= 0
            or not _is_hex64(vram_sha)
        ):
            raise KvCacheProofError("KV-cache proof missing required anchor fields.")

        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise KvCacheProofError(f"Audit ledger tamper detected during KV-cache proof check: {exc}") from exc
        idx = int(audit_seq) - 1
        if idx < 0 or idx >= len(entries):
            raise KvCacheProofError("KV-cache proof audit_seq not present in ledger.")
        ledger_entry = entries[idx]
        if (
            ledger_entry.seq != int(audit_seq)
            or not hmac.compare_digest(ledger_entry.entry_hash, str(audit_hash))
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.actor != doc.get("actor_subject")
            or ledger_entry.action != "KV_CACHE_ISOLATION_PROVEN"
        ):
            raise KvCacheProofError("KV-cache proof does not match ledger entry header.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, KvCacheIsolationError, ValueError) as exc:
            raise KvCacheProofError(f"Invalid anchored ledger details on KV-cache proof: {exc}") from exc

        if (
            ledger_details.get("proof_nonce") != proof_nonce
            or ledger_details.get("block_handle_id") != bh_id
            or ledger_details.get("kv_epoch") != kv_ep
            or ledger_details.get("issued_at_ms") != issued_at_ms
            or ledger_details.get("kv_state_commitment_sha256") != vram_sha
            or ledger_details.get("session_id") != doc.get("session_id")
            or ledger_details.get("tool_name") != doc.get("tool_name")
            or ledger_details.get("model_id") != doc.get("model_id")
            or ledger_details.get("model_pin_generation") != doc.get("model_pin_generation")
            or ledger_details.get("dataset_id") != doc.get("dataset_id")
            or ledger_details.get("dataset_pin_generation") != doc.get("dataset_pin_generation")
            or ledger_details.get("clearance_tier") != doc.get("clearance_tier")
            or ledger_details.get("mutating_tools_locked") != doc.get("mutating_tools_locked")
            or ledger_details.get("requested_mutating_tools_locked") != doc.get("requested_mutating_tools_locked")
            or ledger_details.get("prefix_tokens_sha256") != doc.get("prefix_tokens_sha256")
            or ledger_details.get("reused_token_count") != doc.get("reused_token_count")
        ):
            raise KvCacheProofError("KV-cache proof details do not match anchored ledger payload.")

        seq_int = int(audit_seq)
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if enforce_live_revocation_and_gdpr:
                if int(issued_at_ms) > now_ms or (now_ms - int(issued_at_ms)) > self._max_proof_age_ms:
                    raise KvCacheProofError("KV-cache proof has expired or carries future timestamp.")
                if int(kv_ep) < self._min_valid_kv_epoch:
                    raise KvCacheProofError("KV-cache proof invalidated by kv_epoch rotation.")
                t_blocks = self._blocks.get(expected_tenant_id) or {}
                slot = t_blocks.get(bh_id)
                key_revoked = False
                if slot is not None:
                    try:
                        self._ensure_verifiable_kid(slot.materialized_kid)
                    except KvCacheStaleLineageError:
                        key_revoked = True
                if (
                    slot is None
                    or slot.evicted
                    or key_revoked
                    or now_ms > slot.expires_at_ms
                    or self._policy.is_token_revoked(slot.owner_token_id)
                    or slot.kv_epoch != int(kv_ep)
                    or slot.model_id != doc.get("model_id")
                    or slot.model_pin_generation != doc.get("model_pin_generation")
                    or slot.dataset_id != doc.get("dataset_id")
                    or slot.dataset_pin_generation != doc.get("dataset_pin_generation")
                    or not hmac.compare_digest(slot.kv_state_commitment_sha256, str(vram_sha))
                ):
                    if slot is not None and not slot.evicted and (
                        key_revoked or now_ms > slot.expires_at_ms or self._policy.is_token_revoked(slot.owner_token_id)
                    ):
                        slot.shred_in_place()
                        t_blocks.pop(bh_id, None)
                    raise KvCacheProofError(
                        f"KV-cache block '{bh_id}' was evicted, expired, replaced, or its owner/key was revoked after proof issuance!"
                    )
                pol = self._tenant_policies.get(expected_tenant_id) or KvCacheIsolationPolicy(
                    tenant_id=expected_tenant_id
                )
                if (
                    int(slot.clearance_tier) < int(pol.min_clearance_tier)
                    or (now_ms - slot.created_at_ms) > pol.max_block_ttl_ms
                    or (
                        pol.require_principal_isolation
                        and (
                            slot.principal_scope_tag != f"principal:{slot.owner_subject}"
                            or doc.get("actor_subject") != slot.owner_subject
                        )
                    )
                    or (
                        pol.forbid_reuse_across_mutating_lock
                        and bool(doc.get("requested_mutating_tools_locked")) != slot.mutating_tools_locked
                    )
                ):
                    raise KvCacheProofError(
                        f"KV-cache block '{bh_id}' invalidated by live KvCacheIsolationPolicy tightening!"
                    )
                try:
                    self._check_blinded_subjects_live(
                        tenant_id=expected_tenant_id,
                        blinded_subject_generations=slot.blinded_subject_generations,
                        block_handle_id=bh_id,
                    )
                except KvCacheGdprContaminationError as exc:
                    slot.shred_in_place()
                    t_blocks.pop(bh_id, None)
                    raise KvCacheProofError(
                        f"KV-cache proof invalidated by post-issuance GDPR subject erasure: {exc}"
                    ) from exc

            t_consumed = self._consumed_proof_seqs_by_tenant.get(expected_tenant_id)
            t_watermark = self._evicted_proof_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            if seq_int <= t_watermark or (t_consumed is not None and seq_int in t_consumed):
                raise KvCacheProofError("Replay blocked: KV-cache isolation proof already consumed.")
            if consume_once:
                if t_consumed is None:
                    if len(self._consumed_proof_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise KvCacheProofError("Maximum tracked tenants reached.")
                    t_consumed = {}
                    self._consumed_proof_seqs_by_tenant[expected_tenant_id] = t_consumed
                if len(t_consumed) >= 8_192:
                    evicted_seq = min(t_consumed)
                    del t_consumed[evicted_seq]
                    if evicted_seq > t_watermark:
                        self._evicted_proof_seq_watermark_by_tenant[expected_tenant_id] = evicted_seq
                t_consumed[seq_int] = now_ms

        return MappingProxyType(dict(doc))


__all__ = [
    "CryptographicKvCacheIsolationGuard",
    "KV_CACHE_ISOLATION_PROOF_PURPOSE",
    "KV_CACHE_POLICY_RELAX_ACTION",
    "KV_RECEIPT_PREFIX",
    "KvCacheBleedBlockedError",
    "KvCacheClearanceTier",
    "KvCacheGdprContaminationError",
    "KvCacheIsolationError",
    "KvCacheIsolationPolicy",
    "KvCacheProofError",
    "KvCacheStaleLineageError",
    "MaterializedKvPrefixBlock",
    "VerifiedKvCacheReuseOutcome",
]
