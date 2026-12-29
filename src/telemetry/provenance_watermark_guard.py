"""Phase 19 (North Star 10.0): Zero-Float Cryptographic Provenance Watermarking & Ouroboros Guard.

Defeats unattributed external leaks of governed multi-agent reports, header/footer-stripping
partial-excerpt exfiltration, and Ouroboros synthetic self-ingestion / model-collapse feedback
loops (where a swarm's own generated prose is stripped of tags and re-fed back into RAG or
federated ingress as "independent external ground truth"):
1. `Cf`-Free Multi-Segment HKDF-SHA512 Provenance Watermarking (`issue_watermarked_artifact`):
   - Splits governed text into `>= 3` canonical non-empty segments and binds each segment `i`
     to `(tenant_id, artifact_id, canonical_recipient_id, watermark_epoch, segment_core_sha256)`
     via an isolated RFC 5869 HKDF-SHA512 recipient subkey, embedding a 64-bit ASCII citation
     micro-anchor `(ref-<16_hex_mac>)` with ZERO Unicode `Cf`/zero-width steganography.
   - Records a cryptographic issuance commitment (`WATERMARKED_ARTIFACT_ISSUED`) in
     `TamperEvidentAuditLog` without storing raw confidential text in audit details.
2. Zero-Float Shingled Ouroboros Self-Ingestion Guard (`guard_against_self_ingestion`):
   - Before external text is admitted as independent RAG/federated evidence, strips any
     `(ref-<16_hex>)` markers, NFKC/case/punctuation-normalizes the prose, extracts canonical
     segment digests and rolling `5`-word SHA-256 shingles, and blocks ingestion fail-closed
     (`OuroborosSelfIngestionError`) via exact zero-float integer cross-multiplication even when
     100% of explicit watermark anchors were stripped!
3. Ledger-Anchored Zero-Framing Leak-Source Attribution (`attribute_leaked_excerpt`):
   - Given a leaked partial excerpt (even with outer headers/footers deleted, whitespace mangled,
     and segments reordered), verifies `>= min_matched_segments` (`>= 3`, `>= 192` bits of MAC
     entropy -> `2^-192` false-positive bound) against audited `(artifact_id, recipient_id)`
     issuances AND cross-verifies the live `TamperEvidentAuditLog` issuance anchor so phantom
     recipient records can never frame an innocent recipient.
"""

from __future__ import annotations

import base64
from collections import OrderedDict, deque
from collections.abc import Mapping, Sequence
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


WATERMARK_ATTRIBUTION_PROOF_PURPOSE = "telemetry:provenance-watermark-v1"

MIN_SEGMENTS_PER_ARTIFACT = 3
MAX_SEGMENTS_PER_ARTIFACT = 256
MIN_SEGMENT_CORE_CHARS = 16
MAX_ARTIFACT_CHARS = 65_536
MIN_ATTRIBUTION_QUORUM_SEGMENTS = 3
SHINGLE_WORD_WIDTH = 5
MAX_SHINGLES_PER_ARTIFACT = 16_384
MAX_TRACKED_TENANTS = 256
MAX_ISSUANCES_PER_TENANT = 512

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_REF_TAG_RE = re.compile(r"\s*\(ref-([0-9a-f]{16})\)", re.IGNORECASE)
_REF_ANCHOR_SCAN_RE = re.compile(r"\(ref-([0-9a-f]{16})\)[.!?]?", re.IGNORECASE)
_HEADER_BANNER_RE = re.compile(r"^\s*\[vsk-provenance-v1:[^\]]+\]\s*$", re.MULTILINE)
_HEADER_BANNER_PARSE_RE = re.compile(
    r"^\s*\[vsk-provenance-v1:artifact=([A-Za-z0-9._:-]{1,64}):epoch=([0-9]{1,9}):commit=([0-9a-f]{16})\]\s*$",
    re.MULTILINE,
)
_WORD_TOKEN_RE = re.compile(r"[a-z0-9]+")
_SEGMENT_SPLIT_RE = re.compile(r"(?:\r?\n)+|(?<=[.!?])\s+")
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class ProvenanceWatermarkError(PermissionError):
    """Base fail-closed exception for output provenance watermarking & leak attribution."""


class OuroborosSelfIngestionError(ProvenanceWatermarkError):
    """Raised when swarm-generated output (tagged or tag-stripped) is re-ingested as external ground truth."""


class WatermarkAttributionInconclusiveError(ProvenanceWatermarkError):
    """Raised when a candidate excerpt lacks quorum segments or ledger-anchored recipient evidence."""


class WatermarkCollusionDetectedError(WatermarkAttributionInconclusiveError):
    """Raised when a collage excerpt satisfies attribution quorum across multiple distinct recipients."""

    def __init__(
        self,
        message: str,
        *,
        attributed_recipients: tuple[str, ...],
        matched_artifacts: tuple[str, ...],
    ) -> None:
        super().__init__(message)
        self.attributed_recipients = attributed_recipients
        self.matched_artifacts = matched_artifacts


class WatermarkProofError(ProvenanceWatermarkError):
    """Raised when a `telemetry:provenance-watermark-v1` proof is forged, tampered, or replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _validate_clean_str(value: object, label: str, *, max_len: int = 256) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise ValueError(f"{label} must be a non-empty string <= {max_len} chars.")
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise ValueError(f"{label} contains forbidden control characters.")
        if unicodedata.category(ch) == "Cf":
            raise ProvenanceWatermarkError(f"{label} contains forbidden Unicode format/BiDi character.")
    value.encode("utf-8")
    return value


def _validate_tenant_id(value: object, label: str = "expected_tenant_id") -> str:
    clean = _validate_clean_str(value, label, max_len=128)
    if "|" in clean:
        raise ValueError(f"{label} cannot contain '|'.")
    return clean


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise WatermarkProofError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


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


def _scan_watermark_buckets(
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
                raise ProvenanceWatermarkError(f"Unicode format/BiDi character blocked in {context_label}.")
            unq = _unquote_fixed_point(candidate_blob)
            if any(unicodedata.category(ch) == "Cf" for ch in unq):
                raise ProvenanceWatermarkError(
                    f"URL-encoded Unicode format/BiDi character blocked in {context_label}."
                )
            nfkc = unicodedata.normalize("NFKC", unq)
            if (
                _detect_prompt_poisoning(candidate_blob) is not None
                or _detect_prompt_poisoning(unq) is not None
                or _detect_prompt_poisoning(nfkc) is not None
            ):
                raise ProvenanceWatermarkError(f"Prompt-injection worm blocked in {context_label}.")

            no_ws = _WS_RE.sub("", nfkc)
            low_no_ws = no_ws.lower()
            hex_collapsed = _NON_HEX_RE.sub("", low_no_ws)
            b64_collapsed = _NON_B64_RE.sub("", no_ws)

            for spat in _HIGH_CONF_SECRET_PATTERNS:
                if spat.search(nfkc):
                    raise ProvenanceWatermarkError(f"Credential pattern blocked in {context_label}.")
            for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                if sec in candidate_blob or sec in unq or sec in nfkc or sec in no_ws:
                    raise ProvenanceWatermarkError(f"Registered runtime secret blocked in {context_label}.")
                sec_hex = sec_b.hex()
                if len(sec_hex) >= 10 and (
                    sec_hex in low_no_ws
                    or sec_hex[1:-1] in low_no_ws
                    or sec_hex in hex_collapsed
                    or sec_hex[1:-1] in hex_collapsed
                ):
                    raise ProvenanceWatermarkError(f"Hex-encoded runtime secret blocked in {context_label}.")
                for bm in _b64_invariants(sec_b):
                    if bm in no_ws or bm in b64_collapsed:
                        raise ProvenanceWatermarkError(f"Base64-encoded runtime secret blocked in {context_label}.")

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
                            raise ProvenanceWatermarkError(f"Decoded Base64 runtime secret blocked in {context_label}.")
                    dec_text = dec.decode("utf-8", errors="ignore")
                    if dec_text:
                        for spat in _HIGH_CONF_SECRET_PATTERNS:
                            if spat.search(dec_text):
                                raise ProvenanceWatermarkError(
                                    f"Decoded Base64 credential pattern blocked in {context_label}."
                                )
                        if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                            raise ProvenanceWatermarkError(f"Decoded Base64 prompt worm blocked in {context_label}.")


def _normalize_segment_core(text: str) -> str:
    """Strip watermark tags/banners, NFKC-normalize, lowercase, and extract canonical word stream."""
    no_banner = _HEADER_BANNER_RE.sub(" ", text)
    no_refs = _REF_TAG_RE.sub("", no_banner)
    nfkc = unicodedata.normalize("NFKC", no_refs).lower()
    words = _WORD_TOKEN_RE.findall(nfkc)
    return " ".join(words)


def _segment_core_sha256(normalized_core: str) -> str:
    return hashlib.sha256(f"vsk-wm-seg-v1|{normalized_core}".encode("utf-8")).hexdigest()


def _extract_word_shingles(
    text: str,
    *,
    k: int = SHINGLE_WORD_WIDTH,
    max_shingles: int | None = MAX_SHINGLES_PER_ARTIFACT,
) -> frozenset[bytes]:
    norm = _normalize_segment_core(text)
    words = norm.split()
    if len(words) < k:
        return frozenset()
    total_grams = len(words) - k + 1
    limit = total_grams if max_shingles is None else min(total_grams, max_shingles)
    out: set[bytes] = set()
    for idx in range(limit):
        gram = " ".join(words[idx : idx + k])
        out.add(hashlib.sha256(f"vsk-shingle-v1|{gram}".encode("utf-8")).digest()[:12])
    return frozenset(out)


def _split_clean_prose_segments(raw_text: str) -> tuple[str, ...]:
    cleaned = _HEADER_BANNER_RE.sub("", raw_text)
    cleaned = _REF_TAG_RE.sub("", cleaned)
    parts = [ _WS_RE.sub(" ", p).strip() for p in _SEGMENT_SPLIT_RE.split(cleaned) ]
    valid: list[str] = []
    for p in parts:
        if not p:
            continue
        norm = _normalize_segment_core(p)
        if len(norm) >= MIN_SEGMENT_CORE_CHARS:
            valid.append(p)
    return tuple(valid)


def _derive_recipient_watermark_subkey(
    *,
    watermark_root_secret: bytes,
    tenant_id: str,
    artifact_id: str,
    canonical_recipient_id: str,
    watermark_epoch: int,
) -> bytes:
    """RFC 5869 HKDF-SHA512 deriving an isolated 32-byte per-(tenant, artifact, recipient, epoch) tag key."""
    salt = b"verifiable-swarm-kit-provenance-wm-hkdf-v1"
    prk = hmac.new(salt, watermark_root_secret, hashlib.sha512).digest()
    parts = (tenant_id, artifact_id, canonical_recipient_id, str(watermark_epoch))
    info = "|".join(f"{len(p)}:{p}" for p in parts).encode("utf-8") + b"\x01"
    return hmac.new(prk, info, hashlib.sha512).digest()[:32]


def _compute_segment_ref_tag(subkey: bytes, seg_core_sha256: str) -> str:
    return hmac.new(subkey, f"wm-ref1|{seg_core_sha256}".encode("ascii"), hashlib.sha256).hexdigest()[:16]


@dataclass(frozen=True)
class WatermarkedArtifactRelease:
    """Recipient-bound provenance-watermarked artifact output & audit commitment."""

    tenant_id: str
    artifact_id: str
    recipient_id: str
    watermark_epoch: int
    segment_count: int
    shingle_count: int
    issuance_commitment_sha256: str
    watermarked_text: str
    issuance_audit_seq: int


@dataclass(frozen=True)
class LeakAttributionVerdict:
    """Ledger-anchored cryptographic leak-source attribution verdict & single-use proof."""

    tenant_id: str
    artifact_id: str
    attributed_recipient_id: str
    watermark_epoch: int
    matched_segment_count: int
    min_quorum_segments_enforced: int
    issuance_audit_seq: int
    attribution_audit_seq: int
    sealed_attribution_proof: str


@dataclass(frozen=True)
class _IssuanceRecord:
    tenant_id: str
    artifact_id: str
    recipient_id: str
    canonical_recipient_id: str
    watermark_epoch: int
    segment_core_hashes: frozenset[str]
    shingles: frozenset[bytes]
    issuance_commitment_sha256: str
    issuance_audit_seq: int
    issuance_audit_hash: str
    issued_at_ms: int


class CryptographicProvenanceWatermarkGuard:
    """Stamps `Cf`-free recipient provenance watermarks, blocks Ouroboros loops & attributes leaks."""

    OP_COST_MICROS = 35

    def __init__(
        self,
        *,
        watermark_root_secret: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        clock: Callable[[], int | float] | None = None,
    ) -> None:
        if not isinstance(watermark_root_secret, (bytes, bytearray)) or len(watermark_root_secret) < 64:
            raise ValueError("watermark_root_secret must be at least 64 random bytes.")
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
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None.")

        self._wm_secret = bytes(watermark_root_secret)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._clock = clock

        self._lock = threading.Lock()
        self._last_now_ms: int = 0
        self._watermark_epoch: int = 1
        self._registered_secrets: list[str] = []
        # tenant_id -> OrderedDict[(artifact_id, canonical_recipient_id, epoch), _IssuanceRecord]
        self._issuances: OrderedDict[str, OrderedDict[tuple[str, str, int], _IssuanceRecord]] = OrderedDict()
        # Compact archive of evicted issuance (tenant_id, artifact_id, segment_core_hashes, shingles) for Ouroboros defense
        self._archived_shingles: deque[tuple[str, str, frozenset[str], frozenset[bytes]]] = deque(maxlen=4_096)
        # Known authentic commitment prefixes -> tenant_id for banner authenticity verification
        self._known_commit_prefixes: OrderedDict[tuple[str, int, str], str] = OrderedDict()
        # Global cross-tenant known ref-tags -> tenant_id for instant Ouroboros tag detection
        self._known_ref_tags: OrderedDict[str, str] = OrderedDict()
        self._consumed_proof_seqs: OrderedDict[int, int] = OrderedDict()
        self._evicted_proof_seq_watermark: int = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        if not isinstance(secret_value, str) or len(secret_value) < 6:
            raise ValueError("secret_value must be a string with at least 6 characters.")
        with self._lock:
            if secret_value not in self._registered_secrets:
                self._registered_secrets.append(secret_value)

    def _monotonic_now_ms_locked(self) -> int:
        if self._clock is None or self._clock is time.time:
            now_ms = time.time_ns() // 1_000_000
        else:
            raw = self._clock()
            if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or raw < 0:
                raise ValueError("Clock returned invalid timestamp.")
            now_ms = raw * 1000 if _is_strict_int(raw) else int(raw * 1000)
        if now_ms > self._last_now_ms:
            self._last_now_ms = now_ms
        return self._last_now_ms

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("CryptographicProvenanceWatermarkGuard requires an ACTIVE key in CryptoAgileKeyRing.")

    def rotate_watermark_epoch(self) -> int:
        with self._lock:
            self._watermark_epoch += 1
            return self._watermark_epoch

    @staticmethod
    def _validate_clean_document_text(text: object, label: str) -> str:
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_ARTIFACT_CHARS:
            raise ValueError(f"{label} must be a non-empty string <= {MAX_ARTIFACT_CHARS} chars.")
        for ch in text:
            code = ord(ch)
            if (code < 0x20 and ch not in ("\n", "\r", "\t")) or code == 0x7F:
                raise ValueError(f"{label} contains forbidden control characters.")
            if unicodedata.category(ch) == "Cf":
                raise ProvenanceWatermarkError(f"{label} contains forbidden Unicode format/BiDi character.")
        text.encode("utf-8")
        return text

    def issue_watermarked_artifact(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        artifact_id: str,
        recipient_id: str,
        plaintext_content: str,
    ) -> WatermarkedArtifactRelease:
        """Stamp `plaintext_content` with `>= 3` recipient-keyed HKDF provenance segment anchors."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(artifact_id, "artifact_id")
        _validate_id(recipient_id, "recipient_id")
        clean_text = self._validate_clean_document_text(plaintext_content, "plaintext_content")
        if _HEADER_BANNER_RE.search(clean_text) or _REF_TAG_RE.search(clean_text):
            raise ProvenanceWatermarkError(
                "plaintext_content cannot contain pre-existing '[vsk-provenance-v1:...]' banners or '(ref-...)' anchors."
            )

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="watermark:issue",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_watermark_buckets(
                ([claims.subject, artifact_id, recipient_id, clean_text],),
                registered_secrets=secrets_snap,
                context_label="watermarked artifact issuance",
            )

            segments = _split_clean_prose_segments(clean_text)
            if len(segments) < MIN_SEGMENTS_PER_ARTIFACT:
                raise ValueError(
                    f"plaintext_content must contain at least {MIN_SEGMENTS_PER_ARTIFACT} substantive segments "
                    f"(>= {MIN_SEGMENT_CORE_CHARS} normalized chars each) for quorum-attributable watermarking."
                )
            if len(segments) > MAX_SEGMENTS_PER_ARTIFACT:
                raise ValueError(f"plaintext_content exceeds {MAX_SEGMENTS_PER_ARTIFACT} segments.")

            canon_recipient = recipient_id.lower()
            seg_hashes_ordered: list[str] = []
            seen_seg_hashes: set[str] = set()
            for seg in segments:
                norm_core = _normalize_segment_core(seg)
                sh = _segment_core_sha256(norm_core)
                seg_hashes_ordered.append(sh)
                seen_seg_hashes.add(sh)

            if len(seen_seg_hashes) < MIN_ATTRIBUTION_QUORUM_SEGMENTS:
                raise ValueError(
                    f"plaintext_content must contain at least {MIN_ATTRIBUTION_QUORUM_SEGMENTS} distinct segments "
                    f"(duplicate repeated sentences cannot satisfy attribution quorum)."
                )

            shingles = _extract_word_shingles(clean_text)
            sorted_seg_hashes = sorted(seen_seg_hashes)

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                epoch = self._watermark_epoch
                t_map = self._issuances.get(claims.tenant_id)
                if t_map is None:
                    if len(self._issuances) >= MAX_TRACKED_TENANTS:
                        raise ProvenanceWatermarkError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                    t_map = OrderedDict()
                    self._issuances[claims.tenant_id] = t_map

                issuance_key = (artifact_id, canon_recipient, epoch)
                if issuance_key in t_map:
                    raise ProvenanceWatermarkError(
                        f"Artifact '{artifact_id}' was already issued to recipient '{recipient_id}' in epoch {epoch}."
                    )
                if len(t_map) >= MAX_ISSUANCES_PER_TENANT:
                    _, evicted_rec = t_map.popitem(last=False)
                    self._archived_shingles.append(
                        (
                            evicted_rec.tenant_id,
                            evicted_rec.artifact_id,
                            evicted_rec.segment_core_hashes,
                            evicted_rec.shingles,
                        )
                    )

                subkey = _derive_recipient_watermark_subkey(
                    watermark_root_secret=self._wm_secret,
                    tenant_id=claims.tenant_id,
                    artifact_id=artifact_id,
                    canonical_recipient_id=canon_recipient,
                    watermark_epoch=epoch,
                )

                stamped_lines: list[str] = []
                ref_tags: list[str] = []
                for seg_text, seg_hash in zip(segments, seg_hashes_ordered):
                    tag_hex = _compute_segment_ref_tag(subkey, seg_hash)
                    ref_tags.append(tag_hex)
                    if seg_text[-1] in ".!?":
                        stamped_lines.append(f"{seg_text[:-1]} (ref-{tag_hex}){seg_text[-1]}")
                    else:
                        stamped_lines.append(f"{seg_text} (ref-{tag_hex}).")

                commitment_sha256 = hashlib.sha256(
                    json.dumps(
                        {
                            "artifact_id": artifact_id,
                            "canonical_recipient_id": canon_recipient,
                            "ref_tags": ref_tags,
                            "segment_core_hashes": sorted_seg_hashes,
                            "tenant_id": claims.tenant_id,
                            "watermark_epoch": epoch,
                        },
                        separators=(",", ":"),
                        sort_keys=True,
                    ).encode("utf-8")
                ).hexdigest()

                banner = f"[vsk-provenance-v1:artifact={artifact_id}:epoch={epoch}:commit={commitment_sha256[:16]}]"
                watermarked_doc = banner + "\n" + "\n".join(stamped_lines)

                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="WATERMARKED_ARTIFACT_ISSUED",
                    details={
                        "artifact_id": artifact_id,
                        "distinct_segment_count": len(seen_seg_hashes),
                        "issuance_commitment_sha256": commitment_sha256,
                        "recipient_id": recipient_id,
                        "segment_core_hashes": sorted_seg_hashes,
                        "segment_count": len(segments),
                        "shingle_count": len(shingles),
                        "watermark_epoch": epoch,
                    },
                )
                t_map[issuance_key] = _IssuanceRecord(
                    tenant_id=claims.tenant_id,
                    artifact_id=artifact_id,
                    recipient_id=recipient_id,
                    canonical_recipient_id=canon_recipient,
                    watermark_epoch=epoch,
                    segment_core_hashes=frozenset(seen_seg_hashes),
                    shingles=shingles,
                    issuance_commitment_sha256=commitment_sha256,
                    issuance_audit_seq=entry.seq,
                    issuance_audit_hash=entry.entry_hash,
                    issued_at_ms=now_ms,
                )
                if len(self._known_commit_prefixes) >= 8_192:
                    self._known_commit_prefixes.popitem(last=False)
                self._known_commit_prefixes[(artifact_id, epoch, commitment_sha256[:16])] = claims.tenant_id
                for rt in ref_tags:
                    if len(self._known_ref_tags) >= 32_768:
                        self._known_ref_tags.popitem(last=False)
                    self._known_ref_tags[rt] = claims.tenant_id

            settle(self.OP_COST_MICROS)
            return WatermarkedArtifactRelease(
                tenant_id=claims.tenant_id,
                artifact_id=artifact_id,
                recipient_id=recipient_id,
                watermark_epoch=epoch,
                segment_count=len(segments),
                shingle_count=len(shingles),
                issuance_commitment_sha256=commitment_sha256,
                watermarked_text=watermarked_doc,
                issuance_audit_seq=entry.seq,
            )

    def guard_against_self_ingestion(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        candidate_external_text: str,
        source_label: str = "external-corpus",
        min_shingle_overlap_count: int = 4,
        min_shingle_overlap_pct: int = 35,
    ) -> str:
        """Block synthetic Ouroboros self-ingestion loops (both tagged AND tag-stripped prose!) in zero-float math."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(source_label, "source_label")
        clean_text = self._validate_clean_document_text(candidate_external_text, "candidate_external_text")
        if not _is_strict_int(min_shingle_overlap_count) or not (2 <= min_shingle_overlap_count <= 128):
            raise ValueError("min_shingle_overlap_count must be a strict integer in 2..128.")
        if not _is_strict_int(min_shingle_overlap_pct) or not (10 <= min_shingle_overlap_pct <= 100):
            raise ValueError("min_shingle_overlap_pct must be a strict integer in 10..100.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="watermark:verify",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_watermark_buckets(
                ([claims.subject, source_label, clean_text],),
                registered_secrets=secrets_snap,
                context_label="external self-ingestion check",
            )

            banner_matches = [
                (m.group(1), int(m.group(2)), m.group(3).lower())
                for m in _HEADER_BANNER_PARSE_RE.finditer(clean_text)
            ]
            has_unparsed_banner = _HEADER_BANNER_RE.search(clean_text) is not None and not banner_matches
            found_tags = [m.group(1).lower() for m in _REF_TAG_RE.finditer(clean_text)]
            cand_segments = _split_clean_prose_segments(clean_text)
            cand_seg_hashes = frozenset(_segment_core_sha256(_normalize_segment_core(s)) for s in cand_segments)
            # Extract ALL 5-word shingles across the entire candidate document (defeating >2,048-word prefix padding!)
            cand_shingles = _extract_word_shingles(clean_text, max_shingles=None)

            ouroboros_match: str | None = None
            unverified_banner_spoof = has_unparsed_banner
            with self._lock:
                for b_art, b_ep, b_com in banner_matches:
                    if (b_art, b_ep, b_com) in self._known_commit_prefixes:
                        ouroboros_match = "ExplicitProvenanceBanner"
                        break
                    unverified_banner_spoof = True

                if ouroboros_match is None:
                    for tg in found_tags:
                        if tg in self._known_ref_tags:
                            ouroboros_match = "ExplicitProvenanceRefTag"
                            break

                def _check_fingerprint(
                    owner_tid: str,
                    art_id: str,
                    rec_seg_hashes: frozenset[str],
                    rec_shingles: frozenset[bytes],
                ) -> str | None:
                    seg_overlap = len(cand_seg_hashes & rec_seg_hashes)
                    if seg_overlap >= 2:
                        return (
                            f"SegmentFingerprint:{art_id}"
                            if owner_tid == claims.tenant_id
                            else "CrossTenantSwarmSyntheticOutput"
                        )
                    if cand_shingles and rec_shingles:
                        sh_overlap = len(cand_shingles & rec_shingles)
                        # Containment denominator `min(|cand|, |rec|)` + verbatim 5-gram cluster threshold
                        # defeats both boilerplate-padding dilution and single-sentence excerpt laundering in zero-float math!
                        denom = min(len(cand_shingles), len(rec_shingles))
                        verbatim_cluster_floor = max(8, min_shingle_overlap_count * 2)
                        if sh_overlap >= verbatim_cluster_floor or (
                            sh_overlap >= min_shingle_overlap_count
                            and sh_overlap * 100 >= min_shingle_overlap_pct * denom
                        ):
                            return (
                                f"ShingleOverlap:{art_id}:{sh_overlap}"
                                if owner_tid == claims.tenant_id
                                else "CrossTenantSwarmSyntheticOutput"
                            )
                    return None

                if ouroboros_match is None:
                    for t_id, t_map in self._issuances.items():
                        for rec in t_map.values():
                            ouroboros_match = _check_fingerprint(
                                t_id, rec.artifact_id, rec.segment_core_hashes, rec.shingles
                            )
                            if ouroboros_match is not None:
                                break
                        if ouroboros_match is not None:
                            break

                if ouroboros_match is None:
                    for arch_tid, arch_art, arch_segs, arch_sh in self._archived_shingles:
                        ouroboros_match = _check_fingerprint(arch_tid, arch_art, arch_segs, arch_sh)
                        if ouroboros_match is not None:
                            break

            if ouroboros_match is not None:
                self._containment.record_tenant_anomaly(claims.tenant_id, f"OuroborosSelfIngestion:{source_label}")
                raise OuroborosSelfIngestionError(
                    f"Ouroboros synthetic self-ingestion loop blocked on '{source_label}': "
                    f"incoming text matches swarm-generated output ({ouroboros_match})!"
                )
            if unverified_banner_spoof:
                # Reject spoofed/forged provenance banners fail-closed WITHOUT firing false tenant containment strikes!
                raise ProvenanceWatermarkError(
                    f"Unauthenticated '[vsk-provenance-v1:...]' banner rejected on '{source_label}'."
                )

            settle(self.OP_COST_MICROS)
            return hashlib.sha256(clean_text.encode("utf-8")).hexdigest()

    @staticmethod
    def _extract_observed_segment_tag_pairs(no_banner: str) -> tuple[list[tuple[str, str]], int]:
        """Extract `(seg_sha256, ref_tag_hex)` pairs sequentially across arbitrary punctuation joining or dummy tags."""
        observed_pairs: list[tuple[str, str]] = []
        seen_pairs: set[tuple[str, str]] = set()
        distinct_seg_shas: set[str] = set()
        cursor = 0
        last_seg_sha: str | None = None

        for m in _REF_ANCHOR_SCAN_RE.finditer(no_banner):
            tag_hex = m.group(1).lower()
            slice_text = no_banner[cursor : m.start()]
            cursor = m.end()

            sub_parts = [_WS_RE.sub(" ", p).strip() for p in _SEGMENT_SPLIT_RE.split(slice_text)]
            non_empty = [p for p in sub_parts if p]
            seg_sha: str | None = None
            if non_empty:
                norm_core = _normalize_segment_core(non_empty[-1])
                if len(norm_core) >= MIN_SEGMENT_CORE_CHARS:
                    seg_sha = _segment_core_sha256(norm_core)
                    last_seg_sha = seg_sha
            elif len(_normalize_segment_core(slice_text)) == 0 and last_seg_sha is not None:
                # Back-to-back `(ref-REAL) (ref-DUMMY)` or `(ref-DUMMY) (ref-REAL)` on the same sentence:
                # attach to `last_seg_sha` so real tag still evaluates while per-candidate distinct `seg_sha`
                # counting prevents duplicate tags on 1 sentence from inflating quorum!
                seg_sha = last_seg_sha

            if seg_sha is not None and (seg_sha, tag_hex) not in seen_pairs:
                seen_pairs.add((seg_sha, tag_hex))
                distinct_seg_shas.add(seg_sha)
                observed_pairs.append((seg_sha, tag_hex))

        return observed_pairs, len(distinct_seg_shas)

    def attribute_leaked_excerpt(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        leaked_excerpt_text: str,
        expected_artifact_id: str | None = None,
        min_matched_segments: int = MIN_ATTRIBUTION_QUORUM_SEGMENTS,
    ) -> LeakAttributionVerdict:
        """Attribute a partial/header-stripped leaked excerpt via `>= 3` HKDF segment MACs + audit ledger verification."""
        _validate_tenant_id(expected_tenant_id)
        if expected_artifact_id is not None:
            _validate_id(expected_artifact_id, "expected_artifact_id")
        clean_excerpt = self._validate_clean_document_text(leaked_excerpt_text, "leaked_excerpt_text")
        if not _is_strict_int(min_matched_segments) or min_matched_segments < MIN_ATTRIBUTION_QUORUM_SEGMENTS:
            raise ValueError(f"min_matched_segments must be a strict integer >= {MIN_ATTRIBUTION_QUORUM_SEGMENTS}.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="watermark:attribute",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_watermark_buckets(
                ([claims.subject, clean_excerpt],),
                registered_secrets=secrets_snap,
                context_label="leaked excerpt attribution",
            )

            no_banner = _HEADER_BANNER_RE.sub("", clean_excerpt)
            observed_pairs, distinct_seg_count = self._extract_observed_segment_tag_pairs(no_banner)
            if distinct_seg_count < min_matched_segments:
                raise WatermarkAttributionInconclusiveError(
                    f"Leaked excerpt contains only {distinct_seg_count} distinct tagged segments "
                    f"(minimum quorum is {min_matched_segments})."
                )

            try:
                ledger_entries = self._audit.snapshot()
                self._audit.verify_integrity(ledger_entries, expected_count=len(ledger_entries))
            except AuditTamperError as exc:
                raise ProvenanceWatermarkError(f"Audit ledger tamper detected prior to leak attribution: {exc}") from exc

            with self._lock:
                t_map = self._issuances.get(claims.tenant_id)
                active_candidates = () if t_map is None else tuple(t_map.values())

            candidate_by_key: dict[tuple[str, str, int], _IssuanceRecord] = {
                (r.artifact_id, r.canonical_recipient_id, r.watermark_epoch): r for r in active_candidates
            }
            # Ledger-backed fallback reconstruction when older issuances aged out of the 512-entry LRU cache!
            for le in ledger_entries:
                if le.tenant_id != claims.tenant_id or le.action != "WATERMARKED_ARTIFACT_ISSUED":
                    continue
                le_det = json.loads(le.details_json, object_pairs_hook=_reject_duplicate_json_keys)
                art_id = le_det.get("artifact_id")
                rec_id = le_det.get("recipient_id")
                wm_ep = le_det.get("watermark_epoch")
                comm_sha = le_det.get("issuance_commitment_sha256")
                seg_hashes_raw = le_det.get("segment_core_hashes")
                if (
                    not isinstance(art_id, str)
                    or not isinstance(rec_id, str)
                    or not _is_strict_int(wm_ep)
                    or not _is_hex64(comm_sha)
                    or not isinstance(seg_hashes_raw, list)
                    or not all(_is_hex64(x) for x in seg_hashes_raw)
                ):
                    continue
                ckey = (art_id, rec_id.lower(), int(wm_ep))
                if ckey not in candidate_by_key:
                    candidate_by_key[ckey] = _IssuanceRecord(
                        tenant_id=claims.tenant_id,
                        artifact_id=art_id,
                        recipient_id=rec_id,
                        canonical_recipient_id=rec_id.lower(),
                        watermark_epoch=int(wm_ep),
                        segment_core_hashes=frozenset(str(x) for x in seg_hashes_raw),
                        shingles=frozenset(),
                        issuance_commitment_sha256=str(comm_sha),
                        issuance_audit_seq=le.seq,
                        issuance_audit_hash=le.entry_hash,
                        issued_at_ms=0,
                    )

            qualified: list[tuple[_IssuanceRecord, int]] = []
            for rec in candidate_by_key.values():
                if expected_artifact_id is not None and rec.artifact_id != expected_artifact_id:
                    continue
                subkey = _derive_recipient_watermark_subkey(
                    watermark_root_secret=self._wm_secret,
                    tenant_id=claims.tenant_id,
                    artifact_id=rec.artifact_id,
                    canonical_recipient_id=rec.canonical_recipient_id,
                    watermark_epoch=rec.watermark_epoch,
                )
                matched_distinct_segs: set[str] = set()
                for seg_sha, obs_tag in observed_pairs:
                    if seg_sha in matched_distinct_segs or seg_sha not in rec.segment_core_hashes:
                        continue
                    exp_tag = _compute_segment_ref_tag(subkey, seg_sha)
                    if hmac.compare_digest(obs_tag, exp_tag):
                        matched_distinct_segs.add(seg_sha)
                matched = len(matched_distinct_segs)
                if matched >= min_matched_segments:
                    # Cross-verify issuance record against the immutable TamperEvidentAuditLog anchor!
                    idx = rec.issuance_audit_seq - 1
                    if idx < 0 or idx >= len(ledger_entries):
                        raise ProvenanceWatermarkError("Issuance record audit_seq missing from verified ledger.")
                    le = ledger_entries[idx]
                    if (
                        le.seq != rec.issuance_audit_seq
                        or not hmac.compare_digest(le.entry_hash, rec.issuance_audit_hash)
                        or le.tenant_id != claims.tenant_id
                        or le.action != "WATERMARKED_ARTIFACT_ISSUED"
                    ):
                        raise ProvenanceWatermarkError("Issuance record header mismatch against audit ledger.")
                    le_det = json.loads(le.details_json, object_pairs_hook=_reject_duplicate_json_keys)
                    if (
                        le_det.get("artifact_id") != rec.artifact_id
                        or le_det.get("recipient_id") != rec.recipient_id
                        or le_det.get("watermark_epoch") != rec.watermark_epoch
                        or le_det.get("issuance_commitment_sha256") != rec.issuance_commitment_sha256
                    ):
                        raise ProvenanceWatermarkError("Issuance record details mismatch against audit ledger.")
                    qualified.append((rec, matched))

            if len(qualified) == 0:
                raise WatermarkAttributionInconclusiveError(
                    "Watermark attribution requires a verified quorum match; found 0 matching candidates."
                )
            if len(qualified) > 1:
                colluders = tuple(sorted({rec.recipient_id for rec, _ in qualified}))
                arts = tuple(sorted({rec.artifact_id for rec, _ in qualified}))
                with self._lock:
                    self._audit.append(
                        tenant_id=claims.tenant_id,
                        actor=claims.subject,
                        action="WATERMARK_COLLUSION_DETECTED",
                        details={
                            "attributed_recipients": list(colluders),
                            "candidate_count": len(qualified),
                            "matched_artifacts": list(arts),
                        },
                    )
                raise WatermarkCollusionDetectedError(
                    f"Multi-recipient watermark collage/collusion detected across {list(colluders)}!",
                    attributed_recipients=colluders,
                    matched_artifacts=arts,
                )

            winner_rec, winner_count = qualified[0]
            excerpt_sha256 = hashlib.sha256(clean_excerpt.encode("utf-8")).hexdigest()

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                proof_nonce = secrets.token_hex(16)
                att_entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="WATERMARK_LEAK_ATTRIBUTED",
                    details={
                        "artifact_id": winner_rec.artifact_id,
                        "attributed_recipient_id": winner_rec.recipient_id,
                        "excerpt_sha256": excerpt_sha256,
                        "issuance_audit_seq": winner_rec.issuance_audit_seq,
                        "issuance_commitment_sha256": winner_rec.issuance_commitment_sha256,
                        "matched_segment_count": winner_count,
                        "min_quorum_segments_enforced": min_matched_segments,
                        "proof_nonce": proof_nonce,
                        "watermark_epoch": winner_rec.watermark_epoch,
                    },
                )
                proof_doc = {
                    "actor_subject": claims.subject,
                    "artifact_id": winner_rec.artifact_id,
                    "attributed_recipient_id": winner_rec.recipient_id,
                    "audit_entry_hash": att_entry.entry_hash,
                    "audit_seq": att_entry.seq,
                    "excerpt_sha256": excerpt_sha256,
                    "issuance_audit_seq": winner_rec.issuance_audit_seq,
                    "issuance_commitment_sha256": winner_rec.issuance_commitment_sha256,
                    "issued_at_ms": now_ms,
                    "matched_segment_count": winner_count,
                    "min_quorum_segments_enforced": min_matched_segments,
                    "proof_nonce": proof_nonce,
                    "tenant_id": claims.tenant_id,
                    "watermark_epoch": winner_rec.watermark_epoch,
                }
                sealed_proof = self._keyring.seal(
                    purpose=WATERMARK_ATTRIBUTION_PROOF_PURPOSE,
                    payload=json.dumps(
                        proof_doc,
                        separators=(",", ":"),
                        sort_keys=True,
                        allow_nan=False,
                    ).encode("utf-8"),
                )

            settle(self.OP_COST_MICROS)
            return LeakAttributionVerdict(
                tenant_id=claims.tenant_id,
                artifact_id=winner_rec.artifact_id,
                attributed_recipient_id=winner_rec.recipient_id,
                watermark_epoch=winner_rec.watermark_epoch,
                matched_segment_count=winner_count,
                min_quorum_segments_enforced=min_matched_segments,
                issuance_audit_seq=winner_rec.issuance_audit_seq,
                attribution_audit_seq=att_entry.seq,
                sealed_attribution_proof=sealed_proof,
            )

    def verify_watermark_attribution_proof(
        self,
        *,
        sealed_attribution_proof: str,
        expected_tenant_id: str,
        expected_artifact_id: str,
        expected_recipient_id: str,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `telemetry:provenance-watermark-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(expected_artifact_id, "expected_artifact_id")
        _validate_id(expected_recipient_id, "expected_recipient_id")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if (
            not isinstance(sealed_attribution_proof, str)
            or not sealed_attribution_proof
            or len(sealed_attribution_proof) > 16_384
        ):
            raise WatermarkProofError("sealed_attribution_proof must be a non-empty bounded string.")

        self._ensure_active_key()
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_attribution_proof,
                expected_purpose=WATERMARK_ATTRIBUTION_PROOF_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 32)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, ValueError, UnicodeDecodeError) as exc:
            raise WatermarkProofError(f"Invalid or forged watermark attribution proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise WatermarkProofError("Watermark attribution proof payload must be a JSON object.")

        if (
            doc.get("tenant_id") != expected_tenant_id
            or doc.get("artifact_id") != expected_artifact_id
            or doc.get("attributed_recipient_id") != expected_recipient_id
        ):
            raise WatermarkProofError("Watermark attribution proof header claim mismatch.")

        audit_seq = doc.get("audit_seq")
        audit_hash = doc.get("audit_entry_hash")
        issuance_seq = doc.get("issuance_audit_seq")
        proof_nonce = doc.get("proof_nonce")
        matched_cnt = doc.get("matched_segment_count")
        min_quorum = doc.get("min_quorum_segments_enforced")
        if (
            not _is_strict_int(audit_seq)
            or int(audit_seq) <= 0
            or not _is_strict_int(issuance_seq)
            or int(issuance_seq) <= 0
            or int(issuance_seq) >= int(audit_seq)
            or not _is_hex64(audit_hash)
            or not isinstance(proof_nonce, str)
            or len(proof_nonce) < 16
            or not _is_strict_int(matched_cnt)
            or not _is_strict_int(min_quorum)
            or int(matched_cnt) < MIN_ATTRIBUTION_QUORUM_SEGMENTS
            or int(matched_cnt) < int(min_quorum)
        ):
            raise WatermarkProofError("Watermark attribution proof missing valid audit or quorum anchors.")

        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise WatermarkProofError(f"Audit ledger tamper detected during watermark proof check: {exc}") from exc
        idx = int(audit_seq) - 1
        iss_idx = int(issuance_seq) - 1
        if idx < 0 or idx >= len(entries) or iss_idx < 0 or iss_idx >= len(entries):
            raise WatermarkProofError("Watermark attribution proof audit_seq not present in ledger.")

        ledger_entry = entries[idx]
        iss_entry = entries[iss_idx]
        if (
            ledger_entry.seq != int(audit_seq)
            or not hmac.compare_digest(ledger_entry.entry_hash, str(audit_hash))
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.actor != doc.get("actor_subject")
            or ledger_entry.action != "WATERMARK_LEAK_ATTRIBUTED"
            or iss_entry.tenant_id != expected_tenant_id
            or iss_entry.action != "WATERMARKED_ARTIFACT_ISSUED"
        ):
            raise WatermarkProofError("Watermark attribution proof does not match ledger entry headers.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 32)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
            _precheck_json_nesting_depth(iss_entry.details_json, 32)
            iss_details = json.loads(iss_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ValueError) as exc:
            raise WatermarkProofError(f"Invalid anchored ledger details on watermark proof: {exc}") from exc

        if (
            ledger_details.get("proof_nonce") != proof_nonce
            or ledger_details.get("artifact_id") != expected_artifact_id
            or ledger_details.get("attributed_recipient_id") != expected_recipient_id
            or ledger_details.get("excerpt_sha256") != doc.get("excerpt_sha256")
            or ledger_details.get("issuance_audit_seq") != int(issuance_seq)
            or ledger_details.get("issuance_commitment_sha256") != doc.get("issuance_commitment_sha256")
            or ledger_details.get("matched_segment_count") != int(matched_cnt)
            or ledger_details.get("min_quorum_segments_enforced") != int(min_quorum)
            or ledger_details.get("watermark_epoch") != doc.get("watermark_epoch")
            or iss_details.get("artifact_id") != expected_artifact_id
            or iss_details.get("recipient_id") != expected_recipient_id
            or iss_details.get("issuance_commitment_sha256") != doc.get("issuance_commitment_sha256")
        ):
            raise WatermarkProofError("Watermark attribution proof details do not match anchored ledger payload.")

        seq_int = int(audit_seq)
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if seq_int <= self._evicted_proof_seq_watermark or seq_int in self._consumed_proof_seqs:
                raise WatermarkProofError("Replay blocked: watermark attribution proof already consumed.")
            if consume_once:
                if len(self._consumed_proof_seqs) >= 8_192:
                    evicted_seq = min(self._consumed_proof_seqs)
                    del self._consumed_proof_seqs[evicted_seq]
                    if evicted_seq > self._evicted_proof_seq_watermark:
                        self._evicted_proof_seq_watermark = evicted_seq
                self._consumed_proof_seqs[seq_int] = now_ms

        return MappingProxyType(dict(doc))
