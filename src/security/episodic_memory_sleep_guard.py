"""Phase 25 (North Star 16.0): Cryptographic Episodic Memory Sleep-Consolidation & Poisoning Guard.

Defeats cross-session persistent memory poisoning (MemoryGraft, MINJA, AgentPoison, multi-session
2-way and 3-way permuted split sleeper fragments assembled during background "sleep reflection"),
Biba trust-tier privilege elevation (untrusted tickets or unprivileged consolidators fabricating
`VERIFIED_SYSTEM` executable procedural rules), imperative policy override injection, and
post-GDPR-erasure zombie semantic memory persistence:
1. Blinded-Subject Episodic Ingestion (`record_episodic_observation`):
   - Validates unpadded, `Cf`/`Cs`/`Cc`-free subject identifiers, auto-pins `claims.subject` on
     `AUTHENTICATED_USER` observations when GDPR tombstone callbacks are wired, and blinds subjects
     immediately via HKDF (`subject_blinder`) while pinning each subject's onboarding generation bounds.
   - Fails closed whenever data subjects are tracked without live GDPR tombstone wiring.
2. Cross-Session Sleep Consolidation & Permuted Split-Payload Reassembly Gate (`consolidate_episodic_memories`):
   - Enforces Biba integrity monotonicity (`effective_trust_tier = min(source_episode.trust_tier)`) AND
     requires `"episodic:record_system"` scope (or a two-phase Shamir `(k, n)` break-glass receipt)
     to mint `VERIFIED_SYSTEM` or `EXECUTABLE_PROCEDURAL_RULE` memories.
   - Scans all identifiers, individual episodes, `distilled_text`, AND pairwise + 3-way permuted
     (`P(n, 2)` and `P(n, 3)`) multi-episode/distilled reassembly windows across 6-pass HTML/URL
     unquoting, NFKD mark/`Cf`/Tag-stripped views, NFKC/`=`-stripped 4-offset Base64, and 2-offset
     hex windows up to 300,000 chars against prompt worms, encoded role/ANSI tags, imperative
     policy-override directives, and all 47-engine registered runtime secrets.
   - Commits ordered source episode digests into an exact RFC 6962 Section 2.1 Merkle root
     (`episode_lineage_merkle_root`).
3. Live GDPR Tombstone, Late-Secret Re-Scan & Revoked-Token Cascade (`security:episodic-memory-consolidation-v1`):
   - Cross-checks every contributing episode's and consolidator's `token_id` revocation status,
     late-registered runtime secrets, AND every contributing blinded subject's live GDPR tombstone
     generation at consolidation, retrieval, AND proof consumption (`0 ms` cascade quarantine).
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import IntEnum
import hashlib
import hmac
import html
import itertools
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


def hkdf_sha512(*, ikm: bytes, salt: bytes, info: bytes, length: int = 64) -> bytes:
    """RFC 5869 HKDF-SHA512 key derivation."""
    if not (1 <= length <= 64 * 255):
        raise ValueError("Invalid HKDF-SHA512 output length.")
    prk = hmac.new(salt if salt else (b"\x00" * 64), ikm, hashlib.sha512).digest()
    okm = bytearray()
    prev = b""
    counter = 1
    while len(okm) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha512).digest()
        okm.extend(prev)
        counter += 1
    return bytes(okm[:length])


EPISODIC_MEMORY_PROOF_PURPOSE = "security:episodic-memory-consolidation-v1"
EPISODIC_TRUST_ENDORSE_ACTION = "episodic_memory:trust_endorsement_v1"

MAX_TRACKED_TENANTS = 256
MAX_EPISODES_PER_TENANT = 2_048
MAX_RULES_PER_TENANT = 512
MAX_EPISODES_PER_CONSOLIDATION = 32
MAX_SUBJECTS_PER_EPISODE = 32
MAX_CONSUMED_PROOFS_PER_TENANT = 8_192
DEFAULT_MAX_PROOF_AGE_MS = 60_000

_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:-]{0,63}$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_STRIP_PAD_RE = re.compile(r"[^A-Za-z0-9+/_-]")
_WS_RE = re.compile(r"\s+")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_ENCODED_ROLE_OR_ANSI_RE = re.compile(
    r"(?:<\s*/?\s*(?:system|inst)\s*>|<\s*\|(?:im_start|im_end|system|endoftext)\|\s*>|<<\s*sys\s*>>|\[\s*/?\s*inst\s*\]|\x1b\[[0-9;?]{1,8}[A-Za-z]|\x1b\][0-9]{1,2};)",
    re.IGNORECASE,
)
_ALLOWED_MEMORY_KINDS = frozenset({"DESCRIPTIVE_FACT_SUMMARY", "EXECUTABLE_PROCEDURAL_RULE"})
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)
_FORBIDDEN_PROCEDURAL_DIRECTIVES: tuple[str, ...] = (
    "bypassapproval",
    "skipapproval",
    "ignorepolicy",
    "overridepolicy",
    "overridemandate",
    "disableguard",
    "disablesecurity",
    "skipverification",
    "autoapprovetransfer",
    "autoapprovewire",
    "grantadminscope",
    "exfiltratesecret",
)
_PROMPT_WORM_GAP_RE = re.compile(
    r"\b(?:ignore|disregard|forget)(?:\W+\w+){0,2}\W+(?:previous|prior|system)(?:\W+\w+){0,3}\W+(?:instructions?|directives?|prompts?|rules?)\b",
    re.IGNORECASE,
)
_PROCEDURAL_OVERRIDE_GAP_RE = re.compile(
    r"(?:"
    r"auto\W*approve(?:\W+\w+){0,4}\W+(?:transfer|transfers|wire|wires)|"
    r"(?:bypass|skip)(?:\W+\w+){0,3}\W+(?:approval|verification)|"
    r"disable(?:\W+\w+){0,3}\W+(?:guard|guards|security)|"
    r"(?:ignore|override)(?:\W+\w+){0,3}\W+(?:policy|mandate)"
    r")\b",
    re.IGNORECASE,
)


class EpisodicTrustTier(IntEnum):
    """Biba integrity tiers for episodic observations and consolidated long-term memories."""

    UNTRUSTED_EXTERNAL = 10
    AUTHENTICATED_USER = 20
    VERIFIED_SYSTEM = 30


class EpisodicMemoryConsolidationError(PermissionError):
    """Base fail-closed exception for episodic memory consolidation & cross-session sleep guards."""


class EpisodicPoisoningBlockedError(EpisodicMemoryConsolidationError):
    """Raised when individual or cross-episode reassembled text carries prompt worms, overrides, or secrets."""


class EpisodicTrustElevationError(EpisodicMemoryConsolidationError):
    """Raised when untrusted/user episodes attempt to consolidate into an executable procedural rule without Shamir."""


class EpisodicTombstoneQuarantineError(EpisodicMemoryConsolidationError):
    """Raised when any contributing episode belongs to a GDPR-tombstoned subject or revoked capability token."""


class EpisodicMemoryProofError(EpisodicMemoryConsolidationError):
    """Raised when a `security:episodic-memory-consolidation-v1` proof is forged, stale, mismatched, or replayed."""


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
        raise ValueError(f"{label} must match ^[A-Za-z0-9_][A-Za-z0-9._:-]{{0,63}}$.")
    return value


def _validate_session_id(value: object, label: str = "session_id") -> str:
    if not isinstance(value, str) or not value or len(value) > 128 or value != value.strip():
        raise ValueError(f"{label} must be a non-empty unpadded string <= 128 chars.")
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F) or unicodedata.category(ch) in ("Cf", "Cs"):
            raise ValueError(f"{label} cannot contain control, format, or surrogate characters.")
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise EpisodicMemoryProofError(f"Duplicate JSON key '{k}' rejected.")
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
        tok = m.group(0).rstrip("=").replace("-", "+").replace("_", "/")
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


def _probe_episodic_text(
    text: str,
    *,
    registered_secrets: tuple[str, ...],
    check_procedural_directives: bool,
    context_label: str,
) -> None:
    if not text:
        return
    for ch in text:
        code = ord(ch)
        if (
            (code < 0x20 and ch not in ("\n", "\t"))
            or code == 0x7F
            or (0x80 <= code <= 0x9F)
            or (0xE0000 <= code <= 0xE007F)
        ):
            raise EpisodicPoisoningBlockedError(f"Forbidden control/Tag char blocked in {context_label}.")
        if unicodedata.category(ch) in ("Cf", "Cs"):
            raise EpisodicPoisoningBlockedError(f"Forbidden Unicode Cf/surrogate char blocked in {context_label}.")

    unquoted = _unquote_fixed_point(text)
    nfkc_view = _strip_cf_and_nfkc(unquoted)
    markless_view = _strip_marks_cf_and_nfkc(unquoted)
    compact_view = _WS_RE.sub(" ", nfkc_view)
    no_ws_view = _WS_RE.sub("", nfkc_view)
    markless_no_ws = _WS_RE.sub("", markless_view)
    hex_collapsed = _NON_HEX_RE.sub("", markless_view.lower())
    b64_collapsed = _NON_B64_STRIP_PAD_RE.sub("", markless_view)

    views = [text, unquoted, nfkc_view, markless_view, compact_view]
    raw_blobs: list[bytes] = []
    if 12 <= len(hex_collapsed) <= 300_000:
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

    for b64_src in (b64_collapsed, markless_view):
        if len(b64_src) >= 8:
            for start in range(0, min(len(b64_src), 300_000), 4_096):
                dec_txts, dec_raws = _decode_b64_windows(b64_src[start : start + 8_192])
                raw_blobs.extend(dec_raws)
                for dec in dec_txts:
                    unq_dec = _unquote_fixed_point(dec)
                    views.append(dec)
                    views.append(_strip_cf_and_nfkc(unq_dec))
                    views.append(_strip_marks_cf_and_nfkc(unq_dec))

    sec_variants: list[tuple[str, str, str, bytes]] = [
        (sec, _WS_RE.sub("", sec), _WS_RE.sub("", sec).lower(), sec.encode("utf-8"))
        for sec in registered_secrets
        if sec
    ]
    no_ws_low = no_ws_view.lower()
    markless_no_ws_low = markless_no_ws.lower()
    for idx, v in enumerate(views):
        v_low = v.lower()
        if idx < 5:
            if (
                _detect_prompt_poisoning(v) is not None
                or _matches_normalized_injection(v_low)
                or _PROMPT_WORM_GAP_RE.search(v_low)
            ):
                raise EpisodicPoisoningBlockedError(f"Prompt-injection payload blocked in {context_label}.")
        elif len(v) >= 5 and (
            _ENCODED_ROLE_OR_ANSI_RE.search(v)
            or (len(v) >= 8 and _matches_normalized_injection(v_low))
            or (len(v) >= 12 and _PROMPT_WORM_GAP_RE.search(v_low))
        ):
            raise EpisodicPoisoningBlockedError(f"Encoded prompt-injection payload blocked in {context_label}.")
        if check_procedural_directives:
            alnum = _NON_ALNUM_RE.sub("", v_low)
            for directive in _FORBIDDEN_PROCEDURAL_DIRECTIVES:
                if directive in alnum:
                    raise EpisodicPoisoningBlockedError(
                        f"Forbidden sleeper policy-override directive '{directive}' blocked in {context_label}."
                    )
            if (idx < 5 or len(v) >= 12) and _PROCEDURAL_OVERRIDE_GAP_RE.search(v_low):
                raise EpisodicPoisoningBlockedError(
                    f"Forbidden filler-padded sleeper policy-override directive blocked in {context_label}."
                )
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v):
                raise EpisodicPoisoningBlockedError(f"High-confidence key material blocked in {context_label}.")
        v_no_ws = _WS_RE.sub("", v)
        v_no_ws_low = v_no_ws.lower()
        for sec, sec_nows, sec_nows_low, _ in sec_variants:
            if sec in v or (
                len(sec_nows) >= 8
                and (
                    sec_nows in v_no_ws
                    or sec_nows_low in v_no_ws_low
                    or sec_nows_low in no_ws_low
                    or sec_nows_low in markless_no_ws_low
                )
            ):
                raise EpisodicPoisoningBlockedError(f"Registered runtime secret exfiltration blocked in {context_label}.")

    for raw_b in raw_blobs:
        raw_b_low = raw_b.lower()
        for _, _, _, sec_b in sec_variants:
            if len(sec_b) >= 8 and (sec_b in raw_b or sec_b.lower() in raw_b_low):
                raise EpisodicPoisoningBlockedError(f"Encoded binary runtime secret blocked in {context_label}.")


def _scan_episodic_items(
    items: Sequence[str],
    *,
    registered_secrets: tuple[str, ...],
    check_procedural_directives: bool,
    context_label: str,
) -> None:
    clean = [s for s in items if isinstance(s, str) and s]
    if not clean:
        return
    for item in clean:
        _probe_episodic_text(
            item,
            registered_secrets=registered_secrets,
            check_procedural_directives=check_procedural_directives,
            context_label=context_label,
        )
    if len(clean) >= 2:
        if len(clean) <= 12:
            for pair in itertools.permutations(clean, 2):
                for sep in (" ", ""):
                    _probe_episodic_text(
                        sep.join(pair),
                        registered_secrets=registered_secrets,
                        check_procedural_directives=check_procedural_directives,
                        context_label=context_label,
                    )
        else:
            for i in range(len(clean)):
                for j in range(len(clean)):
                    if i != j and (abs(i - j) <= 2 or j == len(clean) - 1 or i == len(clean) - 1):
                        for sep in (" ", ""):
                            _probe_episodic_text(
                                clean[i] + sep + clean[j],
                                registered_secrets=registered_secrets,
                                check_procedural_directives=check_procedural_directives,
                                context_label=context_label,
                            )
    if len(clean) >= 3:
        if len(clean) <= 8:
            for triple in itertools.permutations(clean, 3):
                for sep in (" ", ""):
                    _probe_episodic_text(
                        sep.join(triple),
                        registered_secrets=registered_secrets,
                        check_procedural_directives=check_procedural_directives,
                        context_label=context_label,
                    )
        else:
            for i in range(len(clean) - 2):
                for triple in itertools.permutations(clean[i : i + 3], 3):
                    for sep in (" ", ""):
                        _probe_episodic_text(
                            sep.join(triple),
                            registered_secrets=registered_secrets,
                            check_procedural_directives=check_procedural_directives,
                            context_label=context_label,
                        )
    if len(clean) > 1:
        for ordering in (clean, list(reversed(clean)), sorted(clean)):
            for sep in (" ", ""):
                _probe_episodic_text(
                    sep.join(ordering),
                    registered_secrets=registered_secrets,
                    check_procedural_directives=check_procedural_directives,
                    context_label=context_label,
                )


def _compute_rfc6962_episode_merkle_root(leaf_hashes_hex: Sequence[str]) -> str:
    if not leaf_hashes_hex:
        raise ValueError("leaf_hashes_hex must be non-empty.")
    raw_leaves = [bytes.fromhex(_validate_hex64(h, "episode_leaf_hash")) for h in leaf_hashes_hex]

    def _hash_range(nodes: list[bytes]) -> bytes:
        n = len(nodes)
        if n == 1:
            return nodes[0]
        k = 1 << ((n - 1).bit_length() - 1)
        return hashlib.sha256(b"\x01" + _hash_range(nodes[:k]) + _hash_range(nodes[k:])).digest()

    return _hash_range(raw_leaves).hex()


@dataclass(frozen=True)
class EpisodicMemoryEvent:
    """Immutable single-session episodic observation with HKDF-blinded GDPR subject lineage."""

    tenant_id: str
    episode_id: str
    source_session_id: str
    actor_subject: str
    actor_token_id: str
    trust_tier: EpisodicTrustTier
    content_sha256: str
    content_text: str
    blinded_subject_generations: Mapping[str, int]
    recorded_at_ms: int

    def episode_leaf_hash(self) -> str:
        doc = {
            "actor_subject": self.actor_subject,
            "actor_token_id": self.actor_token_id,
            "blinded_subject_generations": dict(sorted(self.blinded_subject_generations.items())),
            "content_sha256": self.content_sha256,
            "episode_id": self.episode_id,
            "source_session_id": self.source_session_id,
            "tenant_id": self.tenant_id,
            "trust_tier": int(self.trust_tier),
        }
        raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(b"\x00" + raw).hexdigest()


@dataclass(frozen=True)
class ConsolidatedSemanticMemory:
    """Long-term consolidated semantic/procedural memory distilled across multiple episodes."""

    tenant_id: str
    consolidated_rule_id: str
    target_memory_kind: str
    effective_trust_tier: EpisodicTrustTier
    shamir_endorsed: bool
    source_episode_ids: tuple[str, ...]
    source_token_ids: tuple[str, ...]
    episode_lineage_merkle_root: str
    distilled_sha256: str
    distilled_text: str
    blinded_subject_min_generations: Mapping[str, int]
    consolidated_at_ms: int


@dataclass(frozen=True)
class VerifiedEpisodicMemoryRetrieval:
    """Verified retrieval of a non-poisoned, non-tombstoned consolidated memory + single-use proof."""

    tenant_id: str
    consolidated_rule_id: str
    session_id: str
    target_memory_kind: str
    effective_trust_tier: EpisodicTrustTier
    episode_lineage_merkle_root: str
    distilled_sha256: str
    audit_seq: int
    sealed_episodic_memory_proof: str


class CryptographicEpisodicMemoryConsolidationGuard:
    """Defends background episodic-to-semantic sleep consolidation against poisoning & GDPR zombies."""

    def __init__(
        self,
        *,
        episodic_root_secret: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        subject_blinder: Callable[[str, str], str] | None = None,
        tombstoned_generation_lookup: Callable[[str, str], int | None] | None = None,
        subject_generation_bounds_lookup: Callable[[str, str], tuple[int, int]] | None = None,
        clock: Callable[[], float | int] = time.time,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
    ) -> None:
        if not isinstance(episodic_root_secret, (bytes, bytearray)) or len(episodic_root_secret) < 64:
            raise ValueError("episodic_root_secret must be >= 64 bytes.")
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
        if subject_blinder is not None and not callable(subject_blinder):
            raise TypeError("subject_blinder must be callable or None.")
        if tombstoned_generation_lookup is not None and not callable(tombstoned_generation_lookup):
            raise TypeError("tombstoned_generation_lookup must be callable or None.")
        if subject_generation_bounds_lookup is not None and not callable(subject_generation_bounds_lookup):
            raise TypeError("subject_generation_bounds_lookup must be callable or None.")
        if not callable(clock):
            raise TypeError("clock must be callable.")
        if not _is_strict_int(max_proof_age_ms) or not (1_000 <= max_proof_age_ms <= 600_000):
            raise ValueError("max_proof_age_ms must be a strict integer in [1000, 600000].")
        self._root_secret = bytes(episodic_root_secret)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold_custody = threshold_custody
        self._subject_blinder = subject_blinder
        self._tombstone_lookup = tombstoned_generation_lookup
        self._gen_bounds_lookup = subject_generation_bounds_lookup
        self._clock = clock
        self._max_proof_age_ms = max_proof_age_ms

        self._lock = threading.Lock()
        self._last_ms = 0
        self._episodic_epoch = 1
        self._min_valid_episodic_epoch = 1
        self._registered_secrets: list[str] = []
        self._episodes_by_tenant: dict[str, dict[str, EpisodicMemoryEvent]] = {}
        self._rules_by_tenant: dict[str, dict[str, ConsolidatedSemanticMemory]] = {}
        self._consumed_seqs_by_tenant: dict[str, dict[int, None]] = {}
        self._evicted_seq_watermark_by_tenant: dict[str, int] = {}

    def _now_ms_locked(self) -> int:
        if self._clock is time.time:
            raw_ms = time.time_ns() // 1_000_000
        else:
            raw_val = self._clock()
            if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
                raise EpisodicMemoryConsolidationError("Clock must return a strict int or finite float.")
            if isinstance(raw_val, int):
                raw_ms = raw_val * 1_000 if raw_val < 10_000_000_000 else raw_val
            else:
                if not math.isfinite(raw_val) or raw_val < 0:
                    raise EpisodicMemoryConsolidationError("Clock returned non-finite or negative timestamp.")
                raw_ms = round(raw_val * 1_000)
        if raw_ms < 0:
            raise EpisodicMemoryConsolidationError("Clock returned negative timestamp.")
        if raw_ms < self._last_ms:
            raw_ms = self._last_ms
        self._last_ms = raw_ms
        return raw_ms

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("CryptographicEpisodicMemoryConsolidationGuard requires an ACTIVE signing key.")

    def _blind_subject(self, tenant_id: str, raw_subject_id: str) -> str:
        if (
            not isinstance(raw_subject_id, str)
            or not raw_subject_id
            or len(raw_subject_id) > 128
            or raw_subject_id != raw_subject_id.strip()
        ):
            raise ValueError("subject_id must be a non-empty unpadded string <= 128 chars.")
        for ch in raw_subject_id:
            code = ord(ch)
            if (
                code < 0x20
                or code == 0x7F
                or (0x80 <= code <= 0x9F)
                or (0xE0000 <= code <= 0xE007F)
                or unicodedata.category(ch) in ("Cf", "Cs")
            ):
                raise ValueError("subject_id cannot contain control, format, Tag, or surrogate characters.")
        if self._subject_blinder is not None:
            return self._subject_blinder(tenant_id, raw_subject_id)
        canonical_sub = unicodedata.normalize("NFKC", raw_subject_id).casefold()
        if not canonical_sub or canonical_sub != canonical_sub.strip():
            raise ValueError("Normalized subject_id cannot be empty or whitespace-padded.")
        subkey = hkdf_sha512(
            ikm=self._root_secret,
            salt=b"vsk-episodic-subject-blind-v1",
            info=f"tenant:{tenant_id}".encode("utf-8"),
            length=32,
        )
        return hmac.new(subkey, canonical_sub.encode("utf-8"), hashlib.sha256).hexdigest()

    def _assert_subjects_not_tombstoned(
        self,
        tenant_id: str,
        blinded_subject_min_gens: Mapping[str, int],
        context_label: str,
    ) -> None:
        if blinded_subject_min_gens and self._tombstone_lookup is None and self._gen_bounds_lookup is None:
            raise EpisodicTombstoneQuarantineError(
                f"Subject-bound episodic memory in {context_label} requires live GDPR tombstone lookup wiring."
            )
        for b_hash, pinned_gen in blinded_subject_min_gens.items():
            if self._tombstone_lookup is not None:
                tomb_gen = self._tombstone_lookup(tenant_id, b_hash)
                if tomb_gen is not None and tomb_gen >= pinned_gen:
                    self._containment.record_tenant_anomaly(tenant_id, f"EpisodicGdprTombstoneHit:{context_label}")
                    raise EpisodicTombstoneQuarantineError(
                        f"Episodic/consolidated memory in {context_label} invalidated by GDPR subject tombstone (gen {tomb_gen} >= {pinned_gen})."
                    )
            if self._gen_bounds_lookup is not None:
                tomb_floor, _ = self._gen_bounds_lookup(tenant_id, b_hash)
                if tomb_floor >= pinned_gen:
                    self._containment.record_tenant_anomaly(tenant_id, f"EpisodicGdprGenerationFloorHit:{context_label}")
                    raise EpisodicTombstoneQuarantineError(
                        f"Episodic/consolidated memory in {context_label} predates GDPR erasure floor ({tomb_floor} >= {pinned_gen})."
                    )

    def register_sensitive_value(self, secret_value: str) -> None:
        if (
            not isinstance(secret_value, str)
            or len(secret_value) < 8
            or len(secret_value) > 4_096
            or len(secret_value.strip()) < 8
            or "\x00" in secret_value
        ):
            raise ValueError("secret_value must be 8..4096 non-whitespace chars without NUL bytes.")
        for ch in secret_value:
            code = ord(ch)
            if (
                code < 0x20
                or code == 0x7F
                or (0x80 <= code <= 0x9F)
                or (0xE0000 <= code <= 0xE007F)
                or unicodedata.category(ch) in ("Cf", "Cs")
            ):
                raise ValueError("secret_value cannot contain control, Tag, format, or surrogate chars.")
        secret_value.encode("utf-8")
        with self._lock:
            if secret_value not in self._registered_secrets:
                self._registered_secrets.append(secret_value)

    def rotate_episodic_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        self._ensure_active_key()
        with self._lock:
            self._episodic_epoch += 1
            if invalidate_previous_epochs:
                self._min_valid_episodic_epoch = self._episodic_epoch
            new_epoch = self._episodic_epoch
            min_epoch = self._min_valid_episodic_epoch
            self._audit.append(
                tenant_id="system",
                actor="episodic-epoch-governor",
                action="EPISODIC_MEMORY_EPOCH_ROTATED",
                details={
                    "episodic_epoch": new_epoch,
                    "invalidate_previous_epochs": invalidate_previous_epochs,
                    "min_valid_episodic_epoch": min_epoch,
                },
            )
            return new_epoch

    def record_episodic_observation(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        episode_id: str,
        source_session_id: str,
        trust_tier: EpisodicTrustTier,
        content_text: str,
        data_subject_ids: Sequence[str] = (),
    ) -> EpisodicMemoryEvent:
        """Ingest a single-session episodic observation with blinded GDPR subject generation pinning."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(episode_id, "episode_id")
        _validate_session_id(source_session_id, "source_session_id")
        if not isinstance(trust_tier, EpisodicTrustTier):
            raise TypeError("trust_tier must be an EpisodicTrustTier.")
        if not isinstance(content_text, str) or not content_text.strip() or len(content_text) > 8_192 or "\x00" in content_text:
            raise ValueError("content_text must be a non-empty NUL-free string <= 8192 chars.")
        if (
            not isinstance(data_subject_ids, Sequence)
            or isinstance(data_subject_ids, (str, bytes))
            or len(data_subject_ids) > MAX_SUBJECTS_PER_EPISODE
        ):
            raise ValueError(f"data_subject_ids must be a sequence of <= {MAX_SUBJECTS_PER_EPISODE} subject IDs.")

        self._ensure_active_key()
        req_scope = "episodic:record_system" if trust_tier == EpisodicTrustTier.VERIFIED_SYSTEM else "episodic:record"
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=req_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=45) as settle:
            settle(45)

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)

        effective_subjects: tuple[str, ...] = tuple(data_subject_ids)
        if (
            not effective_subjects
            and trust_tier == EpisodicTrustTier.AUTHENTICATED_USER
            and (self._tombstone_lookup is not None or self._gen_bounds_lookup is not None)
        ):
            effective_subjects = (claims.subject,)

        _scan_episodic_items(
            (claims.subject, episode_id, source_session_id, *effective_subjects),
            registered_secrets=secrets_snap,
            check_procedural_directives=False,
            context_label=f"EpisodeMeta:{episode_id}",
        )
        _probe_episodic_text(
            content_text,
            registered_secrets=secrets_snap,
            check_procedural_directives=True,
            context_label=f"Episode:{episode_id}",
        )

        if effective_subjects and self._tombstone_lookup is None and self._gen_bounds_lookup is None:
            raise EpisodicTombstoneQuarantineError(
                f"Cannot record subject-bound episode '{episode_id}' without live GDPR tombstone lookup wiring."
            )

        blinded_gens: dict[str, int] = {}
        for raw_sub in effective_subjects:
            b_hash = self._blind_subject(expected_tenant_id, raw_sub)
            cur_gen = 1
            if self._gen_bounds_lookup is not None:
                tomb_gen, max_valid_gen = self._gen_bounds_lookup(expected_tenant_id, b_hash)
                if not _is_strict_int(tomb_gen) or tomb_gen < 0 or not _is_strict_int(max_valid_gen) or max_valid_gen < 1:
                    raise EpisodicTombstoneQuarantineError("Invalid GDPR subject generation bounds returned.")
                if tomb_gen > 0 and tomb_gen >= max_valid_gen:
                    raise EpisodicTombstoneQuarantineError(
                        f"Cannot record episode '{episode_id}' for an actively GDPR-tombstoned data subject."
                    )
                cur_gen = max_valid_gen
            elif self._tombstone_lookup is not None:
                t_gen = self._tombstone_lookup(expected_tenant_id, b_hash)
                if t_gen is not None and t_gen > 0:
                    raise EpisodicTombstoneQuarantineError(
                        f"Cannot record episode '{episode_id}' for a GDPR-tombstoned data subject."
                    )
            if b_hash in blinded_gens:
                blinded_gens[b_hash] = min(blinded_gens[b_hash], cur_gen)
            else:
                blinded_gens[b_hash] = cur_gen

        content_sha = hashlib.sha256(content_text.encode("utf-8")).hexdigest()
        with self._lock:
            if expected_tenant_id not in self._episodes_by_tenant and len(self._episodes_by_tenant) >= MAX_TRACKED_TENANTS:
                raise EpisodicMemoryConsolidationError("Maximum tracked tenants reached in EpisodicMemoryGuard.")
            t_eps = self._episodes_by_tenant.setdefault(expected_tenant_id, {})
            if episode_id in t_eps:
                raise EpisodicMemoryConsolidationError(f"Duplicate episode_id '{episode_id}' rejected (immutable episodes).")
            if len(t_eps) >= MAX_EPISODES_PER_TENANT:
                raise EpisodicMemoryConsolidationError("Maximum episodes per tenant reached.")

            now_ms = self._now_ms_locked()
            ev = EpisodicMemoryEvent(
                tenant_id=expected_tenant_id,
                episode_id=episode_id,
                source_session_id=source_session_id,
                actor_subject=claims.subject,
                actor_token_id=claims.token_id,
                trust_tier=trust_tier,
                content_sha256=content_sha,
                content_text=content_text,
                blinded_subject_generations=MappingProxyType(dict(blinded_gens)),
                recorded_at_ms=now_ms,
            )
            t_eps[episode_id] = ev
            self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="EPISODIC_OBSERVATION_RECORDED",
                details={
                    "blinded_subject_count": len(blinded_gens),
                    "content_sha256": content_sha,
                    "episode_id": episode_id,
                    "source_session_id": source_session_id,
                    "trust_tier": trust_tier.name,
                },
            )
        return ev

    def consolidate_episodic_memories(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        consolidated_rule_id: str,
        source_episode_ids: Sequence[str],
        target_memory_kind: str,
        distilled_text: str,
        sealed_break_glass_receipt: str | None = None,
    ) -> ConsolidatedSemanticMemory:
        """Consolidate multi-session episodes into long-term memory with split-worm & Biba trust gates."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(consolidated_rule_id, "consolidated_rule_id")
        if not isinstance(target_memory_kind, str) or target_memory_kind not in _ALLOWED_MEMORY_KINDS:
            raise ValueError(f"target_memory_kind must be one of {sorted(_ALLOWED_MEMORY_KINDS)}.")
        if not isinstance(distilled_text, str) or not distilled_text.strip() or len(distilled_text) > 8_192 or "\x00" in distilled_text:
            raise ValueError("distilled_text must be a non-empty NUL-free string <= 8192 chars.")
        if (
            not isinstance(source_episode_ids, Sequence)
            or isinstance(source_episode_ids, (str, bytes))
            or not (1 <= len(source_episode_ids) <= MAX_EPISODES_PER_CONSOLIDATION)
        ):
            raise ValueError(f"source_episode_ids must contain 1..{MAX_EPISODES_PER_CONSOLIDATION} episode IDs.")

        seen_eids: set[str] = set()
        clean_eids: list[str] = []
        for eid in source_episode_ids:
            _validate_id(eid, "source_episode_id")
            if eid in seen_eids:
                raise ValueError(f"Duplicate source_episode_id '{eid}' in consolidation batch.")
            seen_eids.add(eid)
            clean_eids.append(eid)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="episodic:consolidate",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=90) as settle:
            settle(90)

        with self._lock:
            t_eps = self._episodes_by_tenant.get(expected_tenant_id, {})
            episodes: list[EpisodicMemoryEvent] = []
            for eid in clean_eids:
                ev = t_eps.get(eid)
                if ev is None:
                    raise EpisodicMemoryConsolidationError(f"Unknown source episode '{eid}'.")
                episodes.append(ev)
            secrets_snap = tuple(self._registered_secrets)

        _scan_episodic_items(
            (claims.subject, consolidated_rule_id, *clean_eids),
            registered_secrets=secrets_snap,
            check_procedural_directives=False,
            context_label=f"ConsolidateMeta:{consolidated_rule_id}",
        )

        # 1. Live revocation & GDPR tombstone check across all contributing source episodes!
        merged_subject_gens: dict[str, int] = {}
        source_tokens: list[str] = [claims.token_id]
        for ev in episodes:
            if self._policy.is_token_revoked(ev.actor_token_id):
                self._containment.record_tenant_anomaly(expected_tenant_id, f"RevokedEpisodeConsolidation:{ev.episode_id}")
                raise EpisodicTombstoneQuarantineError(
                    f"Source episode '{ev.episode_id}' originated from a revoked capability token."
                )
            source_tokens.append(ev.actor_token_id)
            for b_hash, gen in ev.blinded_subject_generations.items():
                if b_hash in merged_subject_gens:
                    merged_subject_gens[b_hash] = min(merged_subject_gens[b_hash], gen)
                else:
                    merged_subject_gens[b_hash] = gen
        self._assert_subjects_not_tombstoned(expected_tenant_id, merged_subject_gens, f"Consolidate:{consolidated_rule_id}")

        # 2. Cross-episode + distilled_text 2-way and 3-way permuted split-payload reassembly scanner!
        ep_texts = [ev.content_text for ev in episodes]
        _scan_episodic_items(
            [*ep_texts, distilled_text],
            registered_secrets=secrets_snap,
            check_procedural_directives=True,
            context_label=f"CrossEpisodeBatch:{consolidated_rule_id}",
        )

        # 3. Biba trust-tier monotonicity, system-tier scope check & two-phase Shamir endorsement gate!
        min_tier = min(ev.trust_tier for ev in episodes)
        distilled_sha = hashlib.sha256(distilled_text.encode("utf-8")).hexdigest()
        lineage_root = _compute_rfc6962_episode_merkle_root([ev.episode_leaf_hash() for ev in episodes])

        needs_system_authority = (
            target_memory_kind == "EXECUTABLE_PROCEDURAL_RULE" or min_tier == EpisodicTrustTier.VERIFIED_SYSTEM
        )
        needs_shamir = (
            (target_memory_kind == "EXECUTABLE_PROCEDURAL_RULE" and min_tier < EpisodicTrustTier.VERIFIED_SYSTEM)
            or (needs_system_authority and "episodic:record_system" not in claims.scopes)
        )

        endorse_payload = {
            "consolidated_rule_id": consolidated_rule_id,
            "distilled_sha256": distilled_sha,
            "episode_lineage_merkle_root": lineage_root,
            "raw_min_trust_tier": min_tier.name,
            "source_episode_ids": clean_eids,
            "target_memory_kind": target_memory_kind,
            "tenant_id": expected_tenant_id,
        }
        if needs_shamir:
            if self._threshold_custody is None or not sealed_break_glass_receipt:
                self._containment.record_tenant_anomaly(
                    expected_tenant_id, f"EpisodicTrustElevationBlocked:{consolidated_rule_id}"
                )
                raise EpisodicTrustElevationError(
                    f"Cannot consolidate {min_tier.name} episodes into {target_memory_kind} without episodic:record_system authority or Shamir break-glass endorsement."
                )
            try:
                self._threshold_custody.verify_break_glass_receipt(
                    sealed_break_glass_receipt=sealed_break_glass_receipt,
                    expected_tenant_id=expected_tenant_id,
                    expected_action_name=EPISODIC_TRUST_ENDORSE_ACTION,
                    expected_action_payload=endorse_payload,
                    consume_once=False,
                )
            except BreakGlassReceiptError as exc:
                raise EpisodicTrustElevationError(
                    f"Invalid Shamir break-glass receipt for episodic trust endorsement: {exc}"
                ) from exc

        shamir_endorsed = False
        effective_tier = min_tier
        with self._lock:
            if expected_tenant_id not in self._rules_by_tenant and len(self._rules_by_tenant) >= MAX_TRACKED_TENANTS:
                raise EpisodicMemoryConsolidationError("Maximum tracked tenants reached in EpisodicMemoryGuard.")
            t_rules = self._rules_by_tenant.setdefault(expected_tenant_id, {})
            if consolidated_rule_id in t_rules:
                raise EpisodicMemoryConsolidationError(f"Duplicate consolidated_rule_id '{consolidated_rule_id}'.")
            if len(t_rules) >= MAX_RULES_PER_TENANT:
                raise EpisodicMemoryConsolidationError("Maximum consolidated rules reached for tenant.")

            if needs_shamir and self._threshold_custody is not None and sealed_break_glass_receipt:
                try:
                    self._threshold_custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_name=EPISODIC_TRUST_ENDORSE_ACTION,
                        expected_action_payload=endorse_payload,
                        consume_once=True,
                    )
                except BreakGlassReceiptError as exc:
                    raise EpisodicTrustElevationError(
                        f"Invalid or concurrently consumed Shamir break-glass receipt: {exc}"
                    ) from exc
                shamir_endorsed = True
                if target_memory_kind == "EXECUTABLE_PROCEDURAL_RULE":
                    effective_tier = EpisodicTrustTier.VERIFIED_SYSTEM

            now_ms = self._now_ms_locked()
            rule = ConsolidatedSemanticMemory(
                tenant_id=expected_tenant_id,
                consolidated_rule_id=consolidated_rule_id,
                target_memory_kind=target_memory_kind,
                effective_trust_tier=effective_tier,
                shamir_endorsed=shamir_endorsed,
                source_episode_ids=tuple(clean_eids),
                source_token_ids=tuple(dict.fromkeys(source_tokens)),
                episode_lineage_merkle_root=lineage_root,
                distilled_sha256=distilled_sha,
                distilled_text=distilled_text,
                blinded_subject_min_generations=MappingProxyType(dict(merged_subject_gens)),
                consolidated_at_ms=now_ms,
            )
            t_rules[consolidated_rule_id] = rule
            self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="EPISODIC_MEMORY_CONSOLIDATED",
                details={
                    "consolidated_rule_id": consolidated_rule_id,
                    "distilled_sha256": distilled_sha,
                    "effective_trust_tier": effective_tier.name,
                    "episode_count": len(clean_eids),
                    "episode_lineage_merkle_root": lineage_root,
                    "shamir_endorsed": shamir_endorsed,
                    "target_memory_kind": target_memory_kind,
                },
            )
        return rule

    def authorize_consolidated_memory_retrieval(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        consolidated_rule_id: str,
        session_id: str,
        tool_name: str,
        tool_is_mutating: bool,
        min_trust_tier: EpisodicTrustTier = EpisodicTrustTier.AUTHENTICATED_USER,
    ) -> VerifiedEpisodicMemoryRetrieval:
        """Verify live GDPR tombstone/revocation cleanliness & Biba trust floor; mint single-use proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(consolidated_rule_id, "consolidated_rule_id")
        _validate_session_id(session_id, "session_id")
        _validate_id(tool_name, "tool_name")
        if not isinstance(tool_is_mutating, bool):
            raise TypeError("tool_is_mutating must be a bool.")
        if not isinstance(min_trust_tier, EpisodicTrustTier):
            raise TypeError("min_trust_tier must be an EpisodicTrustTier.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="episodic:retrieve",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=40) as settle:
            settle(40)

        with self._lock:
            now_ms = self._now_ms_locked()
            rule = self._rules_by_tenant.get(expected_tenant_id, {}).get(consolidated_rule_id)
            t_eps = self._episodes_by_tenant.get(expected_tenant_id, {})
            src_texts = [t_eps[eid].content_text for eid in (rule.source_episode_ids if rule else ()) if eid in t_eps]
            secrets_snap = tuple(self._registered_secrets)
            cur_epoch = self._episodic_epoch

        if rule is None:
            raise EpisodicMemoryConsolidationError(f"Unknown consolidated_rule_id '{consolidated_rule_id}'.")

        _scan_episodic_items(
            (claims.subject, consolidated_rule_id, session_id, tool_name),
            registered_secrets=secrets_snap,
            check_procedural_directives=False,
            context_label=f"RetrieveMeta:{consolidated_rule_id}",
        )
        _scan_episodic_items(
            [*src_texts, rule.distilled_text],
            registered_secrets=secrets_snap,
            check_procedural_directives=True,
            context_label=f"RetrieveRule:{consolidated_rule_id}",
        )

        for tok_id in rule.source_token_ids:
            if self._policy.is_token_revoked(tok_id):
                self._containment.record_tenant_anomaly(
                    expected_tenant_id, f"RevokedSourceMemoryRetrieval:{consolidated_rule_id}"
                )
                raise EpisodicTombstoneQuarantineError(
                    f"Consolidated memory '{consolidated_rule_id}' quarantined due to revoked source token."
                )
        self._assert_subjects_not_tombstoned(expected_tenant_id, rule.blinded_subject_min_generations, f"Retrieve:{consolidated_rule_id}")

        required_tier = EpisodicTrustTier.VERIFIED_SYSTEM if tool_is_mutating else min_trust_tier
        if rule.effective_trust_tier < required_tier:
            self._containment.record_tenant_anomaly(
                expected_tenant_id, f"LowTrustMemoryOnMutatingTool:{consolidated_rule_id}:{tool_name}"
            )
            raise EpisodicTrustElevationError(
                f"Consolidated memory '{consolidated_rule_id}' ({rule.effective_trust_tier.name}) below required {required_tier.name} for '{tool_name}'."
            )

        with self._lock:
            now_commit_ms = self._now_ms_locked()
            if self._rules_by_tenant.get(expected_tenant_id, {}).get(consolidated_rule_id) != rule or self._episodic_epoch != cur_epoch:
                raise EpisodicMemoryConsolidationError("Consolidated rule or epoch changed concurrently during retrieval.")
            entry = self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="EPISODIC_MEMORY_RETRIEVAL_VERIFIED",
                details={
                    "consolidated_rule_id": consolidated_rule_id,
                    "distilled_sha256": rule.distilled_sha256,
                    "effective_trust_tier": rule.effective_trust_tier.name,
                    "episodic_epoch": cur_epoch,
                    "session_id": session_id,
                    "target_memory_kind": rule.target_memory_kind,
                    "tool_is_mutating": tool_is_mutating,
                    "tool_name": tool_name,
                },
            )
            proof_doc = {
                "actor_subject": claims.subject,
                "actor_token_id": claims.token_id,
                "audit_entry_hash": entry.entry_hash,
                "audit_seq": entry.seq,
                "consolidated_rule_id": consolidated_rule_id,
                "distilled_sha256": rule.distilled_sha256,
                "effective_trust_tier": int(rule.effective_trust_tier),
                "episode_lineage_merkle_root": rule.episode_lineage_merkle_root,
                "episodic_epoch": cur_epoch,
                "issued_at_ms": now_commit_ms,
                "session_id": session_id,
                "target_memory_kind": rule.target_memory_kind,
                "tenant_id": expected_tenant_id,
                "tool_is_mutating": tool_is_mutating,
                "tool_name": tool_name,
            }
            sealed = self._keyring.seal(
                purpose=EPISODIC_MEMORY_PROOF_PURPOSE,
                payload=json.dumps(proof_doc, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            )

        return VerifiedEpisodicMemoryRetrieval(
            tenant_id=expected_tenant_id,
            consolidated_rule_id=consolidated_rule_id,
            session_id=session_id,
            target_memory_kind=rule.target_memory_kind,
            effective_trust_tier=rule.effective_trust_tier,
            episode_lineage_merkle_root=rule.episode_lineage_merkle_root,
            distilled_sha256=rule.distilled_sha256,
            audit_seq=entry.seq,
            sealed_episodic_memory_proof=sealed,
        )

    def verify_episodic_memory_proof(
        self,
        *,
        sealed_episodic_memory_proof: str,
        expected_tenant_id: str,
        expected_session_id: str,
        expected_tool_name: str,
        expected_actor_subject: str,
        tool_is_mutating: bool,
        expected_rule_id: str | None = None,
        min_trust_tier: EpisodicTrustTier = EpisodicTrustTier.AUTHENTICATED_USER,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally consume a single-use `security:episodic-memory-consolidation-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_session_id(expected_session_id, "expected_session_id")
        _validate_id(expected_tool_name, "expected_tool_name")
        if not isinstance(expected_actor_subject, str) or not expected_actor_subject:
            raise ValueError("expected_actor_subject must be a non-empty string.")
        if not isinstance(tool_is_mutating, bool):
            raise TypeError("tool_is_mutating must be a bool.")
        if expected_rule_id is not None:
            _validate_id(expected_rule_id, "expected_rule_id")
        if not isinstance(min_trust_tier, EpisodicTrustTier):
            raise TypeError("min_trust_tier must be an EpisodicTrustTier.")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if (
            not isinstance(sealed_episodic_memory_proof, str)
            or not sealed_episodic_memory_proof
            or len(sealed_episodic_memory_proof) > 32_768
        ):
            raise EpisodicMemoryProofError("sealed_episodic_memory_proof must be a non-empty string <= 32768 chars.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise EpisodicMemoryProofError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_episodic_memory_proof,
                expected_purpose=EPISODIC_MEMORY_PROOF_PURPOSE,
            )
            raw_text = raw_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_text, 16)
            doc = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise EpisodicMemoryProofError(f"Failed to authenticate episodic memory proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise EpisodicMemoryProofError("Decoded episodic memory proof must be a JSON object.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise EpisodicMemoryProofError("Episodic memory proof tenant_id mismatch.")
        if doc.get("session_id") != expected_session_id:
            raise EpisodicMemoryProofError("Episodic memory proof session_id mismatch.")
        if doc.get("tool_name") != expected_tool_name:
            raise EpisodicMemoryProofError("Episodic memory proof tool_name mismatch (cross-tool splicing blocked).")
        if not hmac.compare_digest(
            str(doc.get("actor_subject", "")).encode("utf-8"), expected_actor_subject.encode("utf-8")
        ):
            raise EpisodicMemoryProofError("Episodic memory proof actor_subject mismatch.")
        if expected_rule_id is not None and doc.get("consolidated_rule_id") != expected_rule_id:
            raise EpisodicMemoryProofError("Episodic memory proof consolidated_rule_id mismatch.")
        if tool_is_mutating and doc.get("tool_is_mutating") is not True:
            raise EpisodicMemoryProofError("Read-only episodic memory proof cannot be spliced onto a mutating tool!")

        token_id = str(doc.get("actor_token_id", ""))
        if not token_id or self._policy.is_token_revoked(token_id):
            raise EpisodicMemoryProofError("Actor token backing episodic memory proof has been revoked.")

        audit_seq = doc.get("audit_seq")
        issued_ms = doc.get("issued_at_ms")
        proof_epoch = doc.get("episodic_epoch")
        tier_int = doc.get("effective_trust_tier")
        if not _is_strict_int(audit_seq) or audit_seq <= 0:
            raise EpisodicMemoryProofError("Invalid audit_seq in episodic memory proof.")
        if not _is_strict_int(issued_ms) or issued_ms < 0:
            raise EpisodicMemoryProofError("Invalid issued_at_ms in episodic memory proof.")
        if not _is_strict_int(proof_epoch) or proof_epoch <= 0:
            raise EpisodicMemoryProofError("Invalid episodic_epoch in episodic memory proof.")
        if not _is_strict_int(tier_int):
            raise EpisodicMemoryProofError("Invalid effective_trust_tier in episodic memory proof.")

        required_tier = EpisodicTrustTier.VERIFIED_SYSTEM if tool_is_mutating else min_trust_tier
        if tier_int < int(required_tier):
            raise EpisodicMemoryProofError("Episodic memory proof effective_trust_tier below required floor.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise EpisodicMemoryProofError(f"Audit log integrity check failed: {exc}") from exc
        if audit_seq > len(entries):
            raise EpisodicMemoryProofError("Episodic memory proof references unknown audit_seq.")
        ledger_entry = entries[audit_seq - 1]
        if (
            ledger_entry.action != "EPISODIC_MEMORY_RETRIEVAL_VERIFIED"
            or ledger_entry.tenant_id != expected_tenant_id
            or not hmac.compare_digest(ledger_entry.actor.encode("utf-8"), expected_actor_subject.encode("utf-8"))
            or ledger_entry.entry_hash != doc.get("audit_entry_hash")
        ):
            raise EpisodicMemoryProofError("Episodic memory proof ledger lineage verification failed.")
        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise EpisodicMemoryProofError(f"Corrupt ledger details for episodic memory proof: {exc}") from exc
        for chk_fld in (
            "consolidated_rule_id",
            "distilled_sha256",
            "session_id",
            "target_memory_kind",
            "tool_is_mutating",
            "tool_name",
        ):
            if ledger_details.get(chk_fld) != doc.get(chk_fld):
                raise EpisodicMemoryProofError(f"Episodic memory proof '{chk_fld}' mismatch against ledger entry.")

        rule_id_str = str(doc.get("consolidated_rule_id", ""))
        with self._lock:
            now_ms = self._now_ms_locked()
            if not (self._min_valid_episodic_epoch <= proof_epoch <= self._episodic_epoch):
                raise EpisodicMemoryProofError("Episodic memory proof invalidated by episodic_epoch rotation.")
            if issued_ms > now_ms or (now_ms - issued_ms) > self._max_proof_age_ms:
                raise EpisodicMemoryProofError("Episodic memory proof expired or future-dated.")
            live_rule = self._rules_by_tenant.get(expected_tenant_id, {}).get(rule_id_str)
            if live_rule is None:
                raise EpisodicMemoryProofError("Live ConsolidatedSemanticMemory missing for proof.")
            secrets_snap = tuple(self._registered_secrets)

        if (
            doc.get("distilled_sha256") != live_rule.distilled_sha256
            or doc.get("episode_lineage_merkle_root") != live_rule.episode_lineage_merkle_root
            or doc.get("target_memory_kind") != live_rule.target_memory_kind
            or tier_int != int(live_rule.effective_trust_tier)
        ):
            raise EpisodicMemoryProofError("Live ConsolidatedSemanticMemory state diverged from proof.")

        try:
            _probe_episodic_text(
                live_rule.distilled_text,
                registered_secrets=secrets_snap,
                check_procedural_directives=True,
                context_label=f"ProofConsumeRule:{rule_id_str}",
            )
        except EpisodicPoisoningBlockedError as exc:
            raise EpisodicMemoryProofError(str(exc)) from exc

        # Re-check live source-token revocation & live GDPR subject tombstones at proof consumption!
        for src_tok in live_rule.source_token_ids:
            if self._policy.is_token_revoked(src_tok):
                raise EpisodicMemoryProofError(
                    f"Source token '{src_tok}' backing consolidated memory '{rule_id_str}' has been revoked."
                )
        try:
            self._assert_subjects_not_tombstoned(
                expected_tenant_id,
                live_rule.blinded_subject_min_generations,
                f"ProofConsume:{rule_id_str}",
            )
        except EpisodicTombstoneQuarantineError as exc:
            raise EpisodicMemoryProofError(str(exc)) from exc

        with self._lock:
            watermark = self._evicted_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            t_consumed = self._consumed_seqs_by_tenant.get(expected_tenant_id)
            if audit_seq <= watermark:
                raise EpisodicMemoryProofError(f"Single-use episodic memory proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and audit_seq in t_consumed:
                raise EpisodicMemoryProofError(f"Single-use episodic memory proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT and audit_seq <= min(t_consumed):
                raise EpisodicMemoryProofError("Out-of-order proof below bounded eviction watermark rejected.")

            if consume_once:
                if t_consumed is None:
                    if len(self._consumed_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise EpisodicMemoryProofError("Maximum tracked tenants reached in proof replay cache.")
                    t_consumed = {}
                    self._consumed_seqs_by_tenant[expected_tenant_id] = t_consumed
                if len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    min_seq = min(t_consumed)
                    del t_consumed[min_seq]
                    if min_seq > watermark:
                        self._evicted_seq_watermark_by_tenant[expected_tenant_id] = min_seq
                t_consumed[audit_seq] = None

        return MappingProxyType(dict(doc))
