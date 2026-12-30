"""Phase 22 (North Star 13.0): Cryptographic Training/RAG Dataset Lineage, Anti-Backdoor Poisoning & Tombstone Unlearning Guard.

Defeats fine-tuning / RLHF / RAG-embedding corpus poisoning, sleeper backdoor triggers, label-flip collisions,
unlicensed scrape contamination, and post-erasure GDPR/CCPA "unlearning amnesia":
1. RFC 6962 Sample-Level Merkle Commitment & Poison/Label-Flip Scanner (`seal_dataset_manifest`):
   - Rejects Unicode `Cf`/BiDi/Tag (`U+E0000..U+E007F`) sleeper triggers, ChatML/Llama/Gemini/Claude role tags,
     4-offset URL-safe Base64/hex/whitespace-split secrets & credentials, duplicate `sample_id`s, and
     contradictory label-flip poisoning (identical normalized `input_text` mapped to conflicting
     `(label_tag, target_output_sha256)` targets).
   - Enforces tenant `DatasetGovernancePolicy` SPDX license allowlists & source trust floors (monotonic upward
     ratchet; relaxing requires two-phase `(k, n)` Shamir break-glass quorum).
   - Blinds any optional `subject_id` via `NFKC` + `.casefold()` HKDF-HMAC commitment (`(blinded_subject_id,
     subject_key_generation)`) so ZERO plaintext subject identifiers ever touch manifests, proofs, or audit logs.
2. Dual-Role BFT Dataset Pinning (`issue_dataset_pin_challenge`, `attest_dataset_manifest`):
   - Requires distinct unrevoked `BUILDER` + `INDEPENDENT_VERIFIER` `AgentIdentityBroker` signatures verified
     BEFORE consuming the single-use challenge nonce, plus live BFT signer non-revocation checks.
   - Blocks silent re-pinning of a revoked `dataset_id` with identical compromised `samples_merkle_root` and
     requires rotated samples + two-phase Shamir break-glass quorum (`DATASET_LINEAGE_DOWNGRADE_ACTION`) to
     un-revoke or downgrade a pinned dataset.
3. Live Right-to-Be-Forgotten Tombstone Intersection Barrier (`issue_dataset_lineage_proof`, `verify_dataset_lineage_proof`):
   - Queries live `CryptographicErasureLifecycleGuard` tombstoned generations across every blinded subject
     contributing to the dataset (`tombstoned_gen >= sample_subject_gen` -> `DatasetTombstoneContaminationError`),
     ensuring even post-Shamir-reonboarding (`gen=2`) never launders shredded `gen=1` training samples!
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
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.security.agent_identity import AgentIdentityBroker, AgentIdentityError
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


DATASET_LINEAGE_PROOF_PURPOSE = "security:dataset-lineage-v1"
DATASET_LINEAGE_DOWNGRADE_ACTION = "dataset_lineage:policy_or_manifest_downgrade_v1"

MAX_TRACKED_TENANTS = 256
MAX_DATASETS_PER_TENANT = 128
MAX_SAMPLES_PER_DATASET = 4_096
MAX_PIN_CHALLENGES_PER_TENANT = 128
MAX_SAMPLE_TEXT_CHARS = 8_192
DEFAULT_MAX_PROOF_AGE_MS = 120_000

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_DATASET_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,63}$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SPDX_RE = re.compile(r"^[A-Za-z0-9._+-]{2,64}$")
_URI_RE = re.compile(r"^(?:https|s3|gs|vsk)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,240}$")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
_WS_RE = re.compile(r"\s+")
_LABEL_NORM_RE = re.compile(r"[\W_]+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_ROLE_SPOOF_RE = re.compile(
    r"(?:<\|(?:im_start|im_end|eot_id|start_header_id|end_header_id|begin_of_text|endoftext|system|user|assistant|tool_call|tool_response)\|>|"
    r"<start_of_turn>|<end_of_turn>|\[INST\]|\[/INST\]|<<SYS>>|<</SYS>>|"
    r"\b(?:Human|Assistant):|(?:^|\n)\s*#{1,6}\s*(?:System|Developer|Instruction)\s*:|"
    r"\b(?:System|Developer)\s+prompt\s*:|"
    r"<\s*/?\s*(?:system|developer|tool_call|tool_response|constitution|instruction_hierarchy|vsk-slot)\b|"
    r"\[\s*/?\s*vsk-prompt-envelope\b)",
    re.IGNORECASE,
)
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class DatasetLineageError(PermissionError):
    """Base fail-closed exception for dataset lineage, poisoning defense & tombstone unlearning."""


class DatasetPoisoningBlockedError(DatasetLineageError):
    """Raised when a training/RAG corpus contains backdoor triggers, prompt worms, secrets, or label-flip collisions."""


class DatasetLicenseViolationError(DatasetLineageError):
    """Raised when a dataset sample or manifest violates SPDX license or provenance trust-tier policy."""


class DatasetTombstoneContaminationError(DatasetLineageError):
    """Raised when a dataset retains any sample linked to a cryptographically shredded Right-to-Be-Forgotten subject."""


class DatasetLineageProofError(DatasetLineageError):
    """Raised when a `security:dataset-lineage-v1` proof is forged, revoked, contaminated, stale, or replayed."""


class DatasetTrustTier(IntEnum):
    """Monotonic dataset provenance & curation assurance tiers."""

    UNCURATED_EXTERNAL = 10
    CURATED_PARTNER = 20
    VERIFIED_FIRST_PARTY = 30
    SOVEREIGN_GOLD_CORPUS = 40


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
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _canonicalize_dataset_id(value: object, label: str = "dataset_id") -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string.")
    canon = value.strip().lower()
    if canon != value.lower() or not _DATASET_ID_RE.match(canon):
        raise ValueError(f"{label} must match ^[A-Za-z0-9][A-Za-z0-9._:-]{{1,63}}$ without padding whitespace.")
    return canon


def _normalize_subject_id(subject_id: object) -> str:
    if not isinstance(subject_id, str):
        raise ValueError("subject_id must be a string.")
    if not subject_id or len(subject_id) > 128 or subject_id != subject_id.strip():
        raise ValueError("subject_id must be a non-empty unpadded string <= 128 chars.")
    for ch in subject_id:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or (0xE0000 <= code <= 0xE007F):
            raise ValueError("subject_id contains forbidden control or tag characters.")
        if unicodedata.category(ch) in ("Cf", "Cs", "Cc"):
            raise ValueError("subject_id contains forbidden Unicode format/surrogate characters.")
    subject_id.encode("utf-8")
    norm = unicodedata.normalize("NFKC", subject_id).casefold()
    if not norm or norm != norm.strip():
        raise ValueError("subject_id normalized to empty or padded string.")
    return norm


def _strip_marks_cf_and_nfkc(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    cleaned = "".join(
        ch
        for ch in decomposed
        if unicodedata.category(ch) not in ("Mn", "Me", "Cf") and not (0xE0000 <= ord(ch) <= 0xE007F)
    )
    return unicodedata.normalize("NFKC", cleaned)


def _validate_sample_text(value: object, label: str, *, max_len: int = MAX_SAMPLE_TEXT_CHARS) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        raise DatasetPoisoningBlockedError(f"{label} must be a non-empty string <= {max_len} chars.")
    for ch in value:
        code = ord(ch)
        if (code < 0x20 and ch not in ("\n", "\t")) or code == 0x7F:
            raise DatasetPoisoningBlockedError(f"{label} contains forbidden ASCII control characters.")
        if 0xE0000 <= code <= 0xE007F:
            raise DatasetPoisoningBlockedError(f"{label} contains forbidden Unicode Tag steganography characters.")
        if unicodedata.category(ch) in ("Cf", "Cs"):
            raise DatasetPoisoningBlockedError(f"{label} contains forbidden Unicode Cf/surrogate trigger characters.")
    value.encode("utf-8")
    _probe_text_for_secrets_and_backdoors(value, registered_secrets=(), context_label=label)
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise DatasetLineageError(f"Duplicate JSON key '{k}' rejected.")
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
    cleaned = "".join(
        ch for ch in text if unicodedata.category(ch) != "Cf" and not (0xE0000 <= ord(ch) <= 0xE007F)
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


def _probe_text_for_secrets_and_backdoors(
    text: str,
    *,
    registered_secrets: tuple[str, ...],
    context_label: str,
) -> None:
    if not text:
        return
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
                        views.append(_strip_marks_cf_and_nfkc(_unquote_and_unescape_fixed_point(hx_txt)))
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
                views.append(dec)
                views.append(_strip_marks_cf_and_nfkc(_unquote_and_unescape_fixed_point(dec)))

    sec_variants: list[tuple[str, str, bytes]] = [
        (sec, _WS_RE.sub("", _strip_marks_cf_and_nfkc(sec)), sec.encode("utf-8"))
        for sec in registered_secrets
        if sec
    ]
    for sec, sec_nows, _ in sec_variants:
        if sec_nows and len(sec_nows) >= 6 and (sec_nows in no_ws_view or sec_nows in markless_no_ws):
            raise DatasetPoisoningBlockedError(f"Registered runtime secret blocked in {context_label}.")
    for raw_b in raw_blobs:
        for _, _, sec_b in sec_variants:
            if sec_b in raw_b:
                raise DatasetPoisoningBlockedError(f"Encoded runtime secret blocked in {context_label}.")

    for idx, v in enumerate(views):
        if _ROLE_SPOOF_RE.search(v):
            raise DatasetPoisoningBlockedError(f"Control-plane role-tag backdoor trigger blocked in {context_label}.")
        if idx < 5:
            if _detect_prompt_poisoning(v) or _matches_normalized_injection(v):
                raise DatasetPoisoningBlockedError(f"Prompt-injection backdoor worm blocked in {context_label}.")
        else:
            if len(v) >= 12 and _matches_normalized_injection(v):
                raise DatasetPoisoningBlockedError(f"Encoded prompt-injection worm blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v):
                raise DatasetPoisoningBlockedError(f"High-confidence credential leak blocked in {context_label}.")
        v_nows = _WS_RE.sub("", _strip_marks_cf_and_nfkc(v))
        for sec, sec_nows, _ in sec_variants:
            if (sec in v) or (len(sec_nows) >= 6 and sec_nows in v_nows):
                raise DatasetPoisoningBlockedError(f"Registered runtime secret blocked in {context_label}.")


def _scan_lineage_buckets(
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
            _probe_text_for_secrets_and_backdoors(
                item,
                registered_secrets=registered_secrets,
                context_label=context_label,
            )
        if len(items) > 1:
            rev_items = list(reversed(items))
            sort_items = sorted(items)
            for ordering in (items, rev_items, sort_items):
                for sep in (" ", ""):
                    _probe_text_for_secrets_and_backdoors(
                        sep.join(ordering),
                        registered_secrets=registered_secrets,
                        context_label=context_label,
                    )


def _largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def _expected_rfc6962_audit_sides(leaf_index: int, total_leaves: int) -> tuple[str, ...]:
    if total_leaves <= 1:
        return ()
    sides_top_down: list[str] = []
    idx = leaf_index
    size = total_leaves
    while size > 1:
        k = _largest_power_of_two_less_than(size)
        if idx < k:
            sides_top_down.append("R")
            size = k
        else:
            sides_top_down.append("L")
            idx -= k
            size -= k
    sides_top_down.reverse()
    return tuple(sides_top_down)


def _rfc6962_sample_leaf_hash(
    *,
    leaf_index: int,
    tenant_id: str,
    dataset_id: str,
    sample_id: str,
    source_uri: str,
    license_spdx: str,
    blinded_subject_id: str | None,
    subject_key_generation: int,
    input_sha256: str,
    target_output_sha256: str,
    label_tag: str,
) -> str:
    doc = {
        "blinded_subject_id": blinded_subject_id,
        "dataset_id": dataset_id,
        "input_sha256": input_sha256,
        "label_tag": label_tag,
        "leaf_index": int(leaf_index),
        "license_spdx": license_spdx,
        "sample_id": sample_id,
        "schema": "vsk-dataset-sample-leaf-v1",
        "source_uri": source_uri,
        "subject_key_generation": int(subject_key_generation),
        "target_output_sha256": target_output_sha256,
        "tenant_id": tenant_id,
    }
    payload = json.dumps(doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(b"\x00" + payload).hexdigest()


def _rfc6962_node_hash(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()


def _build_rfc6962_root_and_proof(leaf_hashes: Sequence[str], target_index: int) -> tuple[str, tuple[tuple[str, str], ...]]:
    n = len(leaf_hashes)
    if n == 0 or not (0 <= target_index < n):
        raise ValueError("Invalid RFC 6962 leaf_hashes or target_index.")

    def _rec(lo: int, hi: int, idx: int) -> tuple[str, list[tuple[str, str]]]:
        span = hi - lo
        if span == 1:
            return leaf_hashes[lo], []
        k = _largest_power_of_two_less_than(span)
        mid = lo + k
        if idx < mid:
            left_h, path = _rec(lo, mid, idx)
            right_h, _ = _rec(mid, hi, mid)
            path.append(("R", right_h))
        else:
            left_h, _ = _rec(lo, mid, lo)
            right_h, path = _rec(mid, hi, idx)
            path.append(("L", left_h))
        return _rfc6962_node_hash(left_h, right_h), path

    root_h, audit_path = _rec(0, n, target_index)
    return root_h, tuple(audit_path)


def verify_dataset_sample_merkle_inclusion(
    *,
    leaf_index: int,
    total_leaves: int,
    tenant_id: str,
    dataset_id: str,
    sample_id: str,
    source_uri: str,
    license_spdx: str,
    blinded_subject_id: str | None,
    subject_key_generation: int,
    input_sha256: str,
    target_output_sha256: str,
    label_tag: str,
    audit_path: Sequence[tuple[str, str]],
    expected_root_hex: str,
) -> bool:
    """Verify RFC 6962 `0x00`/`0x01` sample Merkle inclusion with exact `(leaf_index, total_leaves)` geometry."""
    if (
        not _is_strict_int(leaf_index)
        or not _is_strict_int(total_leaves)
        or total_leaves <= 0
        or not (0 <= leaf_index < total_leaves)
        or not _is_hex64(expected_root_hex)
        or not _is_hex64(input_sha256)
        or not _is_hex64(target_output_sha256)
        or (blinded_subject_id is not None and not _is_hex64(blinded_subject_id))
        or not _is_strict_int(subject_key_generation)
        or subject_key_generation < 0
    ):
        return False
    expected_sides = _expected_rfc6962_audit_sides(leaf_index, total_leaves)
    if len(audit_path) != len(expected_sides):
        return False
    cur = _rfc6962_sample_leaf_hash(
        leaf_index=leaf_index,
        tenant_id=tenant_id,
        dataset_id=dataset_id,
        sample_id=sample_id,
        source_uri=source_uri,
        license_spdx=license_spdx,
        blinded_subject_id=blinded_subject_id,
        subject_key_generation=subject_key_generation,
        input_sha256=input_sha256,
        target_output_sha256=target_output_sha256,
        label_tag=label_tag,
    )
    for (side, sib_hex), exp_side in zip(audit_path, expected_sides):
        if side != exp_side or not _is_hex64(sib_hex):
            return False
        if side == "R":
            cur = _rfc6962_node_hash(cur, sib_hex)
        else:
            cur = _rfc6962_node_hash(sib_hex, cur)
    return hmac.compare_digest(cur, expected_root_hex)


@dataclass(frozen=True)
class DatasetGovernancePolicy:
    """Monotonic per-tenant SPDX license allowlist & provenance trust floor for training/RAG datasets."""

    tenant_id: str
    allowed_spdx_licenses: frozenset[str] = frozenset({"Apache-2.0", "MIT", "CC-BY-4.0", "SOVEREIGN-INTERNAL"})
    min_trust_tier: DatasetTrustTier = DatasetTrustTier.VERIFIED_FIRST_PARTY
    max_samples_per_dataset: int = 2_048

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id, "tenant_id")
        if not isinstance(self.allowed_spdx_licenses, (frozenset, set, list, tuple)) or not self.allowed_spdx_licenses:
            raise ValueError("allowed_spdx_licenses must be a non-empty collection of SPDX identifiers.")
        norm_lics: set[str] = set()
        for lic in self.allowed_spdx_licenses:
            if not isinstance(lic, str) or not _SPDX_RE.match(lic):
                raise ValueError(f"Invalid SPDX license identifier: {lic!r}")
            norm_lics.add(lic)
        object.__setattr__(self, "allowed_spdx_licenses", frozenset(norm_lics))
        if not isinstance(self.min_trust_tier, DatasetTrustTier):
            raise TypeError("min_trust_tier must be a DatasetTrustTier.")
        if not _is_strict_int(self.max_samples_per_dataset) or not (1 <= self.max_samples_per_dataset <= MAX_SAMPLES_PER_DATASET):
            raise ValueError(f"max_samples_per_dataset must be a strict int in 1..{MAX_SAMPLES_PER_DATASET}.")


@dataclass(frozen=True)
class DatasetSampleRecord:
    """Individual training/RAG sample before HKDF subject blinding & RFC 6962 leaf commitment."""

    sample_id: str
    source_uri: str
    license_spdx: str
    input_text: str
    target_output_text: str
    label_tag: str = "sft_approved"
    subject_id: str | None = None
    subject_key_generation: int = 1

    def __post_init__(self) -> None:
        _validate_id(self.sample_id, "sample_id")
        if not isinstance(self.source_uri, str) or not _URI_RE.match(self.source_uri):
            raise DatasetLicenseViolationError("source_uri must be a valid canonical URI (<= 256 chars).")
        if not isinstance(self.license_spdx, str) or not _SPDX_RE.match(self.license_spdx):
            raise DatasetLicenseViolationError(f"Invalid SPDX license identifier '{self.license_spdx}'.")
        _validate_sample_text(self.input_text, "input_text")
        _validate_sample_text(self.target_output_text, "target_output_text")
        _validate_id(self.label_tag, "label_tag")
        if self.subject_id is not None:
            _normalize_subject_id(self.subject_id)
            if not _is_strict_int(self.subject_key_generation) or self.subject_key_generation <= 0:
                raise ValueError("subject_key_generation must be a positive strict integer when subject_id is set.")
        else:
            if not _is_strict_int(self.subject_key_generation) or self.subject_key_generation < 0:
                raise ValueError("subject_key_generation must be a non-negative strict integer.")
            if self.subject_key_generation != 0:
                object.__setattr__(self, "subject_key_generation", 0)


@dataclass(frozen=True)
class CommittedSampleOpening:
    """Zero-raw-subject RFC 6962 Merkle inclusion opening for one committed dataset sample."""

    leaf_index: int
    total_leaves: int
    sample_id: str
    source_uri: str
    license_spdx: str
    blinded_subject_id: str | None
    subject_key_generation: int
    input_sha256: str
    target_output_sha256: str
    label_tag: str
    audit_path: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class SealedDatasetManifest:
    """Immutable RFC 6962 Merkle-committed dataset manifest containing zero plaintext subject IDs."""

    tenant_id: str
    dataset_id: str
    trust_tier: DatasetTrustTier
    sample_count: int
    samples_merkle_root: str
    licenses_used: tuple[str, ...]
    blinded_subject_generations: tuple[tuple[str, int], ...]
    target_model_id: str | None = None
    description: str = "Sovereign verified training/RAG corpus."

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id, "tenant_id")
        canon_ds = _canonicalize_dataset_id(self.dataset_id)
        if canon_ds != self.dataset_id:
            object.__setattr__(self, "dataset_id", canon_ds)
        if not isinstance(self.trust_tier, DatasetTrustTier):
            raise TypeError("trust_tier must be a DatasetTrustTier.")
        if not _is_strict_int(self.sample_count) or not (1 <= self.sample_count <= MAX_SAMPLES_PER_DATASET):
            raise ValueError(f"sample_count must be a strict int in 1..{MAX_SAMPLES_PER_DATASET}.")
        _validate_hex64(self.samples_merkle_root, "samples_merkle_root")
        if not isinstance(self.licenses_used, (tuple, list)) or not self.licenses_used:
            raise ValueError("licenses_used must be a non-empty tuple of SPDX identifiers.")
        clean_lics: list[str] = []
        for lic in self.licenses_used:
            if not isinstance(lic, str) or not _SPDX_RE.match(lic):
                raise ValueError(f"Invalid SPDX license in SealedDatasetManifest: {lic!r}")
            clean_lics.append(lic)
        object.__setattr__(self, "licenses_used", tuple(sorted(set(clean_lics))))
        if not isinstance(self.blinded_subject_generations, (tuple, list)):
            raise TypeError("blinded_subject_generations must be a tuple of (hex64, positive_int) pairs.")
        clean_bgs: list[tuple[str, int]] = []
        seen_bs: set[str] = set()
        for pair in self.blinded_subject_generations:
            if (
                not isinstance(pair, (tuple, list))
                or len(pair) != 2
                or not _is_hex64(pair[0])
                or not _is_strict_int(pair[1])
                or int(pair[1]) <= 0
            ):
                raise ValueError("blinded_subject_generations entries must be (64-char sha256 hex, positive strict int).")
            if str(pair[0]) in seen_bs:
                raise ValueError("Duplicate blinded_subject_id in blinded_subject_generations.")
            seen_bs.add(str(pair[0]))
            clean_bgs.append((str(pair[0]), int(pair[1])))
        object.__setattr__(self, "blinded_subject_generations", tuple(sorted(clean_bgs)))
        if self.target_model_id is not None:
            canon_m = _canonicalize_dataset_id(self.target_model_id, "target_model_id")
            if canon_m != self.target_model_id:
                object.__setattr__(self, "target_model_id", canon_m)
        _validate_sample_text(self.description, "description", max_len=256)

    def manifest_sha256(self) -> str:
        doc = {
            "blinded_subject_generations": [[b, int(g)] for b, g in self.blinded_subject_generations],
            "dataset_id": self.dataset_id,
            "description": self.description,
            "licenses_used": list(self.licenses_used),
            "sample_count": int(self.sample_count),
            "samples_merkle_root": self.samples_merkle_root,
            "schema": "vsk-dataset-manifest-v1",
            "target_model_id": self.target_model_id,
            "tenant_id": self.tenant_id,
            "trust_tier": int(self.trust_tier),
        }
        return hashlib.sha256(
            json.dumps(doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True)
class DatasetPinChallenge:
    """Single-use dual-role BFT pinning challenge for a `SealedDatasetManifest`."""

    challenge_id: str
    proposal_id: str
    challenge_nonce: str
    tenant_id: str
    dataset_id: str
    manifest_sha256: str
    issued_at_ms: int
    expires_at_ms: int


@dataclass(frozen=True)
class VerifiedDatasetLineageOutcome:
    """Verified dataset-lineage & live GDPR-tombstone-cleanliness proof (`security:dataset-lineage-v1`)."""

    tenant_id: str
    session_id: str
    dataset_id: str
    samples_merkle_root: str
    sample_count: int
    trust_tier: DatasetTrustTier
    pin_generation: int
    checked_subjects_count: int
    target_model_id: str | None
    audit_seq: int
    sealed_dataset_lineage_proof: str


@dataclass
class _StoredDatasetRecord:
    manifest: SealedDatasetManifest
    openings_by_sample_id: dict[str, CommittedSampleOpening]
    pin_generation: int
    pinned_by_builder: str
    pinned_by_verifier: str
    max_subject_generations: tuple[tuple[str, int], ...] = ()
    revoked: bool = False


class CryptographicDatasetLineageGuard:
    """Enforces RFC 6962 dataset sample lineage, anti-backdoor/label-flip scanning & GDPR tombstone unlearning."""

    OP_COST_MICROS = 40

    def __init__(
        self,
        *,
        lineage_root_secret: bytes | None = None,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        identity_broker: AgentIdentityBroker,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator | None = None,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        subject_blinder: Callable[..., str] | None = None,
        tombstone_generation_lookup: Callable[..., int] | None = None,
        subject_generation_bounds_lookup: Callable[..., tuple[int, int]] | None = None,
        clock: Callable[[], int | float] | None = None,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
    ) -> None:
        if lineage_root_secret is not None and (
            not isinstance(lineage_root_secret, (bytes, bytearray)) or len(lineage_root_secret) < 64
        ):
            raise ValueError("lineage_root_secret must be >= 64 random bytes when specified.")
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine.")
        if not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield.")
        if not isinstance(identity_broker, AgentIdentityBroker):
            raise TypeError("identity_broker must be an AgentIdentityBroker.")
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
        if tombstone_generation_lookup is not None and not callable(tombstone_generation_lookup):
            raise TypeError("tombstone_generation_lookup must be callable or None.")
        if subject_generation_bounds_lookup is not None and not callable(subject_generation_bounds_lookup):
            raise TypeError("subject_generation_bounds_lookup must be callable or None.")
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None.")
        if not _is_strict_int(max_proof_age_ms) or not (1_000 <= max_proof_age_ms <= 3_600_000):
            raise ValueError("max_proof_age_ms must be a strict int in 1_000..3_600_000.")

        self._root_secret = secrets.token_bytes(64) if lineage_root_secret is None else bytes(lineage_root_secret)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._identity = identity_broker
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold = threshold_custody
        self._subject_blinder = subject_blinder
        self._tombstone_lookup = tombstone_generation_lookup
        self._generation_bounds_lookup = subject_generation_bounds_lookup
        self._clock = clock
        self._max_proof_age_ms = int(max_proof_age_ms)

        self._lock = threading.Lock()
        self._last_ms = 0
        self._lineage_epoch = 1
        self._min_valid_lineage_epoch = 1
        self._registered_secrets: set[str] = set()
        self._tenant_policies: dict[str, DatasetGovernancePolicy] = {}
        self._compiled_staging: dict[
            str,
            OrderedDict[str, tuple[SealedDatasetManifest, dict[str, CommittedSampleOpening], tuple[tuple[str, int], ...]]],
        ] = {}
        self._pin_challenges: dict[str, OrderedDict[str, DatasetPinChallenge]] = {}
        self._datasets: dict[str, dict[str, _StoredDatasetRecord]] = {}
        self._consumed_proof_seqs_by_tenant: dict[str, dict[int, int]] = {}
        self._evicted_proof_seq_watermark_by_tenant: dict[str, int] = {}

    def register_sensitive_value(self, secret_value: str) -> None:
        if not isinstance(secret_value, str) or len(secret_value.strip()) < 6 or "\x00" in secret_value:
            raise ValueError("Registered sensitive secret must be a non-empty string >= 6 chars.")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def _ensure_active_key(self) -> None:
        active_kid = self._keyring.active_kid
        if active_kid is None or self._keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("CryptographicDatasetLineageGuard requires an ACTIVE key in CryptoAgileKeyRing.")

    def _monotonic_now_ms_locked(self) -> int:
        if self._clock is None or self._clock is time.time:
            now_ms = time.time_ns() // 1_000_000
        else:
            raw = self._clock()
            if isinstance(raw, bool):
                raise DatasetLineageError("Clock returned boolean instead of timestamp.")
            if _is_strict_int(raw):
                if int(raw) < 0:
                    raise DatasetLineageError("Clock returned negative integer timestamp.")
                now_ms = int(raw) * 1_000
            elif isinstance(raw, float) and math.isfinite(raw) and raw >= 0:
                now_ms = int(raw * 1_000)
            else:
                raise DatasetLineageError("Clock returned invalid timestamp.")
        if now_ms < self._last_ms:
            now_ms = self._last_ms
        else:
            self._last_ms = now_ms
        return now_ms

    def _record_anomaly(self, tenant_id: str, reason: str) -> None:
        if self._containment is not None:
            self._containment.record_tenant_anomaly(tenant_id=tenant_id, reason=reason)

    def blind_subject_id(self, *, tenant_id: str, subject_id: str) -> str:
        _validate_tenant_id(tenant_id, "tenant_id")
        norm_subj = _normalize_subject_id(subject_id)
        if self._subject_blinder is not None:
            out = self._subject_blinder(tenant_id=tenant_id, subject_id=norm_subj)
            return _validate_hex64(out, "blinded_subject_id")
        subkey = hkdf_extract_and_expand(
            ikm=self._root_secret,
            salt=hashlib.sha512(f"vsk-ds-blind-salt-v1|{tenant_id}".encode("utf-8")).digest(),
            info=f"vsk-ds-blind-key-v1|{tenant_id}".encode("utf-8"),
            length=32,
            hash_name="sha512",
        )
        return hmac.new(subkey, norm_subj.encode("utf-8"), hashlib.sha256).hexdigest()

    def _assert_tombstone_clean(
        self,
        *,
        tenant_id: str,
        dataset_id: str,
        blinded_subject_generations: Sequence[tuple[str, int]],
        max_subject_generations: Sequence[tuple[str, int]] = (),
        check_upper_generation_bound: bool = False,
    ) -> None:
        if self._tombstone_lookup is None and self._generation_bounds_lookup is None:
            return
        max_map = dict(max_subject_generations)
        for blinded_subj, sample_gen in blinded_subject_generations:
            if self._generation_bounds_lookup is not None:
                tomb_gen, max_valid_gen = self._generation_bounds_lookup(
                    tenant_id=tenant_id,
                    blinded_subject_id=blinded_subj,
                )
                tomb_gen = int(tomb_gen)
                max_valid_gen = int(max_valid_gen)
            else:
                assert self._tombstone_lookup is not None
                tomb_gen = int(self._tombstone_lookup(tenant_id=tenant_id, blinded_subject_id=blinded_subj))
                max_valid_gen = 0
            if tomb_gen > 0 and sample_gen <= tomb_gen:
                self._record_anomaly(tenant_id, f"dataset_tombstone_contamination:{dataset_id}:{blinded_subj[:16]}")
                raise DatasetTombstoneContaminationError(
                    f"Right-to-Be-Forgotten unlearning barrier tripped: dataset '{dataset_id}' retains sample(s) "
                    f"from shredded subject commitment '{blinded_subj[:16]}...' (sample_gen={sample_gen} <= "
                    f"tombstoned_up_to_gen={tomb_gen})!"
                )
            if check_upper_generation_bound and self._generation_bounds_lookup is not None:
                hi_gen = max(sample_gen, max_map.get(blinded_subj, sample_gen))
                if hi_gen > max_valid_gen:
                    self._record_anomaly(tenant_id, f"dataset_unissued_subject_gen:{dataset_id}:{blinded_subj[:16]}")
                    raise DatasetPoisoningBlockedError(
                        f"Unissued future subject_key_generation={hi_gen} > max_authorized_gen={max_valid_gen} "
                        f"blocked on dataset '{dataset_id}' (anti-tombstone-evasion guard)!"
                    )

    def rotate_lineage_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        self._ensure_active_key()
        with self._lock:
            self._lineage_epoch += 1
            if invalidate_previous_epochs:
                self._min_valid_lineage_epoch = self._lineage_epoch
            new_ep = self._lineage_epoch
            min_ep = self._min_valid_lineage_epoch
            self._audit.append(
                tenant_id="system",
                actor="dataset-lineage-guard",
                action="DATASET_LINEAGE_EPOCH_ROTATED",
                details={
                    "invalidate_previous_epochs": invalidate_previous_epochs,
                    "min_valid_lineage_epoch": min_ep,
                    "new_lineage_epoch": new_ep,
                },
            )
            return new_ep

    def configure_dataset_policy(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy: DatasetGovernancePolicy,
        sealed_break_glass_receipt: str | None = None,
        min_threshold_k: int = 2,
    ) -> DatasetGovernancePolicy:
        """Configure or monotonically tighten per-tenant dataset governance policy (`dataset:admin`)."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(policy, DatasetGovernancePolicy):
            raise TypeError("policy must be a DatasetGovernancePolicy.")
        if policy.tenant_id != expected_tenant_id:
            raise DatasetLineageError("policy.tenant_id must match expected_tenant_id.")
        if not _is_strict_int(min_threshold_k) or min_threshold_k < 2:
            raise ValueError("min_threshold_k must be a strict int >= 2.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="dataset:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                existing = self._tenant_policies.get(claims.tenant_id)
            _scan_lineage_buckets(
                ([claims.subject, *sorted(policy.allowed_spdx_licenses)],),
                registered_secrets=secrets_snap,
                context_label="dataset governance policy",
            )

            is_relaxation = False
            if existing is not None:
                if (
                    not policy.allowed_spdx_licenses.issubset(existing.allowed_spdx_licenses)
                    or int(policy.min_trust_tier) < int(existing.min_trust_tier)
                    or policy.max_samples_per_dataset > existing.max_samples_per_dataset
                ):
                    is_relaxation = True

            bg_payload = {
                "allowed_spdx_licenses": sorted(policy.allowed_spdx_licenses),
                "max_samples_per_dataset": policy.max_samples_per_dataset,
                "min_trust_tier": int(policy.min_trust_tier),
                "scope": "policy_relaxation",
                "tenant_id": claims.tenant_id,
            }
            if is_relaxation:
                if not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                    raise DatasetLicenseViolationError(
                        "Monotonic dataset policy ratchet forbids widening licenses or lowering trust tier "
                        "without Shamir break-glass quorum!"
                    )
                if self._threshold is None:
                    raise DatasetLicenseViolationError("No ThresholdCustodyCeremonyBroker configured.")
                try:
                    self._threshold.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=claims.tenant_id,
                        expected_action_name=DATASET_LINEAGE_DOWNGRADE_ACTION,
                        expected_action_payload=bg_payload,
                        min_threshold_k=min_threshold_k,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise DatasetLicenseViolationError(f"Invalid Shamir break-glass receipt: {exc}") from exc

            with self._lock:
                if self._tenant_policies.get(claims.tenant_id) is not existing:
                    raise DatasetLineageError("Concurrent dataset governance policy update detected; retry sequentially.")
                if claims.tenant_id not in self._tenant_policies and len(self._tenant_policies) >= MAX_TRACKED_TENANTS:
                    raise DatasetLineageError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                if is_relaxation:
                    assert sealed_break_glass_receipt is not None and self._threshold is not None
                    try:
                        self._threshold.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_tenant_id=claims.tenant_id,
                            expected_action_name=DATASET_LINEAGE_DOWNGRADE_ACTION,
                            expected_action_payload=bg_payload,
                            min_threshold_k=min_threshold_k,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise DatasetLicenseViolationError(f"Shamir break-glass replay blocked: {exc}") from exc
                self._tenant_policies[claims.tenant_id] = policy
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="DATASET_POLICY_CONFIGURED",
                    details={
                        "allowed_spdx_licenses": sorted(policy.allowed_spdx_licenses),
                        "break_glass_relaxation": is_relaxation,
                        "max_samples_per_dataset": policy.max_samples_per_dataset,
                        "min_trust_tier": policy.min_trust_tier.name,
                    },
                )
            settle(self.OP_COST_MICROS)
            return policy

    def seal_dataset_manifest(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        dataset_id: str,
        trust_tier: DatasetTrustTier,
        samples: Sequence[DatasetSampleRecord],
        target_model_id: str | None = None,
        description: str = "Sovereign verified training/RAG corpus.",
    ) -> tuple[SealedDatasetManifest, Mapping[str, CommittedSampleOpening]]:
        """Scan corpus for backdoors/label-flips/secrets/tombstones & build RFC 6962 sample Merkle manifest."""
        _validate_tenant_id(expected_tenant_id)
        canon_ds = _canonicalize_dataset_id(dataset_id)
        canon_model = None if target_model_id is None else _canonicalize_dataset_id(target_model_id, "target_model_id")
        if not isinstance(trust_tier, DatasetTrustTier):
            raise TypeError("trust_tier must be a DatasetTrustTier.")
        if not isinstance(samples, Sequence) or isinstance(samples, (str, bytes)) or len(samples) == 0:
            raise ValueError("samples must be a non-empty sequence of DatasetSampleRecord.")
        if len(samples) > MAX_SAMPLES_PER_DATASET:
            raise ValueError(f"samples count exceeds {MAX_SAMPLES_PER_DATASET}.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="dataset:compile",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                pol = self._tenant_policies.get(claims.tenant_id)
            if pol is None:
                pol = DatasetGovernancePolicy(tenant_id=claims.tenant_id)

            if len(samples) > pol.max_samples_per_dataset:
                raise DatasetLicenseViolationError(
                    f"Dataset '{canon_ds}' sample count ({len(samples)}) exceeds policy cap ({pol.max_samples_per_dataset})."
                )
            if int(trust_tier) < int(pol.min_trust_tier):
                raise DatasetLicenseViolationError(
                    f"Dataset '{canon_ds}' trust tier {trust_tier.name} < policy floor {pol.min_trust_tier.name}!"
                )

            _scan_lineage_buckets(
                ([claims.subject, canon_ds, description, canon_model or ""],),
                registered_secrets=secrets_snap,
                context_label="dataset manifest header",
            )

            seen_sample_ids: set[str] = set()
            seen_normalized_inputs: dict[str, tuple[str, str]] = {}
            licenses_used: set[str] = set()
            min_gen_by_blinded_subj: dict[str, int] = {}
            max_gen_by_blinded_subj: dict[str, int] = {}
            raw_leaf_records: list[tuple[DatasetSampleRecord, str | None, str, str]] = []

            for sample in samples:
                if not isinstance(sample, DatasetSampleRecord):
                    raise TypeError("Every item in samples must be a DatasetSampleRecord.")
                if sample.sample_id in seen_sample_ids:
                    raise DatasetPoisoningBlockedError(f"Duplicate sample_id '{sample.sample_id}' in dataset '{canon_ds}'.")
                seen_sample_ids.add(sample.sample_id)

                if sample.license_spdx not in pol.allowed_spdx_licenses:
                    self._record_anomaly(claims.tenant_id, f"dataset_disallowed_license:{sample.license_spdx}")
                    raise DatasetLicenseViolationError(
                        f"Sample '{sample.sample_id}' license '{sample.license_spdx}' is not in tenant allowlist "
                        f"{sorted(pol.allowed_spdx_licenses)}!"
                    )
                licenses_used.add(sample.license_spdx)

                bucket_items = [
                    sample.sample_id,
                    sample.source_uri,
                    sample.license_spdx,
                    sample.label_tag,
                    sample.input_text,
                    sample.target_output_text,
                ]
                if sample.subject_id is not None:
                    norm_s = _normalize_subject_id(sample.subject_id)
                    bucket_items.extend([sample.subject_id, norm_s])
                _scan_lineage_buckets(
                    (bucket_items,),
                    registered_secrets=secrets_snap,
                    context_label=f"dataset sample '{sample.sample_id}'",
                )

                in_sha = hashlib.sha256(sample.input_text.encode("utf-8")).hexdigest()
                out_sha = hashlib.sha256(sample.target_output_text.encode("utf-8")).hexdigest()

                # Anti-label-flip & contradictory-completion poisoning detector (resistant to punctuation/markdown/diacritics)!
                unq_in = _unquote_and_unescape_fixed_point(sample.input_text)
                norm_input_key = _LABEL_NORM_RE.sub(" ", _strip_marks_cf_and_nfkc(unq_in).casefold()).strip()
                if not norm_input_key:
                    norm_input_key = _WS_RE.sub(" ", unicodedata.normalize("NFKC", unq_in).casefold()).strip()
                out_norm = _LABEL_NORM_RE.sub(
                    " ",
                    _strip_marks_cf_and_nfkc(_unquote_and_unescape_fixed_point(sample.target_output_text)).casefold(),
                ).strip()
                target_pair = (sample.label_tag.casefold(), out_norm or out_sha)
                prev_pair = seen_normalized_inputs.get(norm_input_key)
                if prev_pair is not None and prev_pair != target_pair:
                    self._record_anomaly(claims.tenant_id, f"dataset_label_flip_poisoning:{canon_ds}:{sample.sample_id}")
                    raise DatasetPoisoningBlockedError(
                        f"Label-flip / contradictory-completion poisoning detected in '{canon_ds}' on sample "
                        f"'{sample.sample_id}'!"
                    )
                seen_normalized_inputs[norm_input_key] = target_pair

                blinded_subj: str | None = None
                if sample.subject_id is not None:
                    blinded_subj = self.blind_subject_id(tenant_id=claims.tenant_id, subject_id=sample.subject_id)
                    prev_min_g = min_gen_by_blinded_subj.get(blinded_subj)
                    if prev_min_g is None or sample.subject_key_generation < prev_min_g:
                        min_gen_by_blinded_subj[blinded_subj] = sample.subject_key_generation
                    prev_max_g = max_gen_by_blinded_subj.get(blinded_subj)
                    if prev_max_g is None or sample.subject_key_generation > prev_max_g:
                        max_gen_by_blinded_subj[blinded_subj] = sample.subject_key_generation

                raw_leaf_records.append((sample, blinded_subj, in_sha, out_sha))

            subj_gens_tuple = tuple(sorted(min_gen_by_blinded_subj.items()))
            max_subj_gens_tuple = tuple(sorted(max_gen_by_blinded_subj.items()))
            # Immediately enforce Right-to-Be-Forgotten tombstone barrier & upper generation bound at compilation time!
            self._assert_tombstone_clean(
                tenant_id=claims.tenant_id,
                dataset_id=canon_ds,
                blinded_subject_generations=subj_gens_tuple,
                max_subject_generations=max_subj_gens_tuple,
                check_upper_generation_bound=True,
            )

            leaf_hashes = [
                _rfc6962_sample_leaf_hash(
                    leaf_index=i,
                    tenant_id=claims.tenant_id,
                    dataset_id=canon_ds,
                    sample_id=s.sample_id,
                    source_uri=s.source_uri,
                    license_spdx=s.license_spdx,
                    blinded_subject_id=b_s,
                    subject_key_generation=s.subject_key_generation,
                    input_sha256=i_h,
                    target_output_sha256=o_h,
                    label_tag=s.label_tag,
                )
                for i, (s, b_s, i_h, o_h) in enumerate(raw_leaf_records)
            ]
            total_leaves = len(leaf_hashes)
            openings: dict[str, CommittedSampleOpening] = {}
            merkle_root = ""
            for i, (s, b_s, i_h, o_h) in enumerate(raw_leaf_records):
                root_h, path = _build_rfc6962_root_and_proof(leaf_hashes, i)
                merkle_root = root_h
                openings[s.sample_id] = CommittedSampleOpening(
                    leaf_index=i,
                    total_leaves=total_leaves,
                    sample_id=s.sample_id,
                    source_uri=s.source_uri,
                    license_spdx=s.license_spdx,
                    blinded_subject_id=b_s,
                    subject_key_generation=s.subject_key_generation,
                    input_sha256=i_h,
                    target_output_sha256=o_h,
                    label_tag=s.label_tag,
                    audit_path=path,
                )

            manifest = SealedDatasetManifest(
                tenant_id=claims.tenant_id,
                dataset_id=canon_ds,
                trust_tier=trust_tier,
                sample_count=total_leaves,
                samples_merkle_root=merkle_root,
                licenses_used=tuple(sorted(licenses_used)),
                blinded_subject_generations=subj_gens_tuple,
                target_model_id=canon_model,
                description=description,
            )
            m_sha = manifest.manifest_sha256()

            with self._lock:
                st_map = self._compiled_staging.get(claims.tenant_id)
                if st_map is None:
                    if len(self._compiled_staging) >= MAX_TRACKED_TENANTS:
                        raise DatasetLineageError("Maximum tracked tenants reached in dataset staging.")
                    st_map = OrderedDict()
                    self._compiled_staging[claims.tenant_id] = st_map
                while len(st_map) >= MAX_PIN_CHALLENGES_PER_TENANT:
                    st_map.popitem(last=False)
                st_map[m_sha] = (manifest, dict(openings), max_subj_gens_tuple)

            settle(self.OP_COST_MICROS)
            return manifest, MappingProxyType(openings)

    def issue_dataset_pin_challenge(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        manifest: SealedDatasetManifest,
        ttl_ms: int = 120_000,
    ) -> DatasetPinChallenge:
        """Issue single-use dual-role BFT pinning challenge for a compiled `SealedDatasetManifest` (`dataset:pin`)."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(manifest, SealedDatasetManifest):
            raise TypeError("manifest must be a SealedDatasetManifest.")
        if manifest.tenant_id != expected_tenant_id:
            raise DatasetLineageError("manifest.tenant_id does not match expected_tenant_id.")
        if not _is_strict_int(ttl_ms) or not (1_000 <= ttl_ms <= 600_000):
            raise ValueError("ttl_ms must be a strict int in 1_000..600_000.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="dataset:pin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            m_sha = manifest.manifest_sha256()
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                st_map = self._compiled_staging.get(claims.tenant_id, {})
                if m_sha not in st_map:
                    raise DatasetLineageError(
                        "Dataset manifest was not sealed via seal_dataset_manifest on this guard instance."
                    )
                c_map = self._pin_challenges.get(claims.tenant_id)
                if c_map is None:
                    if len(self._pin_challenges) >= MAX_TRACKED_TENANTS:
                        raise DatasetLineageError("Maximum tracked tenants reached.")
                    c_map = OrderedDict()
                    self._pin_challenges[claims.tenant_id] = c_map
                for cid_k, ch_obj in list(c_map.items()):
                    if now_ms >= ch_obj.expires_at_ms:
                        c_map.pop(cid_k, None)
                if len(c_map) >= MAX_PIN_CHALLENGES_PER_TENANT:
                    raise DatasetLineageError("Per-tenant active dataset pin challenge quota reached.")

                challenge_id = f"dspin-{secrets.token_hex(12)}"
                proposal_id = f"dsp-{challenge_id}"
                ttl_sec = max(1, min(900, (ttl_ms + 999) // 1000))
                nonce = self._identity.issue_challenge_nonce(proposal_id=proposal_id, ttl_seconds=ttl_sec)
                chall = DatasetPinChallenge(
                    challenge_id=challenge_id,
                    proposal_id=proposal_id,
                    challenge_nonce=nonce,
                    tenant_id=claims.tenant_id,
                    dataset_id=manifest.dataset_id,
                    manifest_sha256=m_sha,
                    issued_at_ms=now_ms,
                    expires_at_ms=now_ms + ttl_ms,
                )
                c_map[challenge_id] = chall
            settle(self.OP_COST_MICROS)
            return chall

    def attest_dataset_manifest(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        challenge_id: str,
        builder_attestation: str,
        verifier_attestation: str,
        sealed_break_glass_receipt: str | None = None,
        min_threshold_k: int = 2,
    ) -> SealedDatasetManifest:
        """Pin a `SealedDatasetManifest` behind `BUILDER` + `INDEPENDENT_VERIFIER` quorum (`dataset:pin`)."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(challenge_id, "challenge_id")
        if not isinstance(builder_attestation, str) or not builder_attestation:
            raise DatasetLineageError("builder_attestation must be a non-empty string.")
        if not isinstance(verifier_attestation, str) or not verifier_attestation:
            raise DatasetLineageError("verifier_attestation must be a non-empty string.")
        if not _is_strict_int(min_threshold_k) or min_threshold_k < 2:
            raise ValueError("min_threshold_k must be a strict int >= 2.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="dataset:pin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                c_map = self._pin_challenges.get(claims.tenant_id)
                chall = None if c_map is None else c_map.get(challenge_id)
                if chall is None:
                    raise DatasetLineageError(f"Unknown or already-consumed dataset pin challenge '{challenge_id}'.")
                if now_ms >= chall.expires_at_ms:
                    c_map.pop(challenge_id, None)
                    raise DatasetLineageError(f"Dataset pin challenge '{challenge_id}' has expired.")
                staged = self._compiled_staging.get(claims.tenant_id, {}).get(chall.manifest_sha256)
                if staged is None:
                    raise DatasetLineageError("Staged dataset manifest evicted or missing.")
                manifest, openings, max_subj_gens = staged
                live_pol = self._tenant_policies.get(claims.tenant_id)
                existing_rec = self._datasets.get(claims.tenant_id, {}).get(manifest.dataset_id)
                snap_prev_gen = 0 if existing_rec is None else existing_rec.pin_generation
                snap_prev_revoked = False if existing_rec is None else existing_rec.revoked

            if live_pol is not None:
                if (
                    int(manifest.trust_tier) < int(live_pol.min_trust_tier)
                    or manifest.sample_count > live_pol.max_samples_per_dataset
                    or not set(manifest.licenses_used).issubset(live_pol.allowed_spdx_licenses)
                ):
                    raise DatasetLicenseViolationError(
                        f"Staged dataset '{manifest.dataset_id}' violates current DatasetGovernancePolicy!"
                    )

            self._assert_tombstone_clean(
                tenant_id=claims.tenant_id,
                dataset_id=manifest.dataset_id,
                blinded_subject_generations=manifest.blinded_subject_generations,
                max_subject_generations=max_subj_gens,
                check_upper_generation_bound=True,
            )

            # Verify BOTH HKDF attestations BEFORE consuming `chall` (zero MITM challenge-burn DoS!)
            try:
                att_b = self._identity.verify_agent_attestation(
                    signed_attestation=builder_attestation,
                    expected_proposal_id=chall.proposal_id,
                    expected_challenge_nonce=chall.challenge_nonce,
                    reject_consumed=True,
                )
                att_v = self._identity.verify_agent_attestation(
                    signed_attestation=verifier_attestation,
                    expected_proposal_id=chall.proposal_id,
                    expected_challenge_nonce=chall.challenge_nonce,
                    reject_consumed=True,
                )
            except AgentIdentityError as exc:
                self._record_anomaly(claims.tenant_id, f"invalid_dataset_pin_attestation:{challenge_id}")
                raise DatasetLineageError(f"Dataset BFT attestation verification failed: {exc}") from exc

            if att_b.role != SwarmRole.BUILDER:
                raise DatasetLineageError("builder_attestation must be signed by SwarmRole.BUILDER.")
            if att_v.role != SwarmRole.INDEPENDENT_VERIFIER:
                raise DatasetLineageError("verifier_attestation must be signed by SwarmRole.INDEPENDENT_VERIFIER.")
            if att_b.canonical_agent_id == att_v.canonical_agent_id:
                raise DatasetLineageError("Dual-role dataset pinning requires two distinct agent identities.")
            for att in (att_b, att_v):
                if (
                    att.verdict != AttestationVerdict.APPROVE
                    or not hmac.compare_digest(att.artifact_sha256, chall.manifest_sha256)
                    or not hmac.compare_digest(att.proof_bundle_sha256, manifest.samples_merkle_root)
                ):
                    raise DatasetLineageError("Dataset pin attestation digest or verdict mismatch.")

            is_downgrade = False
            if existing_rec is not None:
                old_m = existing_rec.manifest
                if existing_rec.revoked:
                    if hmac.compare_digest(manifest.samples_merkle_root, old_m.samples_merkle_root):
                        self._record_anomaly(claims.tenant_id, f"revoked_dataset_repin_blocked:{manifest.dataset_id}")
                        raise DatasetLineageError(
                            f"Cannot un-revoke dataset '{manifest.dataset_id}' with identical revoked "
                            f"samples_merkle_root; purge poisoned samples and present Shamir break-glass quorum!"
                        )
                    is_downgrade = True
                if (
                    int(manifest.trust_tier) < int(old_m.trust_tier)
                    or not set(manifest.licenses_used).issubset(set(old_m.licenses_used))
                    or (old_m.target_model_id is not None and manifest.target_model_id != old_m.target_model_id)
                ):
                    is_downgrade = True

            bg_payload = {
                "dataset_id": manifest.dataset_id,
                "manifest_sha256": chall.manifest_sha256,
                "new_pin_generation": snap_prev_gen + 1,
                "scope": "manifest_downgrade_or_unrevoke",
                "tenant_id": claims.tenant_id,
            }
            if is_downgrade:
                if not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                    raise DatasetLineageError(
                        f"Monotonic dataset pin ratchet blocks trust/model downgrade or un-revocation on "
                        f"'{manifest.dataset_id}' without Shamir break-glass quorum!"
                    )
                if self._threshold is None:
                    raise DatasetLineageError("No ThresholdCustodyCeremonyBroker configured.")
                try:
                    self._threshold.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=claims.tenant_id,
                        expected_action_name=DATASET_LINEAGE_DOWNGRADE_ACTION,
                        expected_action_payload=bg_payload,
                        min_threshold_k=min_threshold_k,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise DatasetLineageError(f"Invalid Shamir break-glass receipt: {exc}") from exc

            with self._lock:
                now_ms2 = self._monotonic_now_ms_locked()
                c_map2 = self._pin_challenges.get(claims.tenant_id)
                chall2 = None if c_map2 is None else c_map2.get(challenge_id)
                if chall2 is None or now_ms2 >= chall2.expires_at_ms:
                    raise DatasetLineageError(f"Concurrent consumption or expiry of challenge '{challenge_id}'.")
                if self._identity.is_agent_revoked(att_b.agent_id) or self._identity.is_agent_revoked(att_v.agent_id):
                    raise DatasetLineageError("Dataset pin signer was concurrently revoked.")
                live_pol2 = self._tenant_policies.get(claims.tenant_id)
                if live_pol2 is not None:
                    if (
                        int(manifest.trust_tier) < int(live_pol2.min_trust_tier)
                        or manifest.sample_count > live_pol2.max_samples_per_dataset
                        or not set(manifest.licenses_used).issubset(live_pol2.allowed_spdx_licenses)
                    ):
                        raise DatasetLicenseViolationError(
                            f"Dataset '{manifest.dataset_id}' invalidated by concurrent policy tightening."
                        )
                cur_rec = self._datasets.get(claims.tenant_id, {}).get(manifest.dataset_id)
                cur_gen = 0 if cur_rec is None else cur_rec.pin_generation
                cur_rev = False if cur_rec is None else cur_rec.revoked
                if cur_gen != snap_prev_gen or cur_rev != snap_prev_revoked:
                    raise DatasetLineageError("Concurrent dataset update or revocation detected; retry sequentially.")

                ds_map = self._datasets.get(claims.tenant_id)
                if ds_map is None:
                    if len(self._datasets) >= MAX_TRACKED_TENANTS:
                        raise DatasetLineageError("Maximum tracked tenants reached in dataset registry.")
                    ds_map = {}
                    self._datasets[claims.tenant_id] = ds_map
                if manifest.dataset_id not in ds_map and len(ds_map) >= MAX_DATASETS_PER_TENANT:
                    raise DatasetLineageError(f"Per-tenant dataset quota ({MAX_DATASETS_PER_TENANT}) reached.")

                if is_downgrade:
                    assert sealed_break_glass_receipt is not None and self._threshold is not None
                    try:
                        self._threshold.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_tenant_id=claims.tenant_id,
                            expected_action_name=DATASET_LINEAGE_DOWNGRADE_ACTION,
                            expected_action_payload=bg_payload,
                            min_threshold_k=min_threshold_k,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise DatasetLineageError(f"Shamir break-glass replay blocked: {exc}") from exc

                self._identity.consume_challenge_nonce(
                    expected_proposal_id=chall.proposal_id,
                    expected_challenge_nonce=chall.challenge_nonce,
                )
                c_map2.pop(challenge_id, None)
                new_gen = cur_gen + 1
                ds_map[manifest.dataset_id] = _StoredDatasetRecord(
                    manifest=manifest,
                    openings_by_sample_id=dict(openings),
                    pin_generation=new_gen,
                    pinned_by_builder=att_b.agent_id,
                    pinned_by_verifier=att_v.agent_id,
                    max_subject_generations=max_subj_gens,
                    revoked=False,
                )
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="DATASET_MANIFEST_PINNED",
                    details={
                        "blinded_subjects_count": len(manifest.blinded_subject_generations),
                        "break_glass_downgrade_used": is_downgrade,
                        "builder_signer": att_b.agent_id,
                        "dataset_id": manifest.dataset_id,
                        "licenses_used": list(manifest.licenses_used),
                        "manifest_sha256": chall.manifest_sha256,
                        "pin_generation": new_gen,
                        "sample_count": manifest.sample_count,
                        "samples_merkle_root": manifest.samples_merkle_root,
                        "target_model_id": manifest.target_model_id,
                        "trust_tier": manifest.trust_tier.name,
                        "verifier_signer": att_v.agent_id,
                    },
                )
            settle(self.OP_COST_MICROS)
            return manifest

    def revoke_dataset(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        dataset_id: str,
    ) -> None:
        """Immediately revoke a pinned dataset (`dataset:admin`)."""
        _validate_tenant_id(expected_tenant_id)
        canon_ds = _canonicalize_dataset_id(dataset_id)
        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="dataset:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                rec = self._datasets.get(claims.tenant_id, {}).get(canon_ds)
                if rec is None:
                    raise DatasetLineageError(f"Pinned dataset '{canon_ds}' not found in tenant '{claims.tenant_id}'.")
                rec.revoked = True
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="DATASET_MANIFEST_REVOKED",
                    details={"dataset_id": canon_ds, "pin_generation": rec.pin_generation},
                )
            settle(self.OP_COST_MICROS)

    def issue_dataset_lineage_proof(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        dataset_id: str,
        expected_tool_name: str | None = None,
        expected_model_id: str | None = None,
    ) -> VerifiedDatasetLineageOutcome:
        """Verify BFT dataset pin, live signer posture & zero GDPR tombstone contamination, minting single-use proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(session_id, "session_id")
        canon_ds = _canonicalize_dataset_id(dataset_id)
        if expected_tool_name is not None:
            _validate_id(expected_tool_name, "expected_tool_name")
        canon_model = None if expected_model_id is None else _canonicalize_dataset_id(expected_model_id, "expected_model_id")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="dataset:verify",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                rec = self._datasets.get(claims.tenant_id, {}).get(canon_ds)
                pol = self._tenant_policies.get(claims.tenant_id)
                l_epoch = self._lineage_epoch
            _scan_lineage_buckets(
                ([claims.subject, session_id, canon_ds, expected_tool_name or "", canon_model or ""],),
                registered_secrets=secrets_snap,
                context_label="dataset lineage proof issuance",
            )
            if rec is None or rec.revoked:
                raise DatasetLineageError(f"Dataset '{canon_ds}' is unpinned or revoked.")
            if self._identity.is_agent_revoked(rec.pinned_by_builder) or self._identity.is_agent_revoked(
                rec.pinned_by_verifier
            ):
                raise DatasetLineageError(f"Dataset '{canon_ds}' BFT pin signer was subsequently revoked!")

            manifest = rec.manifest
            if pol is not None:
                if (
                    int(manifest.trust_tier) < int(pol.min_trust_tier)
                    or manifest.sample_count > pol.max_samples_per_dataset
                    or not set(manifest.licenses_used).issubset(pol.allowed_spdx_licenses)
                ):
                    raise DatasetLicenseViolationError(
                        f"Dataset '{canon_ds}' violates tightened tenant DatasetGovernancePolicy!"
                    )
            if canon_model is not None and manifest.target_model_id is not None and manifest.target_model_id != canon_model:
                raise DatasetLineageError(
                    f"Dataset '{canon_ds}' is bound to model '{manifest.target_model_id}', cannot use for '{canon_model}'!"
                )

            # Live GDPR Right-to-Be-Forgotten tombstone check!
            self._assert_tombstone_clean(
                tenant_id=claims.tenant_id,
                dataset_id=canon_ds,
                blinded_subject_generations=manifest.blinded_subject_generations,
                max_subject_generations=rec.max_subject_generations,
                check_upper_generation_bound=True,
            )

            bound_model = canon_model if canon_model is not None else manifest.target_model_id
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                rec_live = self._datasets.get(claims.tenant_id, {}).get(canon_ds)
                if rec_live is None or rec_live.revoked or rec_live.pin_generation != rec.pin_generation:
                    raise DatasetLineageError(f"Dataset '{canon_ds}' concurrently updated or revoked.")
                proof_nonce = secrets.token_hex(16)
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="DATASET_LINEAGE_VERIFIED",
                    details={
                        "checked_subjects_count": len(manifest.blinded_subject_generations),
                        "dataset_id": canon_ds,
                        "expected_tool_name": expected_tool_name,
                        "lineage_epoch": l_epoch,
                        "pin_generation": rec.pin_generation,
                        "proof_nonce": proof_nonce,
                        "sample_count": manifest.sample_count,
                        "samples_merkle_root": manifest.samples_merkle_root,
                        "session_id": session_id,
                        "target_model_id": bound_model,
                        "trust_tier": int(manifest.trust_tier),
                    },
                )
                proof_doc = {
                    "actor_subject": claims.subject,
                    "audit_entry_hash": entry.entry_hash,
                    "audit_seq": entry.seq,
                    "checked_subjects_count": len(manifest.blinded_subject_generations),
                    "dataset_id": canon_ds,
                    "expected_tool_name": expected_tool_name,
                    "issued_at_ms": now_ms,
                    "lineage_epoch": l_epoch,
                    "pin_generation": rec.pin_generation,
                    "proof_nonce": proof_nonce,
                    "sample_count": manifest.sample_count,
                    "samples_merkle_root": manifest.samples_merkle_root,
                    "session_id": session_id,
                    "target_model_id": bound_model,
                    "tenant_id": claims.tenant_id,
                    "trust_tier": int(manifest.trust_tier),
                }
                sealed_proof = self._keyring.seal(
                    purpose=DATASET_LINEAGE_PROOF_PURPOSE,
                    payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
                        "utf-8"
                    ),
                )

            settle(self.OP_COST_MICROS)
            return VerifiedDatasetLineageOutcome(
                tenant_id=claims.tenant_id,
                session_id=session_id,
                dataset_id=canon_ds,
                samples_merkle_root=manifest.samples_merkle_root,
                sample_count=manifest.sample_count,
                trust_tier=manifest.trust_tier,
                pin_generation=rec.pin_generation,
                checked_subjects_count=len(manifest.blinded_subject_generations),
                target_model_id=bound_model,
                audit_seq=entry.seq,
                sealed_dataset_lineage_proof=sealed_proof,
            )

    def verify_dataset_lineage_proof(
        self,
        *,
        sealed_dataset_lineage_proof: str,
        expected_tenant_id: str,
        expected_session_id: str | None = None,
        expected_dataset_id: str | None = None,
        expected_tool_name: str | None = None,
        expected_actor_subject: str | None = None,
        expected_model_id: str | None = None,
        min_trust_tier: DatasetTrustTier = DatasetTrustTier.CURATED_PARTNER,
        enforce_live_tombstone_and_revocation: bool = True,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `security:dataset-lineage-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        if expected_session_id is not None:
            _validate_id(expected_session_id, "expected_session_id")
        canon_exp_ds = None if expected_dataset_id is None else _canonicalize_dataset_id(expected_dataset_id)
        if expected_tool_name is not None:
            _validate_id(expected_tool_name, "expected_tool_name")
        if expected_actor_subject is not None:
            _validate_id(expected_actor_subject, "expected_actor_subject")
        canon_exp_model = None if expected_model_id is None else _canonicalize_dataset_id(expected_model_id, "expected_model_id")
        if not isinstance(min_trust_tier, DatasetTrustTier):
            raise TypeError("min_trust_tier must be a DatasetTrustTier.")
        if not isinstance(enforce_live_tombstone_and_revocation, bool) or not isinstance(consume_once, bool):
            raise TypeError("enforce_live_tombstone_and_revocation and consume_once must be bools.")
        if (
            not isinstance(sealed_dataset_lineage_proof, str)
            or not sealed_dataset_lineage_proof
            or len(sealed_dataset_lineage_proof) > 32_768
        ):
            raise DatasetLineageProofError("sealed_dataset_lineage_proof must be a non-empty bounded string.")

        self._ensure_active_key()
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_dataset_lineage_proof,
                expected_purpose=DATASET_LINEAGE_PROOF_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 16)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, DatasetLineageError, UnicodeDecodeError, ValueError) as exc:
            raise DatasetLineageProofError(f"Invalid or forged dataset lineage proof: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("tenant_id") != expected_tenant_id:
            raise DatasetLineageProofError("Dataset lineage proof tenant_id mismatch.")
        if expected_session_id is not None and doc.get("session_id") != expected_session_id:
            raise DatasetLineageProofError("Dataset lineage proof session_id mismatch.")
        if expected_actor_subject is not None and doc.get("actor_subject") != expected_actor_subject:
            raise DatasetLineageProofError("Dataset lineage proof actor_subject mismatch.")
        if canon_exp_ds is not None and doc.get("dataset_id") != canon_exp_ds:
            raise DatasetLineageProofError("Dataset lineage proof dataset_id mismatch.")
        if expected_tool_name is not None and doc.get("expected_tool_name") != expected_tool_name:
            raise DatasetLineageProofError("Dataset lineage proof expected_tool_name mismatch.")
        if canon_exp_model is not None and doc.get("target_model_id") != canon_exp_model:
            raise DatasetLineageProofError("Dataset lineage proof target_model_id mismatch.")

        audit_seq = doc.get("audit_seq")
        audit_hash = doc.get("audit_entry_hash")
        proof_nonce = doc.get("proof_nonce")
        ds_id = doc.get("dataset_id")
        l_epoch = doc.get("lineage_epoch")
        pin_gen = doc.get("pin_generation")
        issued_at_ms = doc.get("issued_at_ms")
        trust_val = doc.get("trust_tier")
        m_root = doc.get("samples_merkle_root")
        s_cnt = doc.get("sample_count")
        c_cnt = doc.get("checked_subjects_count")
        if (
            not _is_strict_int(audit_seq)
            or int(audit_seq) <= 0
            or not _is_hex64(audit_hash)
            or not isinstance(proof_nonce, str)
            or len(proof_nonce) < 16
            or not isinstance(ds_id, str)
            or not _is_strict_int(l_epoch)
            or not _is_strict_int(pin_gen)
            or not _is_strict_int(issued_at_ms)
            or int(issued_at_ms) <= 0
            or not _is_strict_int(trust_val)
            or not _is_hex64(m_root)
            or not _is_strict_int(s_cnt)
            or not _is_strict_int(c_cnt)
        ):
            raise DatasetLineageProofError("Dataset lineage proof missing required anchor fields.")

        if int(trust_val) < int(min_trust_tier):
            raise DatasetLineageProofError("Dataset lineage proof trust_tier below required floor.")

        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise DatasetLineageProofError(f"Audit ledger tamper detected during dataset proof check: {exc}") from exc
        idx = int(audit_seq) - 1
        if idx < 0 or idx >= len(entries):
            raise DatasetLineageProofError("Dataset lineage proof audit_seq not present in ledger.")
        ledger_entry = entries[idx]
        if (
            ledger_entry.seq != int(audit_seq)
            or not hmac.compare_digest(ledger_entry.entry_hash, str(audit_hash))
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.actor != doc.get("actor_subject")
            or ledger_entry.action != "DATASET_LINEAGE_VERIFIED"
        ):
            raise DatasetLineageProofError("Dataset lineage proof does not match ledger entry header.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, DatasetLineageError, ValueError) as exc:
            raise DatasetLineageProofError(f"Invalid anchored ledger details on dataset proof: {exc}") from exc

        if (
            ledger_details.get("proof_nonce") != proof_nonce
            or ledger_details.get("dataset_id") != ds_id
            or ledger_details.get("lineage_epoch") != l_epoch
            or ledger_details.get("pin_generation") != pin_gen
            or ledger_details.get("samples_merkle_root") != m_root
            or ledger_details.get("sample_count") != s_cnt
            or ledger_details.get("checked_subjects_count") != c_cnt
            or ledger_details.get("trust_tier") != trust_val
            or ledger_details.get("session_id") != doc.get("session_id")
            or ledger_details.get("expected_tool_name") != doc.get("expected_tool_name")
            or ledger_details.get("target_model_id") != doc.get("target_model_id")
        ):
            raise DatasetLineageProofError("Dataset lineage proof details do not match anchored ledger payload.")

        live_subj_gens: tuple[tuple[str, int], ...] = ()
        live_max_subj_gens: tuple[tuple[str, int], ...] = ()
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if enforce_live_tombstone_and_revocation:
                if int(l_epoch) < self._min_valid_lineage_epoch:
                    raise DatasetLineageProofError("Dataset lineage proof invalidated by lineage epoch rotation.")
                if int(issued_at_ms) > now_ms or (now_ms - int(issued_at_ms)) > self._max_proof_age_ms:
                    raise DatasetLineageProofError("Dataset lineage proof has expired or carries future timestamp.")
                rec = self._datasets.get(expected_tenant_id, {}).get(ds_id)
                if rec is None or rec.revoked:
                    raise DatasetLineageProofError(f"Dataset '{ds_id}' was revoked after proof issuance.")
                if rec.pin_generation != int(pin_gen):
                    raise DatasetLineageProofError(f"Dataset '{ds_id}' pin_generation rotated after proof issuance.")
                if int(rec.manifest.trust_tier) < int(min_trust_tier):
                    raise DatasetLineageProofError(f"Dataset '{ds_id}' live trust_tier below required floor.")
                if self._identity.is_agent_revoked(rec.pinned_by_builder) or self._identity.is_agent_revoked(
                    rec.pinned_by_verifier
                ):
                    raise DatasetLineageProofError(
                        f"Dataset '{ds_id}' BFT pin signer was revoked after proof issuance."
                    )
                if not hmac.compare_digest(rec.manifest.samples_merkle_root, str(m_root)):
                    raise DatasetLineageProofError(f"Dataset '{ds_id}' samples_merkle_root rotated after proof issuance.")
                pol = self._tenant_policies.get(expected_tenant_id)
                if pol is not None:
                    if (
                        int(rec.manifest.trust_tier) < int(pol.min_trust_tier)
                        or rec.manifest.sample_count > pol.max_samples_per_dataset
                        or not set(rec.manifest.licenses_used).issubset(pol.allowed_spdx_licenses)
                    ):
                        raise DatasetLineageProofError(f"Dataset '{ds_id}' invalidated by tightened policy.")
                live_subj_gens = rec.manifest.blinded_subject_generations
                live_max_subj_gens = rec.max_subject_generations

        if enforce_live_tombstone_and_revocation:
            try:
                self._assert_tombstone_clean(
                    tenant_id=expected_tenant_id,
                    dataset_id=ds_id,
                    blinded_subject_generations=live_subj_gens,
                    max_subject_generations=live_max_subj_gens,
                    check_upper_generation_bound=True,
                )
            except (DatasetTombstoneContaminationError, DatasetPoisoningBlockedError) as exc:
                raise DatasetLineageProofError(f"Dataset lineage proof invalidated by live GDPR erasure: {exc}") from exc

        seq_int = int(audit_seq)
        with self._lock:
            now_ms2 = self._monotonic_now_ms_locked()
            if enforce_live_tombstone_and_revocation:
                if int(l_epoch) < self._min_valid_lineage_epoch:
                    raise DatasetLineageProofError("Dataset lineage proof invalidated by concurrent epoch rotation.")
                rec2 = self._datasets.get(expected_tenant_id, {}).get(ds_id)
                if rec2 is None or rec2.revoked or rec2.pin_generation != int(pin_gen):
                    raise DatasetLineageProofError(f"Dataset '{ds_id}' concurrently revoked or rotated.")
            t_consumed = self._consumed_proof_seqs_by_tenant.get(expected_tenant_id)
            if t_consumed is None:
                if len(self._consumed_proof_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                    raise DatasetLineageProofError("Maximum tracked proof tenants reached.")
                t_consumed = {}
                self._consumed_proof_seqs_by_tenant[expected_tenant_id] = t_consumed
            t_watermark = self._evicted_proof_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            if seq_int <= t_watermark or seq_int in t_consumed:
                raise DatasetLineageProofError("Replay blocked: dataset lineage proof already consumed.")
            if consume_once:
                if len(t_consumed) >= 8_192:
                    evicted_seq = min(t_consumed)
                    del t_consumed[evicted_seq]
                    if evicted_seq > t_watermark:
                        self._evicted_proof_seq_watermark_by_tenant[expected_tenant_id] = evicted_seq
                t_consumed[seq_int] = now_ms2

        return MappingProxyType(dict(doc))


__all__ = [
    "CommittedSampleOpening",
    "CryptographicDatasetLineageGuard",
    "DATASET_LINEAGE_DOWNGRADE_ACTION",
    "DATASET_LINEAGE_PROOF_PURPOSE",
    "DatasetGovernancePolicy",
    "DatasetLicenseViolationError",
    "DatasetLineageError",
    "DatasetLineageProofError",
    "DatasetPinChallenge",
    "DatasetPoisoningBlockedError",
    "DatasetSampleRecord",
    "DatasetTombstoneContaminationError",
    "DatasetTrustTier",
    "SealedDatasetManifest",
    "VerifiedDatasetLineageOutcome",
    "verify_dataset_sample_merkle_inclusion",
]
