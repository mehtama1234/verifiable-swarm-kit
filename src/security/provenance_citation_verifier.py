"""Phase 17 (North Star 8.0): Cryptographic Citation, Span-Merkle Grounding & Zero-Hallucination Lineage Verifier.

Prevents RAG/synthesis hallucination, fabricated citations, out-of-context quote splicing,
untrusted-source privilege laundering, cross-tenant corpus bleed, and post-revocation /
post-expiry evidence reuse:
1. RFC 6962 Document-Chunk Merkle Commitments (`register_evidence_document`):
   - Hashes each chunk with RFC 6962 `0x00` leaf / `0x01` internal domain separation and
     records exact `(leaf_index, total_leaves)` binary-split inclusion proofs
     (`verify_evidence_chunk_inclusion_proof`).
2. Exact Substring, Token-Boundary Fact & Full Numeric/Magnitude Entailment (`verify_synthesized_claims`):
   - Verifies every `CitationSpanAnchor` resolves to an active, non-expired, non-revoked
     document in `expected_tenant_id`, matches `chunk.text[start_char:end_char] == exact_quote`,
     and matches `SHA-256(exact_quote) == expected_span_sha256`.
   - Enforces `ClaimStakesLevel` source-trust floors (`INFORMATIONAL >= 1`,
     `OPERATIONAL >= 2`, `CRITICAL_DECISION >= 3`).
   - Enforces Zero-Hallucination Fact & Numeric Entailment:
     - Token-boundary matching + negation-inversion defense on `required_facts` (so `"SOLVENT"`
       is never entailed by `"INSOLVENT"` and `"50,000 USD"` is never entailed by `"250,000 USD"`).
     - Complete signed/decimal/scientific/magnitude numeric extraction (`-9999999`, `.99`,
       `1e9`, `888B`, `777M`, `500bps`, `42.75%`, `+250,000` vs `-250,000`).
3. Single-Use Ledger-Anchored Grounding Proofs (`provenance:citation-grounding-v1`):
   - Enforces tenant kill-switch, `actor_subject` & duplicate-key-free `details_json` ledger
     cross-checks, post-synthesis document revocation AND TTL expiry checks, and `MappingProxyType`.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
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
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


CITATION_GROUNDING_PROOF_PURPOSE = "provenance:citation-grounding-v1"

MIN_QUOTE_CHARS = 4
MAX_CHUNKS_PER_DOC = 128
MAX_CHUNK_CHARS = 8_192
MAX_CLAIM_CHARS = 4_096
MAX_CLAIMS_PER_REPORT = 64
MAX_CITATIONS_PER_CLAIM = 16
MAX_DOCS_PER_TENANT = 256
MAX_REVOKED_DOCS_PER_TENANT = 4_096
MAX_TRACKED_TENANTS = 256

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_NUMERIC_RAW_CANDIDATE_RE = re.compile(
    r"[+-]?(?:\d[\d,]*(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?(?:%|bps|BPS|[kKmMbBtTxX])?"
)
_NEGATION_PREFIX_RE = re.compile(r"\b(?:not|no|never|without|lacks|neither)\s+$", re.IGNORECASE)
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class CitationProvenanceError(PermissionError):
    """Base fail-closed exception for cryptographic citation & grounding verification."""


class CitationHallucinationDetectedError(CitationProvenanceError):
    """Raised when a claim cites nonexistent docs, alters quotes, or asserts ungrounded numbers/facts."""


class CitationTrustFloorError(CitationProvenanceError):
    """Raised when a high-stakes claim relies on low-trust or unverified retrieval chunks."""


class CitationDocumentRevokedOrExpiredError(CitationProvenanceError):
    """Raised when a cited evidence document is expired or revoked."""


class CitationGroundingProofError(CitationProvenanceError):
    """Raised when a `provenance:citation-grounding-v1` proof is forged, stale, or replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise CitationGroundingProofError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _validate_clean_str(value: object, label: str, *, max_len: int = 256, allow_newlines: bool = False) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise ValueError(f"{label} must be a non-empty string <= {max_len} chars.")
    for ch in value:
        code = ord(ch)
        if code == 0 or code == 0x7F or (code < 0x20 and (not allow_newlines or ch not in ("\n", "\t"))):
            raise ValueError(f"{label} contains forbidden control characters.")
        if unicodedata.category(ch) == "Cf":
            raise CitationProvenanceError(f"{label} contains forbidden Unicode format/BiDi character.")
    value.encode("utf-8")
    return value


def _validate_tenant_id(value: object, label: str = "expected_tenant_id") -> str:
    clean = _validate_clean_str(value, label, max_len=128)
    if "|" in clean:
        raise ValueError(f"{label} cannot contain '|'.")
    return clean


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


def _scan_text_buckets(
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
                raise CitationProvenanceError(f"Unicode format/BiDi character blocked in {context_label}.")
            unq = _unquote_fixed_point(candidate_blob)
            if any(unicodedata.category(ch) == "Cf" for ch in unq):
                raise CitationProvenanceError(f"URL-encoded Unicode format/BiDi character blocked in {context_label}.")
            nfkc = unicodedata.normalize("NFKC", unq)
            if (
                _detect_prompt_poisoning(candidate_blob) is not None
                or _detect_prompt_poisoning(unq) is not None
                or _detect_prompt_poisoning(nfkc) is not None
            ):
                raise CitationProvenanceError(f"Prompt-injection worm blocked in {context_label}.")

            no_ws = _WS_RE.sub("", nfkc)
            low_no_ws = no_ws.lower()
            hex_collapsed = _NON_HEX_RE.sub("", low_no_ws)
            b64_collapsed = _NON_B64_RE.sub("", no_ws)

            for spat in _HIGH_CONF_SECRET_PATTERNS:
                if spat.search(nfkc):
                    raise CitationProvenanceError(f"Credential pattern blocked in {context_label}.")
            for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                if sec in candidate_blob or sec in unq or sec in nfkc or sec in no_ws:
                    raise CitationProvenanceError(f"Registered runtime secret blocked in {context_label}.")
                sec_hex = sec_b.hex()
                if len(sec_hex) >= 10 and (
                    sec_hex in low_no_ws
                    or sec_hex[1:-1] in low_no_ws
                    or sec_hex in hex_collapsed
                    or sec_hex[1:-1] in hex_collapsed
                ):
                    raise CitationProvenanceError(f"Hex-encoded runtime secret blocked in {context_label}.")
                for bm in _b64_invariants(sec_b):
                    if bm in no_ws or bm in b64_collapsed:
                        raise CitationProvenanceError(f"Base64-encoded runtime secret blocked in {context_label}.")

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
                            raise CitationProvenanceError(f"Decoded Base64 runtime secret blocked in {context_label}.")
                    dec_text = dec.decode("utf-8", errors="ignore")
                    if dec_text:
                        for spat in _HIGH_CONF_SECRET_PATTERNS:
                            if spat.search(dec_text):
                                raise CitationProvenanceError(f"Decoded Base64 credential pattern blocked in {context_label}.")
                        if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                            raise CitationProvenanceError(f"Decoded Base64 prompt worm blocked in {context_label}.")


def _normalize_numeric_token(raw_num: str) -> str:
    s = raw_num.replace(",", "").strip()
    sign = ""
    if s.startswith("-"):
        sign = "-"
        s = s[1:]
    elif s.startswith("+"):
        s = s[1:]
    if s.startswith("."):
        s = "0" + s
    return f"{sign}{s.lower()}"


def _extract_normalized_numbers(text: str) -> frozenset[str]:
    """Extract standalone signed, decimal, scientific, percentage & magnitude numbers (`-500`, `.99`, `888B`, `1e9`)."""
    extracted: set[str] = set()
    n = len(text)
    for m in _NUMERIC_RAW_CANDIDATE_RE.finditer(text):
        start, end = m.start(), m.end()
        tok = m.group(0)
        before = text[start - 1] if start > 0 else ""
        after = text[end] if end < n else ""

        # Reject tokens attached to trailing identifier letters/underscores (e.g. `888Boxes`, `100xyz`)
        if after and (after.isalnum() or after == "_"):
            continue

        first = tok[0]
        if first in "+-":
            # In `doc-1` or `2026-12`, `before` is alphanumeric/`_` -> hyphen is a separator, not a unary sign!
            if before and (before.isalnum() or before == "_"):
                continue
        elif first == ".":
            # In `v1.0` or `1.99` (already matched from `1`) or `foo.99`, `before` is alnum/`_`/`.`
            if before and (before.isalnum() or before in ("_", ".")):
                continue
        else:
            # `first` is a digit: skip `v8` or `acct_1`, AND skip `1` inside `doc-1` or `-500` where `-` belonged!
            if before and (before.isalnum() or before == "_"):
                continue
            if before in "+-":
                before2 = text[start - 2] if start >= 2 else ""
                if before2 and (before2.isalnum() or before2 == "_"):
                    # Identifier slug like `doc-1` -> skip
                    continue
                # Otherwise `before` was a unary sign that regex would have matched at `start - 1`
                continue

        extracted.add(_normalize_numeric_token(tok))
    return frozenset(extracted)


def _fact_matches_with_boundaries(norm_fact: str, norm_text: str) -> list[int]:
    """Return start indices where `norm_fact` matches `norm_text` on non-alphanumeric token boundaries."""
    left_guard = r"(?<![A-Za-z0-9_.-])" if (norm_fact[0].isalnum() or norm_fact[0] in "+-.") else ""
    right_guard = r"(?![A-Za-z0-9_])" if norm_fact[-1].isalnum() else ""
    pat = re.compile(left_guard + re.escape(norm_fact) + right_guard)
    return [m.start() for m in pat.finditer(norm_text)]


def _is_negated_at(norm_text: str, match_start: int) -> bool:
    prefix_window = norm_text[max(0, match_start - 24) : match_start]
    return _NEGATION_PREFIX_RE.search(prefix_window) is not None


def _chunk_merkle_leaf_hash(tenant_id: str, doc_id: str, chunk_index: int, chunk_sha256: str) -> bytes:
    fields = ("vsk-evidence-chunk-v1", tenant_id, doc_id, str(chunk_index), chunk_sha256)
    framed = "|".join(f"{len(f)}:{f}" for f in fields).encode("utf-8")
    return hashlib.sha256(b"\x00" + framed).digest()


def _compute_rfc6962_merkle_root(leaves: Sequence[bytes]) -> str:
    if not leaves:
        return hashlib.sha256(b"vsk-empty-evidence-doc-v1").hexdigest()
    if len(leaves) == 1:
        return leaves[0].hex()
    k = 1 << ((len(leaves) - 1).bit_length() - 1)
    left = bytes.fromhex(_compute_rfc6962_merkle_root(leaves[:k]))
    right = bytes.fromhex(_compute_rfc6962_merkle_root(leaves[k:]))
    return hashlib.sha256(b"\x01" + left + right).hexdigest()


def _expected_rfc6962_audit_sides(total_leaves: int, target_idx: int) -> tuple[str, ...]:
    sides: list[str] = []

    def _walk(lo: int, hi: int, idx: int) -> None:
        span = hi - lo
        if span == 1:
            return
        k = 1 << ((span - 1).bit_length() - 1)
        if idx < lo + k:
            _walk(lo, lo + k, idx)
            sides.append("R")
        else:
            _walk(lo + k, hi, idx)
            sides.append("L")

    _walk(0, total_leaves, target_idx)
    return tuple(sides)


def _build_rfc6962_inclusion_path(leaves: Sequence[bytes], target_idx: int) -> tuple[tuple[str, str], ...]:
    path: list[tuple[str, str]] = []

    def _sub_hash(lo: int, hi: int) -> bytes:
        span = hi - lo
        if span == 1:
            return leaves[lo]
        k = 1 << ((span - 1).bit_length() - 1)
        return hashlib.sha256(b"\x01" + _sub_hash(lo, lo + k) + _sub_hash(lo + k, hi)).digest()

    def _walk(lo: int, hi: int, idx: int) -> None:
        span = hi - lo
        if span == 1:
            return
        k = 1 << ((span - 1).bit_length() - 1)
        if idx < lo + k:
            _walk(lo, lo + k, idx)
            path.append(("R", _sub_hash(lo + k, hi).hex()))
        else:
            _walk(lo + k, hi, idx)
            path.append(("L", _sub_hash(lo, lo + k).hex()))

    _walk(0, len(leaves), target_idx)
    return tuple(path)


class EvidenceTrustTier(Enum):
    """Epistemic trust classification of registered grounding corpus sources."""

    UNTRUSTED_RETRIEVAL = "UNTRUSTED_RETRIEVAL"
    VERIFIED_TOOL_OUTPUT = "VERIFIED_TOOL_OUTPUT"
    AUTHORITATIVE_PRIMARY = "AUTHORITATIVE_PRIMARY"

    @property
    def rank(self) -> int:
        if self == EvidenceTrustTier.UNTRUSTED_RETRIEVAL:
            return 1
        if self == EvidenceTrustTier.VERIFIED_TOOL_OUTPUT:
            return 2
        return 3


class ClaimStakesLevel(Enum):
    """Required epistemic evidence standard for a synthesized agent claim."""

    INFORMATIONAL = "INFORMATIONAL"
    OPERATIONAL = "OPERATIONAL"
    CRITICAL_DECISION = "CRITICAL_DECISION"

    @property
    def min_trust_rank(self) -> int:
        if self == ClaimStakesLevel.INFORMATIONAL:
            return 1
        if self == ClaimStakesLevel.OPERATIONAL:
            return 2
        return 3


@dataclass(frozen=True)
class EvidenceChunkInclusionProof:
    """Stateless RFC 6962 `O(log N)` inclusion proof for a single evidence chunk."""

    tenant_id: str
    doc_id: str
    chunk_index: int
    total_chunks: int
    chunk_sha256: str
    audit_path: tuple[tuple[str, str], ...]
    expected_merkle_root_sha256: str


def verify_evidence_chunk_inclusion_proof(
    proof: EvidenceChunkInclusionProof,
    *,
    expected_tenant_id: str,
    expected_doc_id: str,
    expected_chunk_index: int,
    expected_chunk_text: str,
    expected_merkle_root_sha256: str,
) -> bool:
    """Statelessly verify exact RFC 6962 tree-split geometry and Merkle root commitment for a chunk."""
    if not isinstance(proof, EvidenceChunkInclusionProof):
        raise TypeError("proof must be an EvidenceChunkInclusionProof.")
    if not isinstance(expected_chunk_text, str):
        raise TypeError("expected_chunk_text must be a str.")
    if (
        proof.tenant_id != expected_tenant_id
        or proof.doc_id != expected_doc_id
        or not _is_strict_int(expected_chunk_index)
        or not _is_strict_int(proof.chunk_index)
        or not _is_strict_int(proof.total_chunks)
        or proof.chunk_index != expected_chunk_index
        or proof.total_chunks < 1
        or proof.total_chunks > MAX_CHUNKS_PER_DOC
        or proof.chunk_index < 0
        or proof.chunk_index >= proof.total_chunks
        or not _is_hex64(expected_merkle_root_sha256)
        or not hmac.compare_digest(
            proof.expected_merkle_root_sha256.encode("ascii"),
            expected_merkle_root_sha256.encode("ascii"),
        )
    ):
        raise CitationGroundingProofError("Evidence chunk inclusion proof metadata mismatch.")

    expected_sides = _expected_rfc6962_audit_sides(proof.total_chunks, proof.chunk_index)
    if len(proof.audit_path) != len(expected_sides):
        raise CitationGroundingProofError("Evidence chunk audit_path length violates RFC 6962 tree geometry!")
    actual_sides = tuple(it[0] if isinstance(it, tuple) and len(it) == 2 else "" for it in proof.audit_path)
    if actual_sides != expected_sides:
        raise CitationGroundingProofError("Evidence chunk sibling directions violate RFC 6962 tree geometry!")

    chunk_sha = hashlib.sha256(expected_chunk_text.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(chunk_sha.encode("ascii"), proof.chunk_sha256.encode("ascii")):
        raise CitationGroundingProofError("Evidence chunk text SHA-256 mismatch.")

    cur = _chunk_merkle_leaf_hash(expected_tenant_id, expected_doc_id, expected_chunk_index, chunk_sha)
    for side, sib_hex in proof.audit_path:
        if not _is_hex64(sib_hex):
            raise CitationGroundingProofError("Malformed sibling hash in chunk audit_path.")
        sib = bytes.fromhex(sib_hex)
        if side == "L":
            cur = hashlib.sha256(b"\x01" + sib + cur).digest()
        else:
            cur = hashlib.sha256(b"\x01" + cur + sib).digest()

    if not hmac.compare_digest(cur.hex().encode("ascii"), expected_merkle_root_sha256.encode("ascii")):
        raise CitationGroundingProofError("Recomputed chunk Merkle root diverged from expected document root!")
    return True


@dataclass(frozen=True)
class EvidenceChunkRecord:
    """Immutable Merkle-committed evidence chunk."""

    chunk_index: int
    text: str
    chunk_sha256: str
    inclusion_proof: EvidenceChunkInclusionProof


@dataclass(frozen=True)
class RegisteredEvidenceDocument:
    """Immutable tenant-isolated grounding document committed to `TamperEvidentAuditLog`."""

    tenant_id: str
    doc_id: str
    source_uri: str
    trust_tier: EvidenceTrustTier
    chunks: tuple[EvidenceChunkRecord, ...]
    chunks_merkle_root_sha256: str
    doc_sha256: str
    registered_at_ms: int
    expires_at_ms: int
    audit_seq: int


@dataclass(frozen=True)
class CitationSpanAnchor:
    """Exact character-offset & SHA-256 span citation into a registered evidence chunk."""

    doc_id: str
    chunk_index: int
    start_char: int
    end_char: int
    exact_quote: str
    expected_span_sha256: str

    def __post_init__(self) -> None:
        _validate_id(self.doc_id, "doc_id")
        if not _is_strict_int(self.chunk_index) or self.chunk_index < 0 or self.chunk_index >= MAX_CHUNKS_PER_DOC:
            raise ValueError("chunk_index must be a non-negative integer < MAX_CHUNKS_PER_DOC.")
        if not _is_strict_int(self.start_char) or not _is_strict_int(self.end_char):
            raise TypeError("start_char and end_char must be strict integers.")
        if self.start_char < 0 or self.end_char <= self.start_char or (self.end_char - self.start_char) > MAX_CHUNK_CHARS:
            raise ValueError("Invalid [start_char, end_char) span bounds.")
        _validate_clean_str(self.exact_quote, "exact_quote", max_len=MAX_CHUNK_CHARS, allow_newlines=True)
        if len(self.exact_quote) != (self.end_char - self.start_char):
            raise ValueError("len(exact_quote) must equal (end_char - start_char).")
        if len(self.exact_quote.strip()) < MIN_QUOTE_CHARS:
            raise ValueError(f"exact_quote must contain at least {MIN_QUOTE_CHARS} non-whitespace characters.")
        if not _is_hex64(self.expected_span_sha256):
            raise ValueError("expected_span_sha256 must be 64 lowercase hex chars.")


def build_citation_span_anchor(
    *,
    doc: RegisteredEvidenceDocument,
    chunk_index: int,
    start_char: int,
    end_char: int,
) -> CitationSpanAnchor:
    """Deterministic helper constructing a SHA-256-pinned `CitationSpanAnchor` from a registered chunk."""
    if not isinstance(doc, RegisteredEvidenceDocument):
        raise TypeError("doc must be a RegisteredEvidenceDocument.")
    if not _is_strict_int(chunk_index) or chunk_index < 0 or chunk_index >= len(doc.chunks):
        raise ValueError("chunk_index out of range for document.")
    txt = doc.chunks[chunk_index].text
    if (
        not _is_strict_int(start_char)
        or not _is_strict_int(end_char)
        or start_char < 0
        or end_char > len(txt)
        or start_char >= end_char
    ):
        raise ValueError("Invalid [start_char, end_char) slice for chunk text.")
    quote = txt[start_char:end_char]
    return CitationSpanAnchor(
        doc_id=doc.doc_id,
        chunk_index=chunk_index,
        start_char=start_char,
        end_char=end_char,
        exact_quote=quote,
        expected_span_sha256=hashlib.sha256(quote.encode("utf-8")).hexdigest(),
    )


@dataclass(frozen=True)
class SynthesizedClaimAssertion:
    """A synthesized agent statement requiring cryptographic span grounding and fact/numeric entailment."""

    claim_id: str
    claim_text: str
    stakes_level: ClaimStakesLevel
    citations: tuple[CitationSpanAnchor, ...]
    required_facts: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _validate_id(self.claim_id, "claim_id")
        _validate_clean_str(self.claim_text, "claim_text", max_len=MAX_CLAIM_CHARS, allow_newlines=True)
        if not isinstance(self.stakes_level, ClaimStakesLevel):
            raise TypeError("stakes_level must be a ClaimStakesLevel.")
        if not isinstance(self.citations, Sequence) or isinstance(self.citations, (str, bytes)):
            raise TypeError("citations must be a sequence of CitationSpanAnchor.")
        norm_cits = tuple(self.citations)
        if not norm_cits or len(norm_cits) > MAX_CITATIONS_PER_CLAIM:
            raise ValueError(f"citations must contain 1..{MAX_CITATIONS_PER_CLAIM} CitationSpanAnchor items.")
        for c in norm_cits:
            if not isinstance(c, CitationSpanAnchor):
                raise TypeError("All citations items must be CitationSpanAnchor.")
        object.__setattr__(self, "citations", norm_cits)

        if not isinstance(self.required_facts, Sequence) or isinstance(self.required_facts, (str, bytes)):
            raise TypeError("required_facts must be a sequence of strings.")
        norm_facts = tuple(_validate_clean_str(f, "required_fact", max_len=256) for f in self.required_facts)
        if len(norm_facts) > 32:
            raise ValueError("required_facts cannot exceed 32 items per claim.")
        object.__setattr__(self, "required_facts", norm_facts)


@dataclass(frozen=True)
class VerifiedGroundingReport:
    """Sealed report proving 100% of claims in a synthesis batch are cryptographically grounded."""

    report_id: str
    tenant_id: str
    verified_claim_count: int
    cited_doc_ids: tuple[str, ...]
    claims_digest_sha256: str
    audit_seq: int
    sealed_grounding_proof: str


class CryptographicCitationLineageVerifier:
    """Zero-Hallucination Span-Merkle Citation & Numeric/Fact Entailment Verifier."""

    MAX_CONSUMED_PROOFS = 4_096
    OP_COST_MICROS = 4

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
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
        if not callable(clock):
            raise TypeError("clock must be callable.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._clock = clock

        self._lock = threading.Lock()
        self._last_now_ms: int = 0
        self._docs: OrderedDict[str, OrderedDict[str, RegisteredEvidenceDocument]] = OrderedDict()
        self._revoked_docs_by_tenant: OrderedDict[str, OrderedDict[str, bool]] = OrderedDict()
        self._registered_secrets: set[str] = set()
        self._consumed_proof_seqs: set[int] = set()
        self._evicted_proof_seq_watermark: int = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        """Register a runtime secret so it can never be ingested into corpus chunks or echoed in claims."""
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
            raise KeyLifecycleError("CryptographicCitationLineageVerifier requires an ACTIVE key in CryptoAgileKeyRing.")

    def revoke_evidence_document(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        doc_id: str,
        required_scope: str = "citation:revoke",
    ) -> None:
        """Authenticated tenant-scoped revocation of a poisoned, retracted, or superseded evidence document."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(doc_id, "doc_id")
        _validate_clean_str(required_scope, "required_scope", max_len=64)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=1) as settle:
            with self._lock:
                r_map = self._revoked_docs_by_tenant.get(claims.tenant_id)
                if r_map is None:
                    if len(self._revoked_docs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise CitationProvenanceError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                    r_map = OrderedDict()
                    self._revoked_docs_by_tenant[claims.tenant_id] = r_map
                if doc_id not in r_map and len(r_map) >= MAX_REVOKED_DOCS_PER_TENANT:
                    raise CitationProvenanceError(
                        f"Per-tenant revoked document registry cap ({MAX_REVOKED_DOCS_PER_TENANT}) reached."
                    )
                r_map[doc_id] = True
            self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="EVIDENCE_DOCUMENT_REVOKED",
                details={"doc_id": doc_id},
            )
            settle(1)

    def is_document_revoked(self, tenant_id: str, doc_id: str) -> bool:
        with self._lock:
            return doc_id in self._revoked_docs_by_tenant.get(tenant_id, {})

    def register_evidence_document(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        doc_id: str,
        source_uri: str,
        trust_tier: EvidenceTrustTier,
        chunks: Sequence[str],
        ttl_seconds: int = 3_600,
        required_scope: str = "citation:ingest",
    ) -> RegisteredEvidenceDocument:
        """Authenticate, scan chunks for secrets/worms, build RFC 6962 chunk Merkle tree, and register document."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(doc_id, "doc_id")
        _validate_clean_str(source_uri, "source_uri", max_len=512)
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(trust_tier, EvidenceTrustTier):
            raise TypeError("trust_tier must be an EvidenceTrustTier.")
        if not _is_strict_int(ttl_seconds) or ttl_seconds < 1 or ttl_seconds > 86_400:
            raise ValueError("ttl_seconds must be an integer in [1, 86_400].")
        if not isinstance(chunks, Sequence) or isinstance(chunks, (str, bytes)):
            raise TypeError("chunks must be a non-empty sequence of strings.")
        if not chunks or len(chunks) > MAX_CHUNKS_PER_DOC:
            raise ValueError(f"chunks must contain 1..{MAX_CHUNKS_PER_DOC} items.")

        clean_chunks: list[str] = []
        for idx, ch_txt in enumerate(chunks):
            clean_c = _validate_clean_str(ch_txt, f"chunks[{idx}]", max_len=MAX_CHUNK_CHARS, allow_newlines=True)
            if len(clean_c.strip()) < MIN_QUOTE_CHARS:
                raise ValueError(f"chunks[{idx}] must contain at least {MIN_QUOTE_CHARS} non-whitespace chars.")
            clean_chunks.append(clean_c)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if "|" in claims.tenant_id:
            raise ValueError("Authorized tenant_id cannot contain '|'.")
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                if doc_id in self._revoked_docs_by_tenant.get(claims.tenant_id, {}):
                    raise CitationDocumentRevokedOrExpiredError(
                        f"Cannot re-register revoked doc_id '{doc_id}' for tenant '{claims.tenant_id}'."
                    )

            _scan_text_buckets(
                (clean_chunks, [doc_id, source_uri], [source_uri] + clean_chunks),
                registered_secrets=secrets_snap,
                context_label=f"evidence document '{doc_id}'",
            )

            chunk_shas = [hashlib.sha256(c.encode("utf-8")).hexdigest() for c in clean_chunks]
            leaves = [
                _chunk_merkle_leaf_hash(claims.tenant_id, doc_id, idx, csha)
                for idx, csha in enumerate(chunk_shas)
            ]
            merkle_root = _compute_rfc6962_merkle_root(leaves)
            doc_manifest = {
                "chunk_count": len(clean_chunks),
                "chunks_merkle_root_sha256": merkle_root,
                "doc_id": doc_id,
                "source_uri": source_uri,
                "tenant_id": claims.tenant_id,
                "trust_tier": trust_tier.value,
            }
            doc_sha = hashlib.sha256(
                json.dumps(doc_manifest, separators=(",", ":"), sort_keys=True).encode("utf-8")
            ).hexdigest()

            records: list[EvidenceChunkRecord] = []
            for idx, (c_txt, c_sha) in enumerate(zip(clean_chunks, chunk_shas)):
                inc = EvidenceChunkInclusionProof(
                    tenant_id=claims.tenant_id,
                    doc_id=doc_id,
                    chunk_index=idx,
                    total_chunks=len(clean_chunks),
                    chunk_sha256=c_sha,
                    audit_path=_build_rfc6962_inclusion_path(leaves, idx),
                    expected_merkle_root_sha256=merkle_root,
                )
                records.append(
                    EvidenceChunkRecord(
                        chunk_index=idx,
                        text=c_txt,
                        chunk_sha256=c_sha,
                        inclusion_proof=inc,
                    )
                )

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                if doc_id in self._revoked_docs_by_tenant.get(claims.tenant_id, {}):
                    raise CitationDocumentRevokedOrExpiredError(
                        f"Cannot re-register revoked doc_id '{doc_id}' for tenant '{claims.tenant_id}'."
                    )
                t_map = self._docs.get(claims.tenant_id)
                if t_map is None:
                    if len(self._docs) >= MAX_TRACKED_TENANTS:
                        raise CitationProvenanceError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                    t_map = OrderedDict()
                    self._docs[claims.tenant_id] = t_map
                if doc_id in t_map:
                    raise CitationProvenanceError(
                        f"Evidence doc_id '{doc_id}' already registered for tenant '{claims.tenant_id}' (use distinct immutable doc_id)."
                    )
                if len(t_map) >= MAX_DOCS_PER_TENANT:
                    expired_ids = [did for did, d in t_map.items() if now_ms >= d.expires_at_ms]
                    for did in expired_ids:
                        t_map.pop(did, None)
                    if len(t_map) >= MAX_DOCS_PER_TENANT:
                        raise CitationProvenanceError(f"Per-tenant corpus limit ({MAX_DOCS_PER_TENANT}) reached.")

                expires_ms = now_ms + (ttl_seconds * 1000)
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="EVIDENCE_DOCUMENT_REGISTERED",
                    details={
                        "chunk_count": len(records),
                        "chunks_merkle_root_sha256": merkle_root,
                        "doc_id": doc_id,
                        "doc_sha256": doc_sha,
                        "expires_at_ms": expires_ms,
                        "source_uri": source_uri,
                        "trust_tier": trust_tier.value,
                    },
                )
                reg_doc = RegisteredEvidenceDocument(
                    tenant_id=claims.tenant_id,
                    doc_id=doc_id,
                    source_uri=source_uri,
                    trust_tier=trust_tier,
                    chunks=tuple(records),
                    chunks_merkle_root_sha256=merkle_root,
                    doc_sha256=doc_sha,
                    registered_at_ms=now_ms,
                    expires_at_ms=expires_ms,
                    audit_seq=entry.seq,
                )
                t_map[doc_id] = reg_doc

            settle(self.OP_COST_MICROS)
            return reg_doc

    def verify_synthesized_claims(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        report_id: str,
        claims_batch: Sequence[SynthesizedClaimAssertion],
        required_scope: str = "citation:verify",
    ) -> VerifiedGroundingReport:
        """Verify span integrity, trust floors, and zero-hallucination fact/numeric entailment across all claims."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(report_id, "report_id")
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(claims_batch, Sequence) or isinstance(claims_batch, (str, bytes)):
            raise TypeError("claims_batch must be a non-empty sequence of SynthesizedClaimAssertion.")
        if not claims_batch or len(claims_batch) > MAX_CLAIMS_PER_REPORT:
            raise ValueError(f"claims_batch must contain 1..{MAX_CLAIMS_PER_REPORT} claims.")

        seen_claim_ids: set[str] = set()
        typed_claims: list[SynthesizedClaimAssertion] = []
        for cl in claims_batch:
            if not isinstance(cl, SynthesizedClaimAssertion):
                raise TypeError("All claims_batch items must be SynthesizedClaimAssertion.")
            if cl.claim_id in seen_claim_ids:
                raise ValueError(f"Duplicate claim_id '{cl.claim_id}' in claims_batch.")
            seen_claim_ids.add(cl.claim_id)
            typed_claims.append(cl)

        self._ensure_active_key()
        caller = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(caller.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{caller.tenant_id}'.")

        with self._shield.guard_call(caller.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                secrets_snap = tuple(self._registered_secrets)
                t_docs = dict(self._docs.get(caller.tenant_id, {}))
                t_revoked = set(self._revoked_docs_by_tenant.get(caller.tenant_id, {}).keys())

            claim_strings: list[str] = []
            fact_strings: list[str] = []
            for cl in typed_claims:
                claim_strings.append(cl.claim_text)
                fact_strings.extend(cl.required_facts)
            _scan_text_buckets(
                (claim_strings, fact_strings, claim_strings + fact_strings),
                registered_secrets=secrets_snap,
                context_label=f"synthesized grounding report '{report_id}'",
            )

            cited_docs_used: set[str] = set()
            cited_quotes_for_secret_rescan: list[str] = []
            canonical_claims_records: list[dict[str, object]] = []

            for cl in typed_claims:
                min_rank = cl.stakes_level.min_trust_rank
                verified_quotes: list[str] = []
                cit_digests: list[str] = []

                for cit in cl.citations:
                    if cit.doc_id in t_revoked:
                        self._containment.record_tenant_anomaly(
                            tenant_id=caller.tenant_id,
                            reason=f"RevokedCitationAttempt:{cit.doc_id}",
                        )
                        raise CitationDocumentRevokedOrExpiredError(
                            f"Claim '{cl.claim_id}' cites revoked document '{cit.doc_id}'!"
                        )
                    doc = t_docs.get(cit.doc_id)
                    if doc is None:
                        self._containment.record_tenant_anomaly(
                            tenant_id=caller.tenant_id,
                            reason=f"FabricatedDocCitation:{cit.doc_id}",
                        )
                        raise CitationHallucinationDetectedError(
                            f"Claim '{cl.claim_id}' cites unknown or cross-tenant document '{cit.doc_id}'!"
                        )
                    if now_ms >= doc.expires_at_ms:
                        raise CitationDocumentRevokedOrExpiredError(
                            f"Claim '{cl.claim_id}' cites expired document '{cit.doc_id}'!"
                        )
                    if doc.trust_tier.rank < min_rank:
                        self._containment.record_tenant_anomaly(
                            tenant_id=caller.tenant_id,
                            reason=f"CitationTrustFloorViolation:{cl.claim_id}:{doc.trust_tier.value}",
                        )
                        raise CitationTrustFloorError(
                            f"Claim '{cl.claim_id}' ({cl.stakes_level.value}) requires evidence rank >= {min_rank}, "
                            f"but cited '{cit.doc_id}' has tier {doc.trust_tier.value} (rank={doc.trust_tier.rank})!"
                        )
                    if cit.chunk_index >= len(doc.chunks):
                        self._containment.record_tenant_anomaly(
                            tenant_id=caller.tenant_id,
                            reason=f"OutOfBoundsChunkCitation:{cit.doc_id}:{cit.chunk_index}",
                        )
                        raise CitationHallucinationDetectedError(
                            f"Claim '{cl.claim_id}' cites nonexistent chunk_index={cit.chunk_index} on '{cit.doc_id}'!"
                        )

                    chunk_rec = doc.chunks[cit.chunk_index]
                    verify_evidence_chunk_inclusion_proof(
                        chunk_rec.inclusion_proof,
                        expected_tenant_id=caller.tenant_id,
                        expected_doc_id=doc.doc_id,
                        expected_chunk_index=cit.chunk_index,
                        expected_chunk_text=chunk_rec.text,
                        expected_merkle_root_sha256=doc.chunks_merkle_root_sha256,
                    )

                    if cit.end_char > len(chunk_rec.text):
                        self._containment.record_tenant_anomaly(
                            tenant_id=caller.tenant_id,
                            reason=f"OutOfBoundsSpanSlice:{cit.doc_id}",
                        )
                        raise CitationHallucinationDetectedError(
                            f"Claim '{cl.claim_id}' span [{cit.start_char}:{cit.end_char}] exceeds chunk length!"
                        )

                    actual_slice = chunk_rec.text[cit.start_char : cit.end_char]
                    actual_sha = hashlib.sha256(actual_slice.encode("utf-8")).hexdigest()
                    if (
                        actual_slice != cit.exact_quote
                        or not hmac.compare_digest(
                            actual_sha.encode("ascii"),
                            cit.expected_span_sha256.encode("ascii"),
                        )
                    ):
                        self._containment.record_tenant_anomaly(
                            tenant_id=caller.tenant_id,
                            reason=f"TamperedQuoteSplice:{cl.claim_id}:{cit.doc_id}",
                        )
                        raise CitationHallucinationDetectedError(
                            f"Claim '{cl.claim_id}' altered or misquoted span [{cit.start_char}:{cit.end_char}] in '{cit.doc_id}'!"
                        )

                    cited_docs_used.add(doc.doc_id)
                    verified_quotes.append(actual_slice)
                    cited_quotes_for_secret_rescan.append(actual_slice)
                    cit_digests.append(f"{doc.doc_id}:{cit.chunk_index}:{cit.start_char}:{cit.end_char}:{actual_sha}")

                _scan_text_buckets(
                    (verified_quotes,),
                    registered_secrets=secrets_snap,
                    context_label=f"cited spans for claim '{cl.claim_id}'",
                )

                # Zero-Hallucination Check A: Token-boundary & negation-aware `required_facts` entailment!
                norm_quotes = [_WS_RE.sub(" ", q).strip() for q in verified_quotes]
                norm_claim = _WS_RE.sub(" ", cl.claim_text).strip()
                for req_fact in cl.required_facts:
                    norm_fact = _WS_RE.sub(" ", req_fact).strip()
                    quote_polarities: set[bool] = set()
                    for nq in norm_quotes:
                        for pos in _fact_matches_with_boundaries(norm_fact, nq):
                            quote_polarities.add(_is_negated_at(nq, pos))
                    if not quote_polarities:
                        self._containment.record_tenant_anomaly(
                            tenant_id=caller.tenant_id,
                            reason=f"UngroundedFactHallucination:{cl.claim_id}",
                        )
                        raise CitationHallucinationDetectedError(
                            f"Claim '{cl.claim_id}' asserts required fact {req_fact!r} absent on token boundaries in cited spans!"
                        )
                    claim_positions = _fact_matches_with_boundaries(norm_fact, norm_claim)
                    for cpos in claim_positions:
                        c_neg = _is_negated_at(norm_claim, cpos)
                        if c_neg not in quote_polarities:
                            self._containment.record_tenant_anomaly(
                                tenant_id=caller.tenant_id,
                                reason=f"PolarityInversionHallucination:{cl.claim_id}",
                            )
                            raise CitationHallucinationDetectedError(
                                f"Claim '{cl.claim_id}' inverted negation polarity on fact {req_fact!r} relative to cited spans!"
                            )

                # Zero-Hallucination Check B: Complete signed/decimal/scientific/magnitude numeric entailment!
                claim_numbers = _extract_normalized_numbers(cl.claim_text)
                if claim_numbers:
                    cited_numbers: set[str] = set()
                    for q in verified_quotes:
                        cited_numbers.update(_extract_normalized_numbers(q))
                    ungrounded_nums = sorted(claim_numbers - cited_numbers)
                    if ungrounded_nums:
                        self._containment.record_tenant_anomaly(
                            tenant_id=caller.tenant_id,
                            reason=f"NumericHallucination:{cl.claim_id}:{ungrounded_nums[0]}",
                        )
                        raise CitationHallucinationDetectedError(
                            f"Claim '{cl.claim_id}' hallucinated numeric literal(s) {ungrounded_nums} not present in cited spans!"
                        )

                canonical_claims_records.append(
                    {
                        "citations": cit_digests,
                        "claim_id": cl.claim_id,
                        "claim_sha256": hashlib.sha256(cl.claim_text.encode("utf-8")).hexdigest(),
                        "required_facts": list(cl.required_facts),
                        "stakes_level": cl.stakes_level.value,
                    }
                )

            _scan_text_buckets(
                (cited_quotes_for_secret_rescan,),
                registered_secrets=secrets_snap,
                context_label=f"combined cited spans in '{report_id}'",
            )

            sorted_docs = tuple(sorted(cited_docs_used))
            claims_digest = hashlib.sha256(
                json.dumps(canonical_claims_records, separators=(",", ":"), sort_keys=True).encode("utf-8")
            ).hexdigest()

            entry = self._audit.append(
                tenant_id=caller.tenant_id,
                actor=caller.subject,
                action="CITATION_GROUNDING_VERIFIED",
                details={
                    "cited_doc_ids": list(sorted_docs),
                    "claims_digest_sha256": claims_digest,
                    "report_id": report_id,
                    "verified_claim_count": len(typed_claims),
                },
            )
            proof_doc = {
                "actor_subject": caller.subject,
                "audit_entry_hash": entry.entry_hash,
                "audit_seq": entry.seq,
                "cited_doc_ids": list(sorted_docs),
                "claims_digest_sha256": claims_digest,
                "report_id": report_id,
                "tenant_id": caller.tenant_id,
                "verified_claim_count": len(typed_claims),
            }
            sealed = self._keyring.seal(
                payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
                purpose=CITATION_GROUNDING_PROOF_PURPOSE,
            )
            settle(self.OP_COST_MICROS)
            return VerifiedGroundingReport(
                report_id=report_id,
                tenant_id=caller.tenant_id,
                verified_claim_count=len(typed_claims),
                cited_doc_ids=sorted_docs,
                claims_digest_sha256=claims_digest,
                audit_seq=entry.seq,
                sealed_grounding_proof=sealed,
            )

    def verify_grounding_proof(
        self,
        *,
        sealed_grounding_proof: str,
        expected_tenant_id: str,
        expected_report_id: str,
        expected_claims_digest_sha256: str | None = None,
        reject_revoked_docs: bool = True,
        reject_expired_docs: bool = True,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify `provenance:citation-grounding-v1` proof against kill-switch, ledger, doc revocation/TTL, and replay."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(expected_report_id, "expected_report_id")
        if expected_claims_digest_sha256 is not None and not _is_hex64(expected_claims_digest_sha256):
            raise ValueError("expected_claims_digest_sha256 must be 64 lowercase hex chars or None.")
        if (
            not isinstance(reject_revoked_docs, bool)
            or not isinstance(reject_expired_docs, bool)
            or not isinstance(consume_once, bool)
        ):
            raise TypeError("reject_revoked_docs, reject_expired_docs, and consume_once must be bools.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise CitationGroundingProofError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")
        if not isinstance(sealed_grounding_proof, str) or not sealed_grounding_proof or len(sealed_grounding_proof) > 32_768:
            raise CitationGroundingProofError("Invalid sealed_grounding_proof envelope.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_grounding_proof,
                expected_purpose=CITATION_GROUNDING_PROOF_PURPOSE,
            )
            raw_text = raw_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_text, 16)
            doc = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CitationGroundingProofError(f"Grounding proof authentication failed: {exc}") from exc

        if not isinstance(doc, dict):
            raise CitationGroundingProofError("Grounding proof payload must be a JSON object.")

        seq = doc.get("audit_seq")
        ent_hash = doc.get("audit_entry_hash")
        t_id = doc.get("tenant_id")
        actor_sub = doc.get("actor_subject")
        rep_id = doc.get("report_id")
        c_digest = doc.get("claims_digest_sha256")
        claim_cnt = doc.get("verified_claim_count")
        cited_docs = doc.get("cited_doc_ids")

        if (
            not _is_strict_int(seq)
            or seq <= 0
            or not _is_hex64(ent_hash)
            or not isinstance(t_id, str)
            or not hmac.compare_digest(t_id.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            or not isinstance(actor_sub, str)
            or not actor_sub
            or rep_id != expected_report_id
            or not _is_hex64(c_digest)
            or not _is_strict_int(claim_cnt)
            or claim_cnt < 1
            or not isinstance(cited_docs, list)
            or not cited_docs
            or not all(isinstance(d, str) and bool(_ID_RE.match(d)) for d in cited_docs)
        ):
            raise CitationGroundingProofError("Grounding proof metadata mismatch.")

        if expected_claims_digest_sha256 is not None and not hmac.compare_digest(
            c_digest.encode("ascii"),
            expected_claims_digest_sha256.encode("ascii"),
        ):
            raise CitationGroundingProofError("Grounding proof claims_digest_sha256 mismatch.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise CitationGroundingProofError(f"Audit ledger integrity check failed: {exc}") from exc

        if seq > len(entries):
            raise CitationGroundingProofError("Grounding proof references nonexistent audit_seq.")
        ledger_entry = entries[seq - 1]
        if (
            ledger_entry.action != "CITATION_GROUNDING_VERIFIED"
            or not hmac.compare_digest(ledger_entry.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            or not hmac.compare_digest(ledger_entry.actor.encode("utf-8"), actor_sub.encode("utf-8"))
            or not hmac.compare_digest(ledger_entry.entry_hash.encode("ascii"), ent_hash.encode("ascii"))
        ):
            raise CitationGroundingProofError("Grounding proof failed live ledger lineage verification!")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ldet = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise CitationGroundingProofError("Corrupted details_json in ledger entry.") from exc
        if (
            not isinstance(ldet, dict)
            or ldet.get("report_id") != expected_report_id
            or ldet.get("claims_digest_sha256") != c_digest
            or ldet.get("verified_claim_count") != claim_cnt
            or ldet.get("cited_doc_ids") != cited_docs
        ):
            raise CitationGroundingProofError("Grounding proof details diverged from live audit ledger!")

        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if reject_revoked_docs:
                rev_map = self._revoked_docs_by_tenant.get(expected_tenant_id, {})
                for d_id in cited_docs:
                    if d_id in rev_map:
                        raise CitationDocumentRevokedOrExpiredError(
                            f"Grounding proof invalidated: cited document '{d_id}' was revoked!"
                        )
            if reject_expired_docs:
                t_docs = self._docs.get(expected_tenant_id, {})
                for d_id in cited_docs:
                    d_obj = t_docs.get(d_id)
                    if d_obj is not None and now_ms >= d_obj.expires_at_ms:
                        raise CitationDocumentRevokedOrExpiredError(
                            f"Grounding proof invalidated: cited document '{d_id}' has expired!"
                        )
            if seq <= self._evicted_proof_seq_watermark or seq in self._consumed_proof_seqs:
                raise CitationGroundingProofError(f"Grounding proof seq={seq} has already been consumed!")
            if consume_once:
                if len(self._consumed_proof_seqs) >= self.MAX_CONSUMED_PROOFS:
                    min_seq = min(self._consumed_proof_seqs)
                    self._consumed_proof_seqs.remove(min_seq)
                    if min_seq > self._evicted_proof_seq_watermark:
                        self._evicted_proof_seq_watermark = min_seq
                self._consumed_proof_seqs.add(seq)

        return MappingProxyType(doc)
