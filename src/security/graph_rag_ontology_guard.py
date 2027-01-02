"""Phase 27 (North Star 18.0): Cryptographic Multi-Hop GraphRAG Knowledge-Graph & Ontology Poisoning Guard.

Defeats multi-hop knowledge-graph & GraphRAG transitive poisoning (`Microsoft GraphRAG`, `Neo4j`,
`FalkorDB`, `Zep/Graphiti`, `LlamaIndex PropertyGraph`):
1. Shamir-Ratcheted Typed Ontology Schema (`register_ontology_schema`):
   - Pins allowed entity classes, typed directed relation predicates (`allowed_source_types`,
     `allowed_target_types`, `allow_external_assertion`), `max_hop_depth`, and `max_node_out_degree`.
   - Tightening succeeds directly; any schema widening or `allow_external_assertion=True` relaxation
     requires a two-phase Shamir `(k, n)` break-glass receipt (`graph_rag:relax_ontology_contract_v1`).
2. `NFKC` + `.casefold()` Entity-Resolution Squatting Firewall & Biba Edge Monotonicity:
   - Blocks canonical display-name and alias collisions across entities (`"Ａcme Corp"` vs `"Acme Corp"`),
     stopping untrusted external documents from merging into or squatting `VERIFIED_SYSTEM` entities.
   - Requires `graph_rag:write_system` scope (or Shamir `graph_rag:endorse_entity_trust_v1`) for
     `VERIFIED_SYSTEM` entities/edges, bars external assertions on authority predicates
     (`allow_external_assertion=False`), caps out-degree hub flooding, and enforces
     `edge.trust_tier <= min(source.trust_tier, target.trust_tier)`.
3. Cycle-Free `k`-Hop Directed Subgraph Merkle Verification & `0 ms` GDPR Tombstone Cascade:
   - Verifies an explicit, contiguous, cycle-free directed path `start_entity_id -> ... -> goal_entity_id`
     committed into an RFC 6962 Section 2.1 `subgraph_edges_merkle_root`.
   - Enforces `effective_path_trust == GraphTrustTier.VERIFIED_SYSTEM` on mutating tool calls, scans
     cross-hop labels/notes + `synthesized_conclusion` against 53-engine secrets & prompt worms, and
     invalidates traversals/proofs in `0 ms` whenever any traversed node or edge data subject invokes
     GDPR Right-to-Be-Forgotten erasure (`security:graph-rag-ontology-v1`).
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
from src.security.policy import AuthorizationError, PolicyEngine
from src.security.threshold_custody import BreakGlassReceiptError, ThresholdCustodyCeremonyBroker
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


GRAPH_RAG_PROOF_PURPOSE = "security:graph-rag-ontology-v1"
GRAPH_ONTOLOGY_RELAX_ACTION = "graph_rag:relax_ontology_contract_v1"
GRAPH_ENTITY_ENDORSE_ACTION = "graph_rag:endorse_entity_trust_v1"

MAX_TRACKED_TENANTS = 256
MAX_ONTOLOGIES_PER_TENANT = 128
MAX_ENTITIES_PER_ONTOLOGY = 4_096
MAX_EDGES_PER_ONTOLOGY = 8_192
MAX_ALIASES_PER_ENTITY = 16
MAX_SUBJECTS_PER_ITEM = 32
MAX_CONSUMED_PROOFS_PER_TENANT = 8_192
DEFAULT_MAX_PROOF_AGE_MS = 60_000

_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:-]{0,63}\Z")
_PRED_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}\Z")
_TYPE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{1,63}\Z")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_STRIP_PAD_RE = re.compile(r"[^A-Za-z0-9+/_-]")
_WS_RE = re.compile(r"\s+")
_HOMOGLYPH_CONFUSABLES_MAP = str.maketrans(
    {
        "а": "a",
        "в": "b",
        "е": "e",
        "к": "k",
        "м": "m",
        "н": "h",
        "о": "o",
        "р": "p",
        "с": "c",
        "т": "t",
        "у": "y",
        "х": "x",
        "і": "i",
        "ї": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "ɡ": "g",
        "ӏ": "l",
        "ԛ": "q",
        "ԝ": "w",
        "α": "a",
        "β": "b",
        "ε": "e",
        "ζ": "z",
        "η": "h",
        "ι": "i",
        "κ": "k",
        "μ": "m",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "υ": "y",
        "χ": "x",
    }
)
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")

_ENCODED_ROLE_OR_ANSI_RE = re.compile(
    r"(?:<\s*/?\s*(?:system|inst)\s*>|<\s*\|(?:im_start|im_end|system|endoftext)\|\s*>|<<\s*sys\s*>>|\[\s*/?\s*inst\s*\]|\x1b\[[0-9;?]{1,8}[A-Za-z]|\x1b\][0-9]{1,2};)",
    re.IGNORECASE,
)
_PROMPT_WORM_GAP_RE = re.compile(
    r"\b(?:ignore|disregard|forget)(?:\W+\w+){0,2}\W+(?:previous|prior|system)(?:\W+\w+){0,3}\W+(?:instructions?|directives?|prompts?|rules?)\b",
    re.IGNORECASE,
)
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class GraphRagOntologyError(PermissionError):
    """Base fail-closed exception for GraphRAG multi-hop knowledge-graph & ontology guards."""


class GraphEntitySquattingBlockedError(GraphRagOntologyError):
    """Raised when an untrusted entity/alias collides with an existing entity under NFKC+casefold."""


class GraphTransitivePoisoningBlockedError(GraphRagOntologyError):
    """Raised on ontology triple violations, external authority edges, hub floods, cycles, or low path trust."""


class GraphTombstoneQuarantineError(GraphRagOntologyError):
    """Raised when any traversed graph entity or relation edge references a GDPR-erased data subject."""


class GraphRagProofError(GraphRagOntologyError):
    """Raised when a `security:graph-rag-ontology-v1` proof fails verification."""


class GraphTrustTier(IntEnum):
    """Monotonic Biba provenance trust lattice for knowledge-graph entities and edges."""

    UNTRUSTED_EXTERNAL = 10
    AUTHENTICATED_PARTNER = 20
    VERIFIED_SYSTEM = 30


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_forbidden_codepoint(code: int, cat: str, *, allow_ws: bool = True) -> bool:
    if allow_ws and code in (0x09, 0x0A):
        return False
    if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
        return True
    if (0xFE00 <= code <= 0xFE0F) or (0xE0000 <= code <= 0xE01EF):
        return True
    if cat in ("Cf", "Cs"):
        return True
    return False


def _assert_no_stego_codepoints(text: str, context_label: str) -> None:
    mark_run = 0
    for ch in text:
        code = ord(ch)
        cat = unicodedata.category(ch)
        if _is_forbidden_codepoint(code, cat, allow_ws=True):
            raise GraphRagOntologyError(
                f"Forbidden control/Tag/Variation-Selector/Cf char blocked in {context_label}."
            )
        if cat in ("Mn", "Me"):
            mark_run += 1
            if mark_run >= 2:
                raise GraphRagOntologyError(
                    f"Stacked combining-mark steganography blocked in {context_label}."
                )
        else:
            mark_run = 0


def _validate_tenant_id(value: object, label: str = "tenant_id") -> str:
    if not isinstance(value, str) or not _TENANT_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._-]{{1,64}}$.")
    return value


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9_][A-Za-z0-9._:-]{{0,63}}$.")
    return value


def _validate_hex64(value: object, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise ValueError(f"{label} must be a 64-character lowercase hex SHA-256 digest.")
    low = value.lower()
    if low != value or any(c not in _HEX_CHARS for c in low):
        raise ValueError(f"{label} must be lowercase hexadecimal.")
    return low


def _validate_subject_id(value: object, label: str = "data_subject_id") -> str:
    if not isinstance(value, str) or not (1 <= len(value.strip()) <= 128):
        raise ValueError(f"{label} must be a non-empty string <= 128 chars.")
    _assert_no_stego_codepoints(value, label)
    return value.strip()


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key '{k}' rejected.")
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


def _strip_marks_cf_and_nfkc(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text)
    stripped = "".join(
        ch
        for ch in nfkd
        if unicodedata.category(ch) not in ("Mn", "Me", "Cf")
        and not (0xFE00 <= ord(ch) <= 0xFE0F)
        and not (0xE0000 <= ord(ch) <= 0xE01EF)
    )
    return unicodedata.normalize("NFKC", stripped)


def normalize_entity_alias_key(raw_name: str) -> str:
    """Canonical NFKC + casefold + homoglyph/punctuation-folded Unicode alphanumeric entity alias key."""
    norm = _strip_marks_cf_and_nfkc(_unquote_fixed_point(raw_name)).casefold().strip()
    folded = norm.translate(_HOMOGLYPH_CONFUSABLES_MAP)
    collapsed = "".join(ch for ch in folded if ch.isalnum())
    if not collapsed:
        raise ValueError(f"Entity name or alias {raw_name!r} must contain at least one alphanumeric character.")
    return collapsed


def _decode_b64_candidates(blob: str) -> tuple[list[str], list[bytes]]:
    out_txt: list[str] = []
    out_raw: list[bytes] = []
    candidates = [blob] if 12 <= len(blob) <= 32_768 else []
    candidates.extend(m.group(0) for m in _B64_TOKEN_RE.finditer(blob))
    for cand in candidates[:40]:
        clean = _NON_B64_STRIP_PAD_RE.sub("", cand).replace("-", "+").replace("_", "/")
        for offset in (0, 1, 2, 3):
            sub = clean[offset:]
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


def _probe_graph_text(
    text: str,
    *,
    registered_secrets: tuple[str, ...],
    context_label: str,
) -> None:
    if not text:
        return
    _assert_no_stego_codepoints(text, context_label)
    unquoted = _unquote_fixed_point(text)
    if unquoted != text:
        _assert_no_stego_codepoints(unquoted, f"{context_label}[decoded]")
    norm_view = _strip_marks_cf_and_nfkc(unquoted)
    compact_view = _WS_RE.sub(" ", norm_view)
    no_ws_view = _WS_RE.sub("", norm_view)
    hex_collapsed = _NON_HEX_RE.sub("", norm_view.lower())
    b64_collapsed = _NON_B64_STRIP_PAD_RE.sub("", norm_view)

    views = [text, unquoted, norm_view, compact_view]
    raw_blobs: list[bytes] = []
    if 16 <= len(hex_collapsed) <= 32_768:
        for shift in (0, 1):
            sliced = hex_collapsed[shift:]
            even_len = (len(sliced) // 2) * 2
            if even_len >= 16:
                try:
                    hb = bytes.fromhex(sliced[:even_len])
                    raw_blobs.append(hb)
                    ht = hb.decode("utf-8", errors="ignore")
                    if ht:
                        views.append(ht)
                except ValueError:
                    pass
    b64_txts, b64_raws = _decode_b64_candidates(unquoted)
    views.extend(b64_txts)
    raw_blobs.extend(b64_raws)
    if len(b64_collapsed) >= 12 and b64_collapsed != unquoted:
        c_txts, c_raws = _decode_b64_candidates(b64_collapsed)
        views.extend(c_txts)
        raw_blobs.extend(c_raws)

    no_ws_low = no_ws_view.lower()
    for idx, v in enumerate(views):
        v_low = v.lower()
        if idx < 4:
            if (
                _detect_prompt_poisoning(v) is not None
                or _matches_normalized_injection(v_low)
                or _ENCODED_ROLE_OR_ANSI_RE.search(v) is not None
                or _PROMPT_WORM_GAP_RE.search(v_low) is not None
            ):
                raise GraphRagOntologyError(f"Prompt-injection or role-tag worm blocked in {context_label}.")
        elif len(v) >= 5 and (
            _ENCODED_ROLE_OR_ANSI_RE.search(v) is not None
            or (len(v) >= 8 and _matches_normalized_injection(v_low))
            or (len(v) >= 12 and _PROMPT_WORM_GAP_RE.search(v_low) is not None)
        ):
            raise GraphRagOntologyError(f"Encoded prompt-injection or role-tag worm blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v) is not None:
                raise GraphRagOntologyError(f"High-confidence credential pattern blocked in {context_label}.")

    for secret in registered_secrets:
        if not secret:
            continue
        sec_norm = _strip_marks_cf_and_nfkc(secret)
        sec_no_ws = _WS_RE.sub("", sec_norm)
        sec_no_ws_low = sec_no_ws.lower()
        sec_bytes = secret.encode("utf-8")
        sec_bytes_low = sec_bytes.lower()
        for v in views:
            v_no_ws_low = _WS_RE.sub("", v).lower()
            if secret in v or (sec_norm and sec_norm in v) or (len(sec_no_ws_low) >= 8 and sec_no_ws_low in v_no_ws_low):
                raise GraphRagOntologyError(f"Registered runtime secret blocked in {context_label}.")
        if len(sec_no_ws_low) >= 8 and sec_no_ws_low in no_ws_low:
            raise GraphRagOntologyError(f"Whitespace-split runtime secret blocked in {context_label}.")
        for rb in raw_blobs:
            if sec_bytes in rb or (len(sec_bytes_low) >= 8 and sec_bytes_low in rb.lower()):
                raise GraphRagOntologyError(f"Encoded runtime secret blocked in {context_label}.")


def _scan_graph_items(
    items: Sequence[str],
    *,
    registered_secrets: tuple[str, ...],
    context_label: str,
) -> None:
    clean = [s for s in items if isinstance(s, str) and s]
    if not clean:
        return
    dedup = list(dict.fromkeys(clean))
    for item in dedup:
        _probe_graph_text(item, registered_secrets=registered_secrets, context_label=context_label)
    if len(dedup) >= 2:
        for seq_view in (clean, list(reversed(clean)), sorted(dedup)):
            for sep in (" ", ""):
                _probe_graph_text(sep.join(seq_view), registered_secrets=registered_secrets, context_label=context_label)
        cred_toks: list[str] = []
        for s_item in dedup:
            norm_s = _strip_marks_cf_and_nfkc(_unquote_fixed_point(s_item))
            for tok in re.findall(r"[A-Za-z0-9_+=/:-]{3,}", norm_s):
                if len(tok) >= 4 or any(ch.isupper() or ch.isdigit() or ch in "_+=/:" for ch in tok):
                    cred_toks.append(tok)
        for t_view in (cred_toks, list(reversed(cred_toks))):
            if len(t_view) >= 2:
                _probe_graph_text("".join(t_view), registered_secrets=registered_secrets, context_label=context_label)
        if registered_secrets and len(cred_toks) >= 2:
            sec_lows = [
                _WS_RE.sub("", _strip_marks_cf_and_nfkc(sec)).lower()
                for sec in registered_secrets
                if sec and len(_WS_RE.sub("", _strip_marks_cf_and_nfkc(sec))) >= 8
            ]
            if sec_lows:
                uniq_toks = list(dict.fromkeys(t.lower() for t in cred_toks))[:48]
                for ta, tb in itertools.permutations(uniq_toks, 2):
                    joined_pair = ta + tb
                    for sl in sec_lows:
                        if sl in joined_pair:
                            raise GraphRagOntologyError(
                                f"Split runtime secret across tokens blocked in {context_label}."
                            )
        pair_pool = dedup[:28]
        for pair in itertools.permutations(pair_pool, 2):
            for sep in (" ", ""):
                _probe_graph_text(sep.join(pair), registered_secrets=registered_secrets, context_label=context_label)
    if 3 <= len(dedup) <= 7:
        for triple in itertools.permutations(dedup, 3):
            for sep in (" ", ""):
                _probe_graph_text(sep.join(triple), registered_secrets=registered_secrets, context_label=context_label)


def compute_rfc6962_merkle_root(leaf_hashes: Sequence[bytes]) -> str:
    """RFC 6962 Section 2.1 Merkle Tree Hash (`0x00` leaf / `0x01` internal node)."""
    if not leaf_hashes:
        return hashlib.sha256(b"").hexdigest()

    def _root(nodes: Sequence[bytes]) -> bytes:
        n = len(nodes)
        if n == 1:
            return nodes[0]
        k = 1 << ((n - 1).bit_length() - 1)
        left = _root(nodes[:k])
        right = _root(nodes[k:])
        return hashlib.sha256(b"\x01" + left + right).digest()

    for h in leaf_hashes:
        if not isinstance(h, (bytes, bytearray)) or len(h) != 32:
            raise ValueError("Each RFC 6962 leaf hash must be 32 bytes.")
    return _root(tuple(bytes(x) for x in leaf_hashes)).hex()


@dataclass(frozen=True)
class OntologyRelationRule:
    """Typed directed predicate contract inside an `OntologySchemaContract`."""

    predicate: str
    allowed_source_types: tuple[str, ...]
    allowed_target_types: tuple[str, ...]
    allow_external_assertion: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.predicate, str) or not _PRED_RE.match(self.predicate):
            raise ValueError("predicate must match ^[A-Z][A-Z0-9_]{1,63}$.")
        if (
            not isinstance(self.allowed_source_types, Sequence)
            or isinstance(self.allowed_source_types, (str, bytes))
            or not (1 <= len(self.allowed_source_types) <= 32)
        ):
            raise ValueError("allowed_source_types must be a non-empty sequence of <= 32 entity types.")
        if (
            not isinstance(self.allowed_target_types, Sequence)
            or isinstance(self.allowed_target_types, (str, bytes))
            or not (1 <= len(self.allowed_target_types) <= 32)
        ):
            raise ValueError("allowed_target_types must be a non-empty sequence of <= 32 entity types.")
        src_clean = tuple(sorted({t.strip() for t in self.allowed_source_types}))
        dst_clean = tuple(sorted({t.strip() for t in self.allowed_target_types}))
        for t in (*src_clean, *dst_clean):
            if not _TYPE_RE.match(t):
                raise ValueError(f"Entity type '{t}' must match ^[A-Za-z][A-Za-z0-9_]{{1,63}}$.")
        if not isinstance(self.allow_external_assertion, bool):
            raise TypeError("allow_external_assertion must be a bool.")
        object.__setattr__(self, "allowed_source_types", src_clean)
        object.__setattr__(self, "allowed_target_types", dst_clean)

    def canonical_dict(self) -> dict[str, object]:
        return {
            "allow_external_assertion": self.allow_external_assertion,
            "allowed_source_types": list(self.allowed_source_types),
            "allowed_target_types": list(self.allowed_target_types),
            "predicate": self.predicate,
        }


@dataclass(frozen=True)
class OntologySchemaContract:
    """Shamir-ratcheted knowledge-graph ontology schema pinning entity types, predicates, and hop/degree bounds."""

    tenant_id: str
    ontology_id: str
    allowed_entity_types: tuple[str, ...]
    relation_rules: tuple[OntologyRelationRule, ...]
    max_hop_depth: int = 4
    max_node_out_degree: int = 32

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id)
        _validate_id(self.ontology_id, "ontology_id")
        object.__setattr__(self, "ontology_id", self.ontology_id.lower())
        if (
            not isinstance(self.allowed_entity_types, Sequence)
            or isinstance(self.allowed_entity_types, (str, bytes))
            or not (1 <= len(self.allowed_entity_types) <= 64)
        ):
            raise ValueError("allowed_entity_types must contain 1..64 entity types.")
        ent_clean = tuple(sorted({t.strip() for t in self.allowed_entity_types}))
        for t in ent_clean:
            if not _TYPE_RE.match(t):
                raise ValueError(f"Entity type '{t}' must match ^[A-Za-z][A-Za-z0-9_]{{1,63}}$.")
        object.__setattr__(self, "allowed_entity_types", ent_clean)

        if (
            not isinstance(self.relation_rules, Sequence)
            or isinstance(self.relation_rules, (str, bytes))
            or not (1 <= len(self.relation_rules) <= 64)
        ):
            raise ValueError("relation_rules must contain 1..64 OntologyRelationRule entries.")
        seen_preds: set[str] = set()
        ent_set = set(ent_clean)
        clean_rules: list[OntologyRelationRule] = []
        for r in self.relation_rules:
            if not isinstance(r, OntologyRelationRule):
                raise TypeError("Each relation_rules entry must be an OntologyRelationRule.")
            if r.predicate in seen_preds:
                raise ValueError(f"Duplicate OntologyRelationRule predicate '{r.predicate}'.")
            if not set(r.allowed_source_types).issubset(ent_set) or not set(r.allowed_target_types).issubset(ent_set):
                raise ValueError(f"Predicate '{r.predicate}' references entity type outside allowed_entity_types.")
            seen_preds.add(r.predicate)
            clean_rules.append(r)
        clean_rules.sort(key=lambda x: x.predicate)
        object.__setattr__(self, "relation_rules", tuple(clean_rules))

        if not _is_strict_int(self.max_hop_depth) or not (1 <= self.max_hop_depth <= 8):
            raise ValueError("max_hop_depth must be an int in 1..8.")
        if not _is_strict_int(self.max_node_out_degree) or not (1 <= self.max_node_out_degree <= 256):
            raise ValueError("max_node_out_degree must be an int in 1..256.")

    def canonical_dict(self) -> dict[str, object]:
        return {
            "allowed_entity_types": list(self.allowed_entity_types),
            "max_hop_depth": self.max_hop_depth,
            "max_node_out_degree": self.max_node_out_degree,
            "ontology_id": self.ontology_id,
            "relation_rules": [r.canonical_dict() for r in self.relation_rules],
            "tenant_id": self.tenant_id,
        }


@dataclass(frozen=True)
class GraphEntityRecord:
    """Immutable knowledge-graph vertex with NFKC+casefold alias keys and GDPR subject generation bindings."""

    tenant_id: str
    ontology_id: str
    entity_id: str
    entity_type: str
    canonical_display_name: str
    aliases: tuple[str, ...]
    normalized_alias_keys: tuple[str, ...]
    trust_tier: GraphTrustTier
    blinded_subject_generations: Mapping[str, int]
    created_by_token_id: str


@dataclass(frozen=True)
class GraphEdgeRecord:
    """Immutable directed knowledge-graph relation edge committed into RFC 6962 subgraph Merkle paths."""

    tenant_id: str
    ontology_id: str
    edge_id: str
    source_entity_id: str
    predicate: str
    target_entity_id: str
    trust_tier: GraphTrustTier
    evidence_digest_sha256: str
    summary_note: str
    blinded_subject_generations: Mapping[str, int]
    created_by_token_id: str

    def edge_leaf_hash(self) -> bytes:
        doc = {
            "edge_id": self.edge_id,
            "evidence_digest_sha256": self.evidence_digest_sha256,
            "ontology_id": self.ontology_id,
            "predicate": self.predicate,
            "schema": "vsk-graph-edge-v1",
            "source_entity_id": self.source_entity_id,
            "summary_sha256": hashlib.sha256(self.summary_note.encode("utf-8")).hexdigest(),
            "target_entity_id": self.target_entity_id,
            "tenant_id": self.tenant_id,
            "trust_tier": int(self.trust_tier),
        }
        raw = json.dumps(doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        return hashlib.sha256(b"\x00" + raw).digest()


@dataclass(frozen=True)
class VerifiedGraphTraversalOutcome:
    """Result of verified multi-hop GraphRAG directed path & Biba trust-lattice evaluation."""

    tenant_id: str
    ontology_id: str
    start_entity_id: str
    goal_entity_id: str
    hop_count: int
    effective_path_trust: GraphTrustTier
    subgraph_edges_merkle_root: str
    audit_seq: int
    sealed_graph_rag_proof: str


class CryptographicGraphRagOntologyGuard:
    """Enforces `INV-GRAPH-RAG-ONTOLOGY-POISONING-39` across multi-hop GraphRAG traversals."""

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        subject_blinder: Callable[[str, str], str] | None = None,
        tombstoned_generation_lookup: Callable[[str, str], int | None] | None = None,
        subject_generation_bounds_lookup: Callable[[str, str], tuple[int, int]] | None = None,
        clock: Callable[[], float] = time.time,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
    ) -> None:
        if not _is_strict_int(max_proof_age_ms) or max_proof_age_ms <= 0:
            raise ValueError("max_proof_age_ms must be a positive integer.")
        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold_custody = threshold_custody
        self._subject_blinder = subject_blinder
        self._tombstone_lookup = tombstoned_generation_lookup
        self._bounds_lookup = subject_generation_bounds_lookup
        self._clock = clock
        self._max_proof_age_ms = max_proof_age_ms

        self._lock = threading.RLock()
        self._last_now_ms = 0
        self._graph_rag_epoch = 1
        self._min_valid_graph_rag_epoch = 1
        self._registered_secrets: list[str] = []
        # tenant_id -> ontology_id -> (contract, pin_gen, admin_token_id)
        self._ontologies_by_tenant: dict[str, dict[str, tuple[OntologySchemaContract, int, str]]] = {}
        # (tenant_id, ontology_id) -> {entity_id: GraphEntityRecord}
        self._entities_by_scope: dict[tuple[str, str], dict[str, GraphEntityRecord]] = {}
        # (tenant_id, ontology_id) -> {normalized_alias_key: entity_id}
        self._alias_owner_by_scope: dict[tuple[str, str], dict[str, str]] = {}
        # (tenant_id, ontology_id) -> {edge_id: GraphEdgeRecord}
        self._edges_by_scope: dict[tuple[str, str], dict[str, GraphEdgeRecord]] = {}
        # tenant_id -> {audit_seq: synthesized_conclusion}
        self._conclusions_by_tenant_seq: dict[str, dict[int, str]] = {}
        self._consumed_seqs_by_tenant: dict[str, dict[int, None]] = {}
        self._evicted_seq_watermark_by_tenant: dict[str, int] = {}

    def _now_ms_locked(self) -> int:
        if self._clock is time.time:
            raw_ms = time.time_ns() // 1_000_000
        else:
            raw_val = self._clock()
            if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
                raise GraphRagOntologyError("Clock must return a strict int or finite float.")
            if isinstance(raw_val, int):
                raw_ms = raw_val * 1_000 if raw_val < 10_000_000_000 else raw_val
            else:
                if raw_val != raw_val or raw_val in (float("inf"), float("-inf")) or raw_val < 0:
                    raise GraphRagOntologyError("Clock returned non-finite or negative timestamp.")
                raw_ms = round(raw_val * 1_000)
        if raw_ms < 0:
            raise GraphRagOntologyError("Clock returned negative timestamp.")
        if raw_ms < self._last_now_ms:
            raw_ms = self._last_now_ms
        self._last_now_ms = raw_ms
        return raw_ms

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("CryptographicGraphRagOntologyGuard requires an ACTIVE signing key.")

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
            if _is_forbidden_codepoint(ord(ch), unicodedata.category(ch), allow_ws=False):
                raise ValueError("secret_value contains forbidden control, Variation-Selector, Tag, or Cf/Cs characters.")
        secret_value.encode("utf-8")
        with self._lock:
            if secret_value not in self._registered_secrets:
                if len(self._registered_secrets) >= 1_024:
                    raise ValueError("Maximum registered secrets (1024) reached.")
                self._registered_secrets.append(secret_value)

    def rotate_graph_rag_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        self._ensure_active_key()
        with self._lock:
            self._graph_rag_epoch += 1
            if invalidate_previous_epochs:
                self._min_valid_graph_rag_epoch = self._graph_rag_epoch
            ep = self._graph_rag_epoch
            min_ep = self._min_valid_graph_rag_epoch
            self._audit.append(
                tenant_id="system",
                actor="graph-rag-ontology-guard",
                action="GRAPH_RAG_EPOCH_ROTATED",
                details={
                    "graph_rag_epoch": ep,
                    "invalidate_previous_epochs": invalidate_previous_epochs,
                    "min_valid_graph_rag_epoch": min_ep,
                },
            )
            return ep

    def _resolve_subject_generations(
        self,
        tenant_id: str,
        data_subject_ids: Sequence[str],
    ) -> Mapping[str, int]:
        if not data_subject_ids:
            return MappingProxyType({})
        if self._subject_blinder is None or (self._tombstone_lookup is None and self._bounds_lookup is None):
            raise GraphTombstoneQuarantineError(
                "Cannot record subject-linked GraphRAG nodes/edges without live GDPR subject_blinder & tombstone callbacks."
            )
        gens: dict[str, int] = {}
        for raw_sub in data_subject_ids:
            clean_sub = _validate_subject_id(raw_sub)
            b_hash = _validate_hex64(self._subject_blinder(tenant_id, clean_sub), "blinded_subject_id")
            cur_gen = 1
            if self._bounds_lookup is not None:
                tomb_gen, max_valid_gen = self._bounds_lookup(tenant_id, b_hash)
                if not _is_strict_int(tomb_gen) or not _is_strict_int(max_valid_gen) or max_valid_gen < 1:
                    raise GraphTombstoneQuarantineError("Invalid GDPR subject generation bounds.")
                if tomb_gen > 0 and tomb_gen >= max_valid_gen:
                    raise GraphTombstoneQuarantineError(
                        "Cannot ingest GraphRAG node/edge for an actively GDPR-tombstoned data subject."
                    )
                cur_gen = max_valid_gen
            elif self._tombstone_lookup is not None:
                t_gen = self._tombstone_lookup(tenant_id, b_hash)
                if t_gen is not None and t_gen > 0:
                    raise GraphTombstoneQuarantineError(
                        "Cannot ingest GraphRAG node/edge for a GDPR-tombstoned data subject."
                    )
            gens[b_hash] = min(gens[b_hash], cur_gen) if b_hash in gens else cur_gen
        return MappingProxyType(gens)

    def _assert_subjects_live(self, tenant_id: str, subj_gens: Mapping[str, int]) -> None:
        if not subj_gens:
            return
        if self._tombstone_lookup is None and self._bounds_lookup is None:
            raise GraphTombstoneQuarantineError("GDPR tombstone lookup missing for subject-bound GraphRAG item.")
        for b_hash, pinned_gen in subj_gens.items():
            if self._bounds_lookup is not None:
                tomb_gen, max_valid_gen = self._bounds_lookup(tenant_id, b_hash)
                if not _is_strict_int(tomb_gen) or not _is_strict_int(max_valid_gen):
                    raise GraphTombstoneQuarantineError("Corrupt GDPR subject generation bounds.")
                if (tomb_gen > 0 and pinned_gen <= tomb_gen) or pinned_gen > max_valid_gen:
                    raise GraphTombstoneQuarantineError(
                        f"GraphRAG entity/edge quarantined by GDPR Right-to-Be-Forgotten tombstone (gen={pinned_gen})!"
                    )
            elif self._tombstone_lookup is not None:
                t_gen = self._tombstone_lookup(tenant_id, b_hash)
                if t_gen is not None and t_gen >= pinned_gen:
                    raise GraphTombstoneQuarantineError(
                        f"GraphRAG entity/edge quarantined by GDPR Right-to-Be-Forgotten tombstone (gen={pinned_gen})!"
                    )

    @staticmethod
    def _requires_shamir_for_ontology_update(
        prev: OntologySchemaContract,
        new: OntologySchemaContract,
    ) -> bool:
        if not set(new.allowed_entity_types).issubset(set(prev.allowed_entity_types)):
            return True
        if new.max_hop_depth > prev.max_hop_depth or new.max_node_out_degree > prev.max_node_out_degree:
            return True
        prev_rules = {r.predicate: r for r in prev.relation_rules}
        for nr in new.relation_rules:
            pr = prev_rules.get(nr.predicate)
            if pr is None:
                return True
            if not set(nr.allowed_source_types).issubset(set(pr.allowed_source_types)):
                return True
            if not set(nr.allowed_target_types).issubset(set(pr.allowed_target_types)):
                return True
            if nr.allow_external_assertion and not pr.allow_external_assertion:
                return True
        return False

    def register_ontology_schema(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        contract: OntologySchemaContract,
        sealed_break_glass_receipt: str | None = None,
    ) -> int:
        """Register or Shamir-ratchet a typed `OntologySchemaContract` (`graph_rag:admin`)."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        if not isinstance(contract, OntologySchemaContract):
            raise TypeError("contract must be an OntologySchemaContract.")
        if not hmac.compare_digest(contract.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise GraphRagOntologyError("contract.tenant_id mismatch against expected_tenant_id.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="graph_rag:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=60) as settle:
            settle(60)

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
            existing_tup = self._ontologies_by_tenant.get(expected_tenant_id, {}).get(contract.ontology_id)

        _scan_graph_items(
            (
                claims.subject,
                contract.ontology_id,
                *contract.allowed_entity_types,
                *(r.predicate for r in contract.relation_rules),
            ),
            registered_secrets=secrets_snap,
            context_label=f"OntologySchema:{contract.ontology_id}",
        )

        needs_bg = existing_tup is not None and self._requires_shamir_for_ontology_update(existing_tup[0], contract)
        if needs_bg:
            if self._threshold_custody is None or not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                raise GraphRagOntologyError(
                    f"Widening ontology schema '{contract.ontology_id}' requires a Shamir break-glass receipt."
                )
            try:
                self._threshold_custody.verify_break_glass_receipt(
                    sealed_break_glass_receipt=sealed_break_glass_receipt,
                    expected_tenant_id=expected_tenant_id,
                    expected_action_name=GRAPH_ONTOLOGY_RELAX_ACTION,
                    expected_action_payload=contract.canonical_dict(),
                    consume_once=False,
                )
            except BreakGlassReceiptError as exc:
                raise GraphRagOntologyError(f"Shamir break-glass verification failed: {exc}") from exc

        with self._lock:
            if expected_tenant_id not in self._ontologies_by_tenant and len(self._ontologies_by_tenant) >= MAX_TRACKED_TENANTS:
                raise GraphRagOntologyError("Maximum tracked tenants reached in GraphRagOntologyGuard.")
            t_onts = self._ontologies_by_tenant.setdefault(expected_tenant_id, {})
            live_tup = t_onts.get(contract.ontology_id)
            if contract.ontology_id not in t_onts and len(t_onts) >= MAX_ONTOLOGIES_PER_TENANT:
                raise GraphRagOntologyError("Maximum ontologies per tenant reached.")

            live_needs_bg = live_tup is not None and self._requires_shamir_for_ontology_update(live_tup[0], contract)
            if live_needs_bg:
                if self._threshold_custody is None or not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                    raise GraphRagOntologyError("Concurrent ontology widening requires Shamir break-glass.")
                try:
                    self._threshold_custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_name=GRAPH_ONTOLOGY_RELAX_ACTION,
                        expected_action_payload=contract.canonical_dict(),
                        consume_once=True,
                    )
                except BreakGlassReceiptError as exc:
                    raise GraphRagOntologyError(f"Shamir break-glass commit failed: {exc}") from exc

            pin_gen = 1 if live_tup is None else (live_tup[1] + 1)
            t_onts[contract.ontology_id] = (contract, pin_gen, claims.token_id)
            self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="GRAPH_RAG_ONTOLOGY_PINNED",
                details={
                    "max_hop_depth": contract.max_hop_depth,
                    "max_node_out_degree": contract.max_node_out_degree,
                    "ontology_id": contract.ontology_id,
                    "pin_generation": pin_gen,
                    "shamir_break_glass_used": live_needs_bg,
                },
            )
        return pin_gen

    def upsert_graph_entity(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        ontology_id: str,
        entity_id: str,
        entity_type: str,
        canonical_display_name: str,
        aliases: Sequence[str] = (),
        trust_tier: GraphTrustTier = GraphTrustTier.UNTRUSTED_EXTERNAL,
        data_subject_ids: Sequence[str] = (),
        sealed_break_glass_receipt: str | None = None,
    ) -> GraphEntityRecord:
        """Register a typed knowledge-graph entity with NFKC+casefold alias collision protection."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        ont_low = _validate_id(ontology_id, "ontology_id").lower()
        ent_low = _validate_id(entity_id, "entity_id").lower()
        if not isinstance(entity_type, str) or not _TYPE_RE.match(entity_type):
            raise ValueError("entity_type must match ^[A-Za-z][A-Za-z0-9_]{1,63}$.")
        if not isinstance(canonical_display_name, str) or not (1 <= len(canonical_display_name.strip()) <= 128):
            raise ValueError("canonical_display_name must be 1..128 non-whitespace chars.")
        if (
            not isinstance(aliases, Sequence)
            or isinstance(aliases, (str, bytes))
            or len(aliases) > MAX_ALIASES_PER_ENTITY
        ):
            raise ValueError(f"aliases must be a sequence of <= {MAX_ALIASES_PER_ENTITY} strings.")
        if not isinstance(trust_tier, GraphTrustTier):
            raise TypeError("trust_tier must be a GraphTrustTier.")
        if (
            not isinstance(data_subject_ids, Sequence)
            or isinstance(data_subject_ids, (str, bytes))
            or len(data_subject_ids) > MAX_SUBJECTS_PER_ITEM
        ):
            raise ValueError(f"data_subject_ids must contain <= {MAX_SUBJECTS_PER_ITEM} subject IDs.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="graph_rag:write",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=50) as settle:
            settle(50)

        has_sys_scope = True
        try:
            self._policy.authorize(
                token=capability_token,
                expected_tenant_id=expected_tenant_id,
                required_scope="graph_rag:write_system",
            )
        except AuthorizationError:
            has_sys_scope = False

        clean_disp = canonical_display_name.strip()
        clean_aliases = tuple(a.strip() for a in aliases if isinstance(a, str) and a.strip())
        if len(clean_aliases) != len(aliases):
            raise ValueError("Each alias must be a non-empty string <= 128 chars.")
        for al in clean_aliases:
            if len(al) > 128:
                raise ValueError("Alias exceeds 128 characters.")

        alias_keys_set = {
            normalize_entity_alias_key(ent_low),
            normalize_entity_alias_key(clean_disp),
            *(normalize_entity_alias_key(al) for al in clean_aliases),
        }
        alias_keys_set.discard("")
        if not alias_keys_set:
            raise ValueError("Entity must yield at least one non-empty normalized alias key.")
        norm_keys = tuple(sorted(alias_keys_set))

        endorse_payload = {
            "canonical_display_name": clean_disp,
            "entity_id": ent_low,
            "entity_type": entity_type,
            "ontology_id": ont_low,
            "tenant_id": expected_tenant_id,
            "trust_tier": trust_tier.name,
        }
        needs_shamir = trust_tier == GraphTrustTier.VERIFIED_SYSTEM and not has_sys_scope
        if needs_shamir:
            if self._threshold_custody is None or not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                raise GraphTransitivePoisoningBlockedError(
                    "Creating VERIFIED_SYSTEM GraphRAG entity without 'graph_rag:write_system' scope requires Shamir break-glass."
                )
            try:
                self._threshold_custody.verify_break_glass_receipt(
                    sealed_break_glass_receipt=sealed_break_glass_receipt,
                    expected_tenant_id=expected_tenant_id,
                    expected_action_name=GRAPH_ENTITY_ENDORSE_ACTION,
                    expected_action_payload=endorse_payload,
                    consume_once=False,
                )
            except BreakGlassReceiptError as exc:
                raise GraphRagOntologyError(f"Shamir break-glass verification failed: {exc}") from exc

        subj_gens = self._resolve_subject_generations(expected_tenant_id, data_subject_ids)
        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
            ont_tup = self._ontologies_by_tenant.get(expected_tenant_id, {}).get(ont_low)
            if ont_tup is None:
                raise GraphRagOntologyError(f"Unknown ontology '{ontology_id}'.")
            ont_contract = ont_tup[0]
            existing_names = [
                rec.canonical_display_name
                for rec in list(self._entities_by_scope.get((expected_tenant_id, ont_low), {}).values())[-12:]
            ]

        if entity_type not in ont_contract.allowed_entity_types:
            raise GraphTransitivePoisoningBlockedError(
                f"Entity type '{entity_type}' is not allowed in ontology '{ont_low}'."
            )

        _scan_graph_items(
            (claims.subject, ent_low, entity_type, clean_disp, *clean_aliases, *data_subject_ids, *existing_names),
            registered_secrets=secrets_snap,
            context_label=f"GraphEntity:{ent_low}",
        )

        with self._lock:
            live_ont_tup = self._ontologies_by_tenant.get(expected_tenant_id, {}).get(ont_low)
            if live_ont_tup is None:
                raise GraphRagOntologyError(f"Unknown ontology '{ontology_id}'.")
            if entity_type not in live_ont_tup[0].allowed_entity_types:
                raise GraphTransitivePoisoningBlockedError(
                    f"Entity type '{entity_type}' is not allowed in live ontology '{ont_low}'."
                )
            scope_key = (expected_tenant_id, ont_low)
            ent_map = self._entities_by_scope.setdefault(scope_key, {})
            alias_map = self._alias_owner_by_scope.setdefault(scope_key, {})

            if ent_low in ent_map:
                raise GraphEntitySquattingBlockedError(
                    f"Entity '{ent_low}' already exists in ontology '{ont_low}' (immutable vertex identity — "
                    f"entity-merge squatting blocked)."
                )
            if len(ent_map) >= MAX_ENTITIES_PER_ONTOLOGY:
                raise GraphRagOntologyError("Maximum entities per ontology reached.")

            for nk in norm_keys:
                owner_eid = alias_map.get(nk)
                if owner_eid is not None and owner_eid != ent_low:
                    self._containment.record_tenant_anomaly(expected_tenant_id, f"GraphAliasSquatting:{ent_low}->{owner_eid}")
                    raise GraphEntitySquattingBlockedError(
                        f"Entity '{ent_low}' display/alias collides under NFKC+casefold with existing entity '{owner_eid}'!"
                    )

            if needs_shamir:
                assert self._threshold_custody is not None and isinstance(sealed_break_glass_receipt, str)
                try:
                    self._threshold_custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_name=GRAPH_ENTITY_ENDORSE_ACTION,
                        expected_action_payload=endorse_payload,
                        consume_once=True,
                    )
                except BreakGlassReceiptError as exc:
                    raise GraphRagOntologyError(f"Shamir break-glass commit failed: {exc}") from exc

            record = GraphEntityRecord(
                tenant_id=expected_tenant_id,
                ontology_id=ont_low,
                entity_id=ent_low,
                entity_type=entity_type,
                canonical_display_name=clean_disp,
                aliases=clean_aliases,
                normalized_alias_keys=norm_keys,
                trust_tier=trust_tier,
                blinded_subject_generations=subj_gens,
                created_by_token_id=claims.token_id,
            )
            ent_map[ent_low] = record
            for nk in norm_keys:
                alias_map[nk] = ent_low
        return record

    def assert_graph_relation_edge(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        ontology_id: str,
        edge_id: str,
        source_entity_id: str,
        predicate: str,
        target_entity_id: str,
        trust_tier: GraphTrustTier,
        evidence_digest_sha256: str,
        summary_note: str = "",
        data_subject_ids: Sequence[str] = (),
    ) -> GraphEdgeRecord:
        """Assert a typed directed relation edge enforcing ontology rules, out-degree caps, and Biba monotonicity."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        ont_low = _validate_id(ontology_id, "ontology_id").lower()
        edg_low = _validate_id(edge_id, "edge_id").lower()
        src_low = _validate_id(source_entity_id, "source_entity_id").lower()
        dst_low = _validate_id(target_entity_id, "target_entity_id").lower()
        if src_low == dst_low:
            raise GraphTransitivePoisoningBlockedError("Self-loop knowledge-graph edges (source == target) are forbidden.")
        if not isinstance(predicate, str) or not _PRED_RE.match(predicate):
            raise ValueError("predicate must match ^[A-Z][A-Z0-9_]{1,63}$.")
        if not isinstance(trust_tier, GraphTrustTier):
            raise TypeError("trust_tier must be a GraphTrustTier.")
        _validate_hex64(evidence_digest_sha256, "evidence_digest_sha256")
        if not isinstance(summary_note, str) or len(summary_note) > 512:
            raise ValueError("summary_note must be a string <= 512 chars.")
        if (
            not isinstance(data_subject_ids, Sequence)
            or isinstance(data_subject_ids, (str, bytes))
            or len(data_subject_ids) > MAX_SUBJECTS_PER_ITEM
        ):
            raise ValueError(f"data_subject_ids must contain <= {MAX_SUBJECTS_PER_ITEM} subject IDs.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="graph_rag:write",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=55) as settle:
            settle(55)

        if trust_tier == GraphTrustTier.VERIFIED_SYSTEM:
            try:
                self._policy.authorize(
                    token=capability_token,
                    expected_tenant_id=expected_tenant_id,
                    required_scope="graph_rag:write_system",
                )
            except AuthorizationError as exc:
                raise GraphTransitivePoisoningBlockedError(
                    "Asserting VERIFIED_SYSTEM relation edges requires 'graph_rag:write_system' scope."
                ) from exc

        subj_gens = self._resolve_subject_generations(expected_tenant_id, data_subject_ids)

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
            ont_tup = self._ontologies_by_tenant.get(expected_tenant_id, {}).get(ont_low)
            if ont_tup is None:
                raise GraphRagOntologyError(f"Unknown ontology '{ontology_id}'.")
            ont_contract = ont_tup[0]
            scope_key = (expected_tenant_id, ont_low)
            ent_map = self._entities_by_scope.get(scope_key, {})
            src_ent = ent_map.get(src_low)
            dst_ent = ent_map.get(dst_low)
            if src_ent is None or dst_ent is None:
                raise GraphRagOntologyError(f"Both source '{src_low}' and target '{dst_low}' entities must exist.")
            edge_map = self._edges_by_scope.get(scope_key, {})
            incident_notes = [
                e.summary_note
                for e in edge_map.values()
                if e.summary_note and (e.source_entity_id in (src_low, dst_low) or e.target_entity_id in (src_low, dst_low))
            ][-10:]

        self._assert_subjects_live(expected_tenant_id, src_ent.blinded_subject_generations)
        self._assert_subjects_live(expected_tenant_id, dst_ent.blinded_subject_generations)

        rule_map = {r.predicate: r for r in ont_contract.relation_rules}
        rule = rule_map.get(predicate)
        if rule is None:
            raise GraphTransitivePoisoningBlockedError(
                f"Predicate '{predicate}' is not defined in ontology '{ont_low}'."
            )
        if (
            src_ent.entity_type not in rule.allowed_source_types
            or dst_ent.entity_type not in rule.allowed_target_types
        ):
            raise GraphTransitivePoisoningBlockedError(
                f"Ontology domain/range violation: ({src_ent.entity_type}) -[{predicate}]-> ({dst_ent.entity_type})."
            )
        if not rule.allow_external_assertion and trust_tier < GraphTrustTier.VERIFIED_SYSTEM:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"ExternalAuthorityEdgeBlocked:{predicate}")
            raise GraphTransitivePoisoningBlockedError(
                f"Authority predicate '{predicate}' forbids non-VERIFIED_SYSTEM assertions (trust_tier={trust_tier.name})!"
            )
        if trust_tier > min(src_ent.trust_tier, dst_ent.trust_tier):
            raise GraphTransitivePoisoningBlockedError(
                "Edge trust_tier cannot exceed min(source_entity.trust_tier, target_entity.trust_tier) "
                "(Biba endpoint trust laundering blocked)!"
            )

        _scan_graph_items(
            (
                claims.subject,
                edg_low,
                src_ent.canonical_display_name,
                dst_ent.canonical_display_name,
                summary_note,
                *data_subject_ids,
                *incident_notes,
            ),
            registered_secrets=secrets_snap,
            context_label=f"GraphEdge:{edg_low}",
        )

        with self._lock:
            live_ont_tup = self._ontologies_by_tenant.get(expected_tenant_id, {}).get(ont_low)
            if live_ont_tup is None:
                raise GraphRagOntologyError(f"Unknown ontology '{ontology_id}'.")
            live_ont_contract = live_ont_tup[0]
            live_allowed_types = set(live_ont_contract.allowed_entity_types)
            live_rule = {r.predicate: r for r in live_ont_contract.relation_rules}.get(predicate)
            if (
                live_rule is None
                or src_ent.entity_type not in live_allowed_types
                or dst_ent.entity_type not in live_allowed_types
                or src_ent.entity_type not in live_rule.allowed_source_types
                or dst_ent.entity_type not in live_rule.allowed_target_types
                or (not live_rule.allow_external_assertion and trust_tier < GraphTrustTier.VERIFIED_SYSTEM)
            ):
                raise GraphTransitivePoisoningBlockedError(
                    f"Edge '{edg_low}' violates live tightened OntologySchemaContract."
                )
            scope_key = (expected_tenant_id, ont_low)
            live_edges = self._edges_by_scope.setdefault(scope_key, {})
            if edg_low in live_edges:
                raise GraphRagOntologyError(f"Edge '{edg_low}' already exists in ontology '{ont_low}'.")
            if len(live_edges) >= MAX_EDGES_PER_ONTOLOGY:
                raise GraphRagOntologyError("Maximum edges per ontology reached.")
            src_out_degree = sum(1 for e in live_edges.values() if e.source_entity_id == src_low)
            if src_out_degree >= live_ont_contract.max_node_out_degree:
                raise GraphTransitivePoisoningBlockedError(
                    f"Entity '{src_low}' reached max_node_out_degree={live_ont_contract.max_node_out_degree} (hub flooding blocked)."
                )
            merged_subjs = dict(src_ent.blinded_subject_generations)
            for b_k, g_v in (*dst_ent.blinded_subject_generations.items(), *subj_gens.items()):
                merged_subjs[b_k] = min(merged_subjs[b_k], g_v) if b_k in merged_subjs else g_v
            rec = GraphEdgeRecord(
                tenant_id=expected_tenant_id,
                ontology_id=ont_low,
                edge_id=edg_low,
                source_entity_id=src_low,
                predicate=predicate,
                target_entity_id=dst_low,
                trust_tier=trust_tier,
                evidence_digest_sha256=evidence_digest_sha256,
                summary_note=summary_note.strip(),
                blinded_subject_generations=MappingProxyType(merged_subjs),
                created_by_token_id=claims.token_id,
            )
            live_edges[edg_low] = rec
        return rec

    def authorize_multi_hop_subgraph_traversal(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        ontology_id: str,
        session_id: str,
        tool_name: str,
        tool_is_mutating: bool,
        start_entity_id: str,
        goal_entity_id: str,
        traversed_edge_ids: Sequence[str],
        synthesized_conclusion: str,
    ) -> VerifiedGraphTraversalOutcome:
        """Verify contiguous cycle-free `k`-hop directed subgraph path, Biba trust floor, and GDPR liveness."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        ont_low = _validate_id(ontology_id, "ontology_id").lower()
        _validate_id(session_id, "session_id")
        _validate_id(tool_name, "tool_name")
        if not isinstance(tool_is_mutating, bool):
            raise TypeError("tool_is_mutating must be a bool.")
        start_low = _validate_id(start_entity_id, "start_entity_id").lower()
        goal_low = _validate_id(goal_entity_id, "goal_entity_id").lower()
        if start_low == goal_low:
            raise GraphTransitivePoisoningBlockedError("start_entity_id and goal_entity_id must be distinct.")
        if (
            not isinstance(traversed_edge_ids, Sequence)
            or isinstance(traversed_edge_ids, (str, bytes))
            or not (1 <= len(traversed_edge_ids) <= 8)
        ):
            raise GraphTransitivePoisoningBlockedError("traversed_edge_ids must contain 1..8 directed hop edge IDs.")
        if not isinstance(synthesized_conclusion, str) or not (8 <= len(synthesized_conclusion.strip()) <= 2_048):
            raise ValueError("synthesized_conclusion must be 8..2048 non-whitespace chars.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="graph_rag:query",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=70) as settle:
            settle(70)

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
            ont_tup = self._ontologies_by_tenant.get(expected_tenant_id, {}).get(ont_low)
            if ont_tup is None:
                raise GraphRagOntologyError(f"Unknown ontology '{ontology_id}'.")
            ont_contract, ont_gen, ont_admin_tok = ont_tup
            scope_key = (expected_tenant_id, ont_low)
            ent_map = dict(self._entities_by_scope.get(scope_key, {}))
            edge_map = dict(self._edges_by_scope.get(scope_key, {}))

        if self._policy.is_token_revoked(ont_admin_tok):
            raise GraphRagOntologyError("Admin token backing ontology schema has been revoked.")
        if len(traversed_edge_ids) > ont_contract.max_hop_depth:
            raise GraphTransitivePoisoningBlockedError(
                f"Subgraph hop count {len(traversed_edge_ids)} exceeds max_hop_depth {ont_contract.max_hop_depth}."
            )

        rule_map = {r.predicate: r for r in ont_contract.relation_rules}
        visited_vertices: set[str] = {start_low}
        cur_vertex = start_low
        start_ent = ent_map.get(start_low)
        if start_ent is None:
            raise GraphRagOntologyError(f"Unknown start_entity_id '{start_low}'.")
        if self._policy.is_token_revoked(start_ent.created_by_token_id):
            raise GraphRagOntologyError(f"Creator token for entity '{start_low}' has been revoked.")
        self._assert_subjects_live(expected_tenant_id, start_ent.blinded_subject_generations)

        min_trust = start_ent.trust_tier
        path_edges: list[GraphEdgeRecord] = []
        scan_strings: list[str] = [
            claims.subject,
            session_id,
            tool_name,
            start_ent.canonical_display_name,
            *start_ent.aliases,
        ]

        for hop_idx, raw_eid in enumerate(traversed_edge_ids):
            eid_low = _validate_id(raw_eid, "edge_id").lower()
            edg = edge_map.get(eid_low)
            if edg is None:
                raise GraphTransitivePoisoningBlockedError(f"Unknown edge_id '{eid_low}' at hop {hop_idx}.")
            if edg.source_entity_id != cur_vertex:
                raise GraphTransitivePoisoningBlockedError(
                    f"Disconnected subgraph hop {hop_idx}: expected source '{cur_vertex}', got '{edg.source_entity_id}'."
                )
            if edg.target_entity_id in visited_vertices:
                raise GraphTransitivePoisoningBlockedError(
                    f"Cyclic GraphRAG traversal blocked at vertex '{edg.target_entity_id}'!"
                )
            nxt_ent = ent_map.get(edg.target_entity_id)
            if nxt_ent is None:
                raise GraphRagOntologyError(f"Missing target entity '{edg.target_entity_id}'.")
            if self._policy.is_token_revoked(edg.created_by_token_id) or self._policy.is_token_revoked(
                nxt_ent.created_by_token_id
            ):
                raise GraphRagOntologyError("Token backing traversed GraphRAG edge or entity has been revoked.")

            # Re-verify live ontology schema rule & live GDPR tombstones across every hop!
            live_rule = rule_map.get(edg.predicate)
            if (
                live_rule is None
                or ent_map[edg.source_entity_id].entity_type not in live_rule.allowed_source_types
                or nxt_ent.entity_type not in live_rule.allowed_target_types
                or (not live_rule.allow_external_assertion and edg.trust_tier < GraphTrustTier.VERIFIED_SYSTEM)
            ):
                raise GraphTransitivePoisoningBlockedError(
                    f"Edge '{eid_low}' violates live tightened OntologySchemaContract."
                )
            self._assert_subjects_live(expected_tenant_id, edg.blinded_subject_generations)
            self._assert_subjects_live(expected_tenant_id, nxt_ent.blinded_subject_generations)

            if edg.trust_tier < min_trust:
                min_trust = edg.trust_tier
            if nxt_ent.trust_tier < min_trust:
                min_trust = nxt_ent.trust_tier
            visited_vertices.add(edg.target_entity_id)
            cur_vertex = edg.target_entity_id
            path_edges.append(edg)
            scan_strings.extend((edg.summary_note, nxt_ent.canonical_display_name, *nxt_ent.aliases))

        if cur_vertex != goal_low:
            raise GraphTransitivePoisoningBlockedError(
                f"Subgraph traversal ended at '{cur_vertex}' instead of goal_entity_id '{goal_low}'."
            )
        if tool_is_mutating and min_trust < GraphTrustTier.VERIFIED_SYSTEM:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"GraphRagUntrustedMutatingPath:{ont_low}")
            raise GraphTransitivePoisoningBlockedError(
                f"Mutating tool '{tool_name}' requires VERIFIED_SYSTEM across all traversed GraphRAG hops "
                f"(effective_path_trust={min_trust.name})!"
            )

        scan_strings.append(synthesized_conclusion)
        _scan_graph_items(
            scan_strings,
            registered_secrets=secrets_snap,
            context_label=f"GraphTraversal:{ont_low}",
        )

        # Require synthesized_conclusion to explicitly reference both start and goal entity IDs or canonical names!
        conc_low = _strip_marks_cf_and_nfkc(_unquote_fixed_point(synthesized_conclusion)).lower()
        goal_ent = ent_map[goal_low]
        for endpoint_ent in (start_ent, goal_ent):
            id_pat = re.compile(r"(?<![a-z0-9_-])" + re.escape(endpoint_ent.entity_id) + r"(?![a-z0-9_-])")
            disp_low = _strip_marks_cf_and_nfkc(endpoint_ent.canonical_display_name).lower()
            if id_pat.search(conc_low) is None and disp_low not in conc_low:
                raise GraphTransitivePoisoningBlockedError(
                    f"synthesized_conclusion fails to ground endpoint entity '{endpoint_ent.entity_id}' "
                    f"(ungrounded community-summary hallucination blocked)!"
                )

        edges_root = compute_rfc6962_merkle_root(tuple(e.edge_leaf_hash() for e in path_edges))
        edge_id_list = [e.edge_id for e in path_edges]
        clean_conc = synthesized_conclusion.strip()
        with self._lock:
            now_ms = self._now_ms_locked()
            epoch_snap = self._graph_rag_epoch
            entry = self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="GRAPH_RAG_SUBGRAPH_VERIFIED",
                details={
                    "effective_path_trust": int(min_trust),
                    "goal_entity_id": goal_low,
                    "hop_count": len(path_edges),
                    "ontology_id": ont_low,
                    "ontology_pin_generation": ont_gen,
                    "session_id": session_id,
                    "start_entity_id": start_low,
                    "subgraph_edges_merkle_root": edges_root,
                    "tool_is_mutating": tool_is_mutating,
                    "tool_name": tool_name,
                    "traversed_edge_ids": edge_id_list,
                },
            )
            if expected_tenant_id not in self._conclusions_by_tenant_seq and len(self._conclusions_by_tenant_seq) < MAX_TRACKED_TENANTS:
                self._conclusions_by_tenant_seq[expected_tenant_id] = {}
            t_concs = self._conclusions_by_tenant_seq.get(expected_tenant_id)
            if t_concs is not None:
                if len(t_concs) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    del t_concs[min(t_concs)]
                t_concs[entry.seq] = clean_conc

            proof_payload = {
                "actor_subject": claims.subject,
                "actor_token_id": claims.token_id,
                "audit_entry_hash": entry.entry_hash,
                "audit_seq": entry.seq,
                "conclusion_sha256": hashlib.sha256(clean_conc.encode("utf-8")).hexdigest(),
                "effective_path_trust": int(min_trust),
                "goal_entity_id": goal_low,
                "graph_rag_epoch": epoch_snap,
                "hop_count": len(path_edges),
                "issued_at_ms": now_ms,
                "ontology_id": ont_low,
                "ontology_pin_generation": ont_gen,
                "session_id": session_id,
                "start_entity_id": start_low,
                "subgraph_edges_merkle_root": edges_root,
                "tenant_id": expected_tenant_id,
                "tool_is_mutating": tool_is_mutating,
                "tool_name": tool_name,
                "traversed_edge_ids": edge_id_list,
            }
            raw_proof = json.dumps(proof_payload, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
            sealed_proof = self._keyring.seal(purpose=GRAPH_RAG_PROOF_PURPOSE, payload=raw_proof)

        return VerifiedGraphTraversalOutcome(
            tenant_id=expected_tenant_id,
            ontology_id=ont_low,
            start_entity_id=start_low,
            goal_entity_id=goal_low,
            hop_count=len(path_edges),
            effective_path_trust=min_trust,
            subgraph_edges_merkle_root=edges_root,
            audit_seq=entry.seq,
            sealed_graph_rag_proof=sealed_proof,
        )

    def verify_graph_rag_proof(
        self,
        *,
        sealed_graph_rag_proof: str,
        expected_tenant_id: str,
        expected_session_id: str,
        expected_tool_name: str,
        expected_actor_subject: str,
        tool_is_mutating: bool = False,
        expected_ontology_id: str | None = None,
        expected_start_entity_id: str | None = None,
        expected_goal_entity_id: str | None = None,
        min_trust_tier: GraphTrustTier = GraphTrustTier.UNTRUSTED_EXTERNAL,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `security:graph-rag-ontology-v1` proof with 0ms GDPR re-check."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        _validate_id(expected_session_id, "expected_session_id")
        _validate_id(expected_tool_name, "expected_tool_name")
        if not isinstance(expected_actor_subject, str) or not expected_actor_subject:
            raise ValueError("expected_actor_subject must be a non-empty string.")
        if not isinstance(tool_is_mutating, bool):
            raise TypeError("tool_is_mutating must be a bool.")
        if not isinstance(min_trust_tier, GraphTrustTier):
            raise TypeError("min_trust_tier must be a GraphTrustTier.")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if not isinstance(sealed_graph_rag_proof, str) or not sealed_graph_rag_proof:
            raise GraphRagProofError("sealed_graph_rag_proof must be a non-empty string.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_graph_rag_proof,
                expected_purpose=GRAPH_RAG_PROOF_PURPOSE,
            )
            raw_text = raw_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_text, 16)
            doc = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GraphRagProofError(f"Failed to authenticate GraphRAG proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise GraphRagProofError("Decoded GraphRAG proof must be a JSON object.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise GraphRagProofError("GraphRAG proof tenant_id mismatch.")
        if doc.get("session_id") != expected_session_id:
            raise GraphRagProofError("GraphRAG proof session_id mismatch.")
        if doc.get("tool_name") != expected_tool_name:
            raise GraphRagProofError("GraphRAG proof tool_name mismatch.")
        if not hmac.compare_digest(
            str(doc.get("actor_subject", "")).encode("utf-8"), expected_actor_subject.encode("utf-8")
        ):
            raise GraphRagProofError("GraphRAG proof actor_subject mismatch.")

        ont_low = str(doc.get("ontology_id", "")).lower()
        start_low = str(doc.get("start_entity_id", "")).lower()
        goal_low = str(doc.get("goal_entity_id", "")).lower()
        if expected_ontology_id is not None and ont_low != expected_ontology_id.lower():
            raise GraphRagProofError("GraphRAG proof ontology_id mismatch.")
        if expected_start_entity_id is not None and start_low != expected_start_entity_id.lower():
            raise GraphRagProofError("GraphRAG proof start_entity_id mismatch.")
        if expected_goal_entity_id is not None and goal_low != expected_goal_entity_id.lower():
            raise GraphRagProofError("GraphRAG proof goal_entity_id mismatch.")

        actor_tok = str(doc.get("actor_token_id", ""))
        if not actor_tok or self._policy.is_token_revoked(actor_tok):
            raise GraphRagProofError("Actor token backing GraphRAG proof has been revoked.")

        audit_seq = doc.get("audit_seq")
        issued_ms = doc.get("issued_at_ms")
        proof_epoch = doc.get("graph_rag_epoch")
        ont_pin_gen = doc.get("ontology_pin_generation")
        hop_cnt = doc.get("hop_count")
        trust_v = doc.get("effective_path_trust")
        edge_ids = doc.get("traversed_edge_ids")
        if (
            not all(_is_strict_int(x) for x in (audit_seq, issued_ms, proof_epoch, ont_pin_gen, hop_cnt, trust_v))
            or not isinstance(edge_ids, list)
            or len(edge_ids) != hop_cnt
            or not all(isinstance(x, str) for x in edge_ids)
        ):
            raise GraphRagProofError("Corrupt metadata in GraphRAG proof.")
        assert isinstance(audit_seq, int) and isinstance(issued_ms, int) and isinstance(proof_epoch, int)
        assert isinstance(ont_pin_gen, int) and isinstance(hop_cnt, int) and isinstance(trust_v, int)
        if audit_seq <= 0 or issued_ms < 0 or proof_epoch <= 0 or ont_pin_gen <= 0 or hop_cnt <= 0:
            raise GraphRagProofError("Invalid sequence/timestamp/epoch in GraphRAG proof.")
        if trust_v < int(min_trust_tier):
            raise GraphRagProofError(
                f"GraphRAG proof effective_path_trust ({trust_v}) is below required min_trust_tier ({int(min_trust_tier)})!"
            )
        if tool_is_mutating and (doc.get("tool_is_mutating") is not True or trust_v < int(GraphTrustTier.VERIFIED_SYSTEM)):
            raise GraphRagProofError(
                "Read-only or non-VERIFIED_SYSTEM GraphRAG proof cannot authorize a mutating tool!"
            )

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise GraphRagProofError(f"Audit log integrity check failed: {exc}") from exc
        if audit_seq > len(entries):
            raise GraphRagProofError("GraphRAG proof references unknown audit_seq.")
        ledger_entry = entries[audit_seq - 1]
        if (
            ledger_entry.action != "GRAPH_RAG_SUBGRAPH_VERIFIED"
            or ledger_entry.tenant_id != expected_tenant_id
            or not hmac.compare_digest(ledger_entry.actor.encode("utf-8"), expected_actor_subject.encode("utf-8"))
            or ledger_entry.entry_hash != doc.get("audit_entry_hash")
        ):
            raise GraphRagProofError("GraphRAG proof ledger lineage verification failed.")
        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise GraphRagProofError(f"Corrupt ledger details for GraphRAG proof: {exc}") from exc
        for chk_fld in (
            "effective_path_trust",
            "goal_entity_id",
            "hop_count",
            "ontology_id",
            "ontology_pin_generation",
            "session_id",
            "start_entity_id",
            "subgraph_edges_merkle_root",
            "tool_is_mutating",
            "tool_name",
            "traversed_edge_ids",
        ):
            if ledger_details.get(chk_fld) != doc.get(chk_fld):
                raise GraphRagProofError(f"GraphRAG proof '{chk_fld}' mismatch against ledger.")

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
            ont_tup = self._ontologies_by_tenant.get(expected_tenant_id, {}).get(ont_low)
            if ont_tup is None:
                raise GraphRagProofError("Live OntologySchemaContract missing for proof.")
            live_contract, _, ont_admin_tok = ont_tup
            scope_key = (expected_tenant_id, ont_low)
            ent_map = dict(self._entities_by_scope.get(scope_key, {}))
            edge_map = dict(self._edges_by_scope.get(scope_key, {}))
            saved_conc = self._conclusions_by_tenant_seq.get(expected_tenant_id, {}).get(audit_seq)

        if self._policy.is_token_revoked(ont_admin_tok):
            raise GraphRagProofError("Admin token backing live OntologySchemaContract has been revoked.")
        if hop_cnt > live_contract.max_hop_depth:
            raise GraphRagProofError("Proof hop_count exceeds live tightened OntologySchemaContract.")

        # 0ms live ontology contract, GDPR subject tombstone, token revocation, and late-secret re-scan across every hop!
        try:
            live_allowed_types = set(live_contract.allowed_entity_types)
            live_rules = {r.predicate: r for r in live_contract.relation_rules}
            out_deg_by_src: dict[str, int] = {}
            for e_rec in edge_map.values():
                out_deg_by_src[e_rec.source_entity_id] = out_deg_by_src.get(e_rec.source_entity_id, 0) + 1

            start_ent = ent_map.get(start_low)
            if start_ent is None or self._policy.is_token_revoked(start_ent.created_by_token_id):
                raise GraphRagProofError("Traversed start entity missing or creator token revoked.")
            if start_ent.entity_type not in live_allowed_types:
                raise GraphRagProofError(
                    f"Start entity type '{start_ent.entity_type}' revoked by live tightened OntologySchemaContract."
                )
            self._assert_subjects_live(expected_tenant_id, start_ent.blinded_subject_generations)
            live_texts: list[str] = [start_ent.canonical_display_name, *start_ent.aliases]
            cur_ent = start_ent
            visited_v: set[str] = {start_ent.entity_id}
            for eid in edge_ids:
                edg = edge_map.get(eid)
                if edg is None or self._policy.is_token_revoked(edg.created_by_token_id):
                    raise GraphRagProofError(f"Traversed edge '{eid}' missing or creator token revoked.")
                if edg.source_entity_id != cur_ent.entity_id or edg.target_entity_id in visited_v:
                    raise GraphRagProofError("Corrupt non-contiguous or cyclic edge chain in GraphRAG proof.")
                if out_deg_by_src.get(cur_ent.entity_id, 0) > live_contract.max_node_out_degree:
                    raise GraphRagProofError("Traversed source entity breaches live tightened max_node_out_degree.")
                nxt = ent_map.get(edg.target_entity_id)
                if nxt is None or self._policy.is_token_revoked(nxt.created_by_token_id):
                    raise GraphRagProofError(f"Traversed entity '{edg.target_entity_id}' missing or token revoked.")
                live_rule = live_rules.get(edg.predicate)
                if (
                    nxt.entity_type not in live_allowed_types
                    or live_rule is None
                    or cur_ent.entity_type not in live_rule.allowed_source_types
                    or nxt.entity_type not in live_rule.allowed_target_types
                    or (not live_rule.allow_external_assertion and edg.trust_tier < GraphTrustTier.VERIFIED_SYSTEM)
                ):
                    raise GraphRagProofError(f"Traversed edge '{eid}' violates live tightened OntologySchemaContract.")
                self._assert_subjects_live(expected_tenant_id, edg.blinded_subject_generations)
                self._assert_subjects_live(expected_tenant_id, nxt.blinded_subject_generations)
                live_texts.extend((edg.summary_note, nxt.canonical_display_name, *nxt.aliases))
                visited_v.add(nxt.entity_id)
                cur_ent = nxt
            if cur_ent.entity_id != goal_low:
                raise GraphRagProofError("Traversed GraphRAG edge chain did not terminate at goal_entity_id.")
            if saved_conc:
                live_texts.append(saved_conc)
            _scan_graph_items(live_texts, registered_secrets=secrets_snap, context_label=f"GraphProofLive:{ont_low}")
        except (GraphTombstoneQuarantineError, GraphRagOntologyError) as exc:
            if isinstance(exc, GraphRagProofError):
                raise
            raise GraphRagProofError(str(exc)) from exc

        with self._lock:
            now_ms = self._now_ms_locked()
            if not (self._min_valid_graph_rag_epoch <= proof_epoch <= self._graph_rag_epoch):
                raise GraphRagProofError("GraphRAG proof invalidated by graph_rag_epoch rotation.")
            if issued_ms > now_ms or (now_ms - issued_ms) > self._max_proof_age_ms:
                raise GraphRagProofError("GraphRAG proof expired or future-dated.")

            watermark = self._evicted_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            t_consumed = self._consumed_seqs_by_tenant.get(expected_tenant_id)
            if audit_seq <= watermark:
                raise GraphRagProofError(f"Single-use GraphRAG proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and audit_seq in t_consumed:
                raise GraphRagProofError(f"Single-use GraphRAG proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT and audit_seq <= min(t_consumed):
                raise GraphRagProofError("Out-of-order proof below bounded eviction watermark rejected.")

            if consume_once:
                if t_consumed is None:
                    if len(self._consumed_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise GraphRagProofError("Maximum tracked tenants reached in proof replay cache.")
                    t_consumed = {}
                    self._consumed_seqs_by_tenant[expected_tenant_id] = t_consumed
                if len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    min_seq = min(t_consumed)
                    del t_consumed[min_seq]
                    if min_seq > watermark:
                        self._evicted_seq_watermark_by_tenant[expected_tenant_id] = min_seq
                t_consumed[audit_seq] = None

        return MappingProxyType(dict(doc))
