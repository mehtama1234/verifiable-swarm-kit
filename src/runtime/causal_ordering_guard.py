"""Phase 19 (North Star 10.0): Lamport-Vector Causal Ordering & Anti-Wormhole / Equivocation Guard.

Prevents out-of-order causal inversion (executing an effect before its causal warning or executing
a stale command after a causal cancellation), selective-omission / eclipse message dropping,
cross-session phantom-parent wormholes, and split-brain Byzantine sender equivocation:
1. Isolated Per-Agent HKDF `asig1` Causal Event Authentication (`sign_causal_event_envelope`):
   - Every event in `(tenant_id, session_id)` commits `(event_id, event_kind, sender_canonical_id,
     vector_clock, parent_event_hashes, payload_typed)` into a canonical `event_hash` signed by
     the sender's `AgentSigningCredential` over a collision-free `proposal_id` and cached
     session-epoch challenge nonce.
2. Birman-Schiper-Stephenson Vector-Clock & Parent-DAG Causal Delivery Barrier
   (`ingest_causal_event`):
   - Enforces `V_e[sender] == V_local[sender] + 1` and `forall q != sender: V_e[q] <= V_local[q]`,
     plus algebraic DAG cardinality (`|parent_event_hashes| <= sum(V_e) - 1`) and full parent-hash
     closure (`parent_event_hashes <= delivered_event_hashes`) at delivery readiness.
   - Buffers benign out-of-order network arrivals in a TTL-pruned, per-sender-quota-isolated
     holdback queue (`CausalDeliveryStatus.BUFFERED_HOLDBACK`) and drains newly unblocked causal
     descendants in deterministic topological order without letting a poisoned peer holdback entry
     grief honest deliveries.
3. `O(1)` Byzantine Sender Equivocation Slashing & Single-Use Causal Delivery Proofs
   (`runtime:causal-delivery-v1`):
   - If any participant signs two distinct `event_hash`es at the same `(session_id, sender_seq)`
     coordinate, immediately slashes & revokes the sender in `AgentIdentityBroker`, purges its
     buffered holdback entries, records a containment anomaly, and raises `CausalEquivocationError`.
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
import secrets
import threading
import time
from types import MappingProxyType
from typing import Callable
import unicodedata
import urllib.parse

from src.guards.wallet_shield import KillSwitchTrippedError, WalletShield
from src.resilience.containment import SelfHealingCoordinator
from src.runtime.swarm_consensus import AttestationVerdict
from src.security.agent_identity import (
    AgentIdentityBroker,
    AgentIdentityError,
    AgentSigningCredential,
)
from src.security.ai_firewall import FirewallBlockedError, _precheck_json_nesting_depth
from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError, KeyLifecycleError, KeyState
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


CAUSAL_DELIVERY_PROOF_PURPOSE = "runtime:causal-delivery-v1"

MAX_TRACKED_TENANTS = 256
MAX_SESSIONS_PER_TENANT = 256
MIN_PARTICIPANTS = 2
MAX_PARTICIPANTS = 32
MAX_PARENT_HASHES = 32
MAX_PAYLOAD_CHARS = 65_536
MAX_DELIVERED_HISTORY_PER_SESSION = 16_384
MAX_COORD_HISTORY_PER_SESSION = 16_384

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_KEY_NORM_RE = re.compile(r"[^a-z0-9]")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_TENANT_KEY_ALIASES = frozenset(
    {
        "tenantid",
        "tid",
        "ownertenant",
        "ownertenantid",
        "sourcetenant",
        "sourcetenantid",
        "targettenant",
        "targettenantid",
    }
)
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class CausalOrderingError(PermissionError):
    """Base fail-closed exception for causal vector-clock & parent-DAG ordering."""


class CausalEquivocationError(CausalOrderingError):
    """Raised when an agent signs two conflicting events at the same (session_id, sender_seq) coordinate."""


class CausalWormholeOrOmissionError(CausalOrderingError):
    """Raised when an event claims an impossible, cross-session, or selectively omitted parent_event_hash."""


class CausalDuplicateEventError(CausalOrderingError):
    """Raised when an already-seen causal event or stale sender coordinate is replayed."""


class CausalHoldbackOverflowError(CausalOrderingError):
    """Raised when out-of-order future events exceed per-sender or per-session holdback capacity."""


class CausalDeliveryProofError(CausalOrderingError):
    """Raised when a `runtime:causal-delivery-v1` proof is forged, stale, revoked, or replayed."""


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
            raise CausalOrderingError(f"{label} contains forbidden Unicode format/BiDi character.")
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
            raise CausalDeliveryProofError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _session_proposal_id(tenant_id: str, session_id: str) -> str:
    digest = hashlib.sha256(f"{len(tenant_id)}:{tenant_id}|{len(session_id)}:{session_id}".encode("utf-8")).hexdigest()
    return f"ce-{digest[:32]}"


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


def _scan_causal_buckets(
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
                raise CausalOrderingError(f"Unicode format/BiDi character blocked in {context_label}.")
            unq = _unquote_fixed_point(candidate_blob)
            if any(unicodedata.category(ch) == "Cf" for ch in unq):
                raise CausalOrderingError(f"URL-encoded Unicode format/BiDi character blocked in {context_label}.")
            nfkc = unicodedata.normalize("NFKC", unq)
            if (
                _detect_prompt_poisoning(candidate_blob) is not None
                or _detect_prompt_poisoning(unq) is not None
                or _detect_prompt_poisoning(nfkc) is not None
            ):
                raise CausalOrderingError(f"Prompt-injection worm blocked in {context_label}.")

            no_ws = _WS_RE.sub("", nfkc)
            low_no_ws = no_ws.lower()
            hex_collapsed = _NON_HEX_RE.sub("", low_no_ws)
            b64_collapsed = _NON_B64_RE.sub("", no_ws)

            for spat in _HIGH_CONF_SECRET_PATTERNS:
                if spat.search(nfkc):
                    raise CausalOrderingError(f"Credential pattern blocked in {context_label}.")
            for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                if sec in candidate_blob or sec in unq or sec in nfkc or sec in no_ws:
                    raise CausalOrderingError(f"Registered runtime secret blocked in {context_label}.")
                sec_hex = sec_b.hex()
                if len(sec_hex) >= 10 and (
                    sec_hex in low_no_ws
                    or sec_hex[1:-1] in low_no_ws
                    or sec_hex in hex_collapsed
                    or sec_hex[1:-1] in hex_collapsed
                ):
                    raise CausalOrderingError(f"Hex-encoded runtime secret blocked in {context_label}.")
                for bm in _b64_invariants(sec_b):
                    if bm in no_ws or bm in b64_collapsed:
                        raise CausalOrderingError(f"Base64-encoded runtime secret blocked in {context_label}.")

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
                            raise CausalOrderingError(f"Decoded Base64 runtime secret blocked in {context_label}.")
                    dec_text = dec.decode("utf-8", errors="ignore")
                    if dec_text:
                        for spat in _HIGH_CONF_SECRET_PATTERNS:
                            if spat.search(dec_text):
                                raise CausalOrderingError(
                                    f"Decoded Base64 credential pattern blocked in {context_label}."
                                )
                        if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                            raise CausalOrderingError(f"Decoded Base64 prompt worm blocked in {context_label}.")


def _freeze_and_tag_causal_payload(
    value: object,
    *,
    expected_tenant_id: str,
    key_bucket: list[str],
    val_bucket: list[str],
    kv_bucket: list[str],
    char_counter: list[int],
    depth: int = 0,
) -> tuple[object, object]:
    """Deep-freeze payload while producing a disjoint type-tagged digest representation (`bool` != `int` != `float`)."""
    if depth > 24:
        raise CausalOrderingError("Causal event payload exceeds maximum nesting depth (24).")
    if value is None:
        return None, ["null", None]
    if isinstance(value, bool):
        return value, ["bool", value]
    if _is_strict_int(value):
        return int(value), ["int", str(int(value))]
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CausalOrderingError("Non-finite float (NaN/Inf) forbidden in causal payload.")
        norm_f = 0.0 if value == 0.0 else value
        return norm_f, ["float", repr(norm_f)]
    if isinstance(value, str):
        if "\x00" in value:
            raise CausalOrderingError("NUL byte forbidden in causal payload.")
        if any(unicodedata.category(ch) == "Cf" for ch in value):
            raise CausalOrderingError("Unicode format/BiDi character forbidden in causal payload.")
        value.encode("utf-8")
        char_counter[0] += len(value)
        if char_counter[0] > MAX_PAYLOAD_CHARS:
            raise CausalOrderingError(f"Causal payload exceeds MAX_PAYLOAD_CHARS ({MAX_PAYLOAD_CHARS}).")
        val_bucket.append(value)
        kv_bucket.append(value)
        return value, ["str", value]
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        if len(value) > 512:
            raise CausalOrderingError("Sequence length in causal payload exceeds 512 items.")
        frozen_items: list[object] = []
        tagged_items: list[object] = []
        for item in value:
            f_i, t_i = _freeze_and_tag_causal_payload(
                item,
                expected_tenant_id=expected_tenant_id,
                key_bucket=key_bucket,
                val_bucket=val_bucket,
                kv_bucket=kv_bucket,
                char_counter=char_counter,
                depth=depth + 1,
            )
            frozen_items.append(f_i)
            tagged_items.append(t_i)
        return tuple(frozen_items), ["list", tagged_items]
    if isinstance(value, Mapping):
        if len(value) > 256:
            raise CausalOrderingError("Mapping size in causal payload exceeds 256 keys.")
        raw_items: list[tuple[str, object]] = []
        for k, v in value.items():
            if not isinstance(k, str) or not k or len(k) > 128 or "\x00" in k:
                raise CausalOrderingError("Causal payload mapping keys must be non-empty clean strings <= 128 chars.")
            if any(unicodedata.category(ch) == "Cf" for ch in k):
                raise CausalOrderingError("Unicode format/BiDi character forbidden in causal payload mapping key.")
            if k in ("__proto__", "constructor", "prototype"):
                raise CausalOrderingError(f"Prototype-pollution key '{k}' rejected in causal payload.")
            raw_items.append((k, v))
        raw_items.sort(key=lambda item: item[0])

        frozen_dict: dict[str, object] = {}
        tagged_pairs: list[list[object]] = []
        for k, v in raw_items:
            char_counter[0] += len(k)
            if char_counter[0] > MAX_PAYLOAD_CHARS:
                raise CausalOrderingError(f"Causal payload exceeds MAX_PAYLOAD_CHARS ({MAX_PAYLOAD_CHARS}).")
            key_bucket.append(k)
            kv_bucket.append(k)
            norm_k = _KEY_NORM_RE.sub("", k.lower())
            if norm_k in _TENANT_KEY_ALIASES or norm_k.endswith(("tenantid", "tenant")):
                if not isinstance(v, str) or not hmac.compare_digest(v, expected_tenant_id):
                    raise CausalOrderingError(
                        f"Cross-tenant or non-string tenant alias '{k}' rejected in causal event payload."
                    )
            f_v, t_v = _freeze_and_tag_causal_payload(
                v,
                expected_tenant_id=expected_tenant_id,
                key_bucket=key_bucket,
                val_bucket=val_bucket,
                kv_bucket=kv_bucket,
                char_counter=char_counter,
                depth=depth + 1,
            )
            frozen_dict[k] = f_v
            tagged_pairs.append([k, t_v])
        return MappingProxyType(frozen_dict), ["dict", tagged_pairs]
    raise CausalOrderingError(f"Unsupported value type '{type(value).__name__}' in causal payload.")


def _canonicalize_vector_clock(
    vector_clock: Mapping[str, int],
    *,
    allowed_participants: frozenset[str] | None = None,
) -> dict[str, int]:
    if not isinstance(vector_clock, Mapping) or not vector_clock:
        raise ValueError("vector_clock must be a non-empty Mapping[str, int].")
    canon: dict[str, int] = {}
    for raw_agent, seq_val in vector_clock.items():
        _validate_id(raw_agent, "vector_clock agent_id")
        if not _is_strict_int(seq_val) or int(seq_val) < 0 or int(seq_val) > 1_000_000_000:
            raise ValueError(f"vector_clock['{raw_agent}'] must be a strict non-negative integer <= 1_000_000_000.")
        folded = raw_agent.lower()
        if folded in canon:
            raise ValueError(f"Case-colliding duplicate agent '{raw_agent}' in vector_clock.")
        canon[folded] = int(seq_val)
    if allowed_participants is not None and frozenset(canon.keys()) != allowed_participants:
        raise CausalOrderingError(
            "Event vector_clock keys must match the exact registered session participant set."
        )
    return {k: canon[k] for k in sorted(canon.keys())}


def _compute_causal_digests(
    *,
    tenant_id: str,
    session_id: str,
    event_id: str,
    event_kind: str,
    sender_canonical_id: str,
    canonical_vc: Mapping[str, int],
    sorted_parents: tuple[str, ...],
    tagged_payload: object,
) -> tuple[str, str]:
    payload_sha256 = hashlib.sha256(
        json.dumps(tagged_payload, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    ).hexdigest()
    event_doc = {
        "event_id": event_id,
        "event_kind": event_kind,
        "parent_event_hashes": list(sorted_parents),
        "payload_sha256": payload_sha256,
        "sender_canonical_id": sender_canonical_id,
        "session_id": session_id,
        "tenant_id": tenant_id,
        "vector_clock": dict(canonical_vc),
    }
    event_hash = hashlib.sha256(
        json.dumps(event_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    ).hexdigest()
    return event_hash, payload_sha256


class CausalDeliveryStatus(Enum):
    DELIVERED = "DELIVERED"
    BUFFERED_HOLDBACK = "BUFFERED_HOLDBACK"


@dataclass(frozen=True)
class SignedCausalEvent:
    """HKDF `asig1`-signed multi-agent causal event envelope."""

    tenant_id: str
    session_id: str
    event_id: str
    event_kind: str
    sender_agent: str
    vector_clock: Mapping[str, int]
    parent_event_hashes: tuple[str, ...]
    payload: Mapping[str, object]
    payload_sha256: str
    event_hash: str
    signed_attestation: str


@dataclass(frozen=True)
class CausalSessionManifest:
    """Registered multi-agent causal ordering session configuration."""

    tenant_id: str
    session_id: str
    participants: frozenset[str]
    session_signing_nonce: str
    max_holdback_events: int
    holdback_ttl_ms: int
    created_at_ms: int


@dataclass(frozen=True)
class DeliveredCausalRecord:
    """Single causally ready event delivered in topological vector-clock order with single-use proof."""

    tenant_id: str
    session_id: str
    event_id: str
    event_kind: str
    sender_agent: str
    sender_seq: int
    event_hash: str
    payload_sha256: str
    frozen_payload: Mapping[str, object]
    delivered_vector_clock: Mapping[str, int]
    session_causal_tip_sha256: str
    audit_seq: int
    sealed_causal_proof: str


@dataclass(frozen=True)
class CausalIngestOutcome:
    """Result of submitting a signed causal event (immediate + unblocked cascade delivery, or holdback)."""

    status: CausalDeliveryStatus
    delivered_records: tuple[DeliveredCausalRecord, ...]
    buffered_holdback_count: int
    current_vector_clock: Mapping[str, int]


def sign_causal_event_envelope(
    *,
    sender_credential: AgentSigningCredential,
    tenant_id: str,
    session_id: str,
    event_id: str,
    event_kind: str,
    vector_clock: Mapping[str, int],
    parent_event_hashes: Sequence[str],
    payload: Mapping[str, object],
    session_signing_nonce: str,
) -> SignedCausalEvent:
    """Sign a canonical causal DAG & vector-clock envelope using an isolated `AgentSigningCredential`."""
    if not isinstance(sender_credential, AgentSigningCredential):
        raise TypeError("sender_credential must be an AgentSigningCredential.")
    _validate_tenant_id(tenant_id, "tenant_id")
    _validate_clean_str(session_id, "session_id", max_len=128)
    _validate_id(event_id, "event_id")
    _validate_id(event_kind, "event_kind")
    if not isinstance(payload, Mapping):
        raise TypeError("payload must be a Mapping.")
    if isinstance(parent_event_hashes, (str, bytes)) or not isinstance(parent_event_hashes, Sequence):
        raise TypeError("parent_event_hashes must be a sequence of 64-char SHA-256 hex digests.")
    if len(parent_event_hashes) > MAX_PARENT_HASHES:
        raise ValueError(f"parent_event_hashes cannot exceed {MAX_PARENT_HASHES} digests.")

    unique_parents: set[str] = set()
    for ph in parent_event_hashes:
        if not _is_hex64(ph):
            raise ValueError("Every parent_event_hash must be canonical 64-char lowercase SHA-256 hex.")
        unique_parents.add(ph)
    sorted_parents = tuple(sorted(unique_parents))

    canon_vc = _canonicalize_vector_clock(vector_clock)
    sender_canon = sender_credential.agent_id.lower()
    if sender_canon not in canon_vc or canon_vc[sender_canon] <= 0:
        raise ValueError("vector_clock[sender] must be a positive strict integer >= 1.")

    total_past = sum(canon_vc.values()) - 1
    if total_past >= 1 and len(sorted_parents) == 0:
        raise CausalWormholeOrOmissionError(
            "Non-root causal event (sum(vector_clock) > 1) must declare at least 1 parent_event_hash."
        )

    frozen_payload, tagged_payload = _freeze_and_tag_causal_payload(
        payload,
        expected_tenant_id=tenant_id,
        key_bucket=[],
        val_bucket=[],
        kv_bucket=[],
        char_counter=[0],
    )
    assert isinstance(frozen_payload, Mapping)
    event_hash, payload_sha256 = _compute_causal_digests(
        tenant_id=tenant_id,
        session_id=session_id,
        event_id=event_id,
        event_kind=event_kind,
        sender_canonical_id=sender_canon,
        canonical_vc=canon_vc,
        sorted_parents=sorted_parents,
        tagged_payload=tagged_payload,
    )
    proposal_id = _session_proposal_id(tenant_id, session_id)
    summary = f"causal-v1|{tenant_id}|{session_id}|{event_id}"[:512]
    signed_att = sender_credential.sign_proposal_attestation(
        proposal_id=proposal_id,
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=event_hash,
        proof_bundle_sha256=payload_sha256,
        challenge_nonce=session_signing_nonce,
        evidence_summary=summary,
    )
    return SignedCausalEvent(
        tenant_id=tenant_id,
        session_id=session_id,
        event_id=event_id,
        event_kind=event_kind,
        sender_agent=sender_credential.agent_id,
        vector_clock=MappingProxyType(canon_vc),
        parent_event_hashes=sorted_parents,
        payload=frozen_payload,
        payload_sha256=payload_sha256,
        event_hash=event_hash,
        signed_attestation=signed_att,
    )


@dataclass
class _BufferedHoldbackEntry:
    signed_event: SignedCausalEvent
    sender_canonical_id: str
    canonical_vc: dict[str, int]
    frozen_payload: Mapping[str, object]
    expires_at_ms: int


class _MutableCausalSession:
    def __init__(
        self,
        *,
        tenant_id: str,
        session_id: str,
        participants: frozenset[str],
        proposal_id: str,
        signing_nonce: str,
        max_holdback_events: int,
        holdback_ttl_ms: int,
        created_at_ms: int,
    ) -> None:
        self.tenant_id = tenant_id
        self.session_id = session_id
        self.participants = participants
        self.proposal_id = proposal_id
        self.signing_nonce = signing_nonce
        self.previous_signing_nonce: str | None = None
        self.max_holdback_events = max_holdback_events
        self.holdback_ttl_ms = holdback_ttl_ms
        self.created_at_ms = created_at_ms
        self.last_activity_ms = created_at_ms
        self.delivered_vc: dict[str, int] = {p: 0 for p in sorted(participants)}
        self.delivered_event_hashes: OrderedDict[str, int] = OrderedDict()
        # Pin the latest delivered event hash per participant (<= 32) so active causal tips never evict!
        self.latest_delivered_hash_by_sender: dict[str, str] = {}
        self.seen_event_ids: OrderedDict[str, str] = OrderedDict()
        # (sender_canonical_id, sender_seq) -> event_hash for O(1) equivocation detection!
        self.seen_sender_coords: OrderedDict[tuple[str, int], str] = OrderedDict()
        self.holdback_queue: dict[str, _BufferedHoldbackEntry] = {}
        self.causal_tip_sha256: str = "0" * 64


class ByzantineCausalOrderingGuard:
    """Enforces Birman-Schiper-Stephenson causal ordering, parent-DAG closure & equivocation slashing."""

    OP_COST_MICROS = 30

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        identity_broker: AgentIdentityBroker,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        clock: Callable[[], int | float] | None = None,
    ) -> None:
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
        if not isinstance(containment, SelfHealingCoordinator):
            raise TypeError("containment must be a SelfHealingCoordinator.")
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._identity = identity_broker
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._clock = clock

        self._lock = threading.Lock()
        self._last_now_ms: int = 0
        self._registered_secrets: list[str] = []
        self._sessions: OrderedDict[str, OrderedDict[str, _MutableCausalSession]] = OrderedDict()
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
            raise KeyLifecycleError("ByzantineCausalOrderingGuard requires an ACTIVE key in CryptoAgileKeyRing.")

    def _ensure_session_nonce_locked(self, sess: _MutableCausalSession) -> str:
        if self._identity.is_challenge_nonce_active(
            challenge_nonce=sess.signing_nonce,
            expected_proposal_id=sess.proposal_id,
        ):
            return sess.signing_nonce
        sess.previous_signing_nonce = sess.signing_nonce
        sess.signing_nonce = self._identity.issue_challenge_nonce(
            proposal_id=sess.proposal_id,
            ttl_seconds=900,
        )
        return sess.signing_nonce

    def open_causal_session(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        participant_agents: Sequence[str],
        max_holdback_events: int = 64,
        holdback_ttl_ms: int = 30_000,
    ) -> CausalSessionManifest:
        """Open a causal vector-clock session across registered, unrevoked `AgentIdentityBroker` agents."""
        _validate_tenant_id(expected_tenant_id)
        _validate_clean_str(session_id, "session_id", max_len=128)
        if isinstance(participant_agents, (str, bytes)) or not isinstance(participant_agents, Sequence):
            raise TypeError("participant_agents must be a sequence of agent_id strings.")
        if not _is_strict_int(max_holdback_events) or not (4 <= max_holdback_events <= 512):
            raise ValueError("max_holdback_events must be a strict integer in 4..512.")
        if not _is_strict_int(holdback_ttl_ms) or not (500 <= holdback_ttl_ms <= 600_000):
            raise ValueError("holdback_ttl_ms must be a strict integer in 500..600_000.")

        canon_participants: set[str] = set()
        raw_participants: list[str] = []
        for aid in participant_agents:
            _validate_id(aid, "participant agent_id")
            folded = aid.lower()
            if folded in canon_participants:
                raise ValueError(f"Duplicate or case-colliding participant '{aid}' in causal session.")
            canon_participants.add(folded)
            raw_participants.append(aid)

        if not (MIN_PARTICIPANTS <= len(canon_participants) <= MAX_PARTICIPANTS):
            raise ValueError(f"participant_agents must contain {MIN_PARTICIPANTS}..{MAX_PARTICIPANTS} distinct agents.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="causal:manage",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_causal_buckets(
                ([claims.subject, session_id, *raw_participants],),
                registered_secrets=secrets_snap,
                context_label="causal session registration",
            )

            for aid in raw_participants:
                if not self._identity.is_agent_registered(aid):
                    raise CausalOrderingError(
                        f"Participant '{aid}' must be actively registered and unrevoked in AgentIdentityBroker."
                    )

            proposal_id = _session_proposal_id(claims.tenant_id, session_id)
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                t_map = self._sessions.get(claims.tenant_id)
                if t_map is None:
                    if len(self._sessions) >= MAX_TRACKED_TENANTS:
                        raise CausalOrderingError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                    t_map = OrderedDict()
                    self._sessions[claims.tenant_id] = t_map
                if session_id in t_map:
                    raise CausalOrderingError(
                        f"Causal session '{session_id}' already exists in tenant '{claims.tenant_id}'."
                    )
                if len(t_map) >= MAX_SESSIONS_PER_TENANT:
                    for old_sid, old_sess in list(t_map.items()):
                        self._prune_expired_holdback_locked(old_sess, now_ms)
                        if not old_sess.holdback_queue and (now_ms - old_sess.last_activity_ms) >= old_sess.holdback_ttl_ms:
                            t_map.pop(old_sid, None)
                            break
                if len(t_map) >= MAX_SESSIONS_PER_TENANT:
                    raise CausalOrderingError(f"Per-tenant causal session limit ({MAX_SESSIONS_PER_TENANT}) reached.")

                nonce = self._identity.issue_challenge_nonce(proposal_id=proposal_id, ttl_seconds=900)
                frozen_parts = frozenset(canon_participants)
                sess = _MutableCausalSession(
                    tenant_id=claims.tenant_id,
                    session_id=session_id,
                    participants=frozen_parts,
                    proposal_id=proposal_id,
                    signing_nonce=nonce,
                    max_holdback_events=max_holdback_events,
                    holdback_ttl_ms=holdback_ttl_ms,
                    created_at_ms=now_ms,
                )
                t_map[session_id] = sess
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="CAUSAL_SESSION_OPENED",
                    details={
                        "holdback_ttl_ms": holdback_ttl_ms,
                        "max_holdback_events": max_holdback_events,
                        "participants": sorted(frozen_parts),
                        "session_id": session_id,
                    },
                )
            settle(self.OP_COST_MICROS)
            return CausalSessionManifest(
                tenant_id=claims.tenant_id,
                session_id=session_id,
                participants=frozen_parts,
                session_signing_nonce=nonce,
                max_holdback_events=max_holdback_events,
                holdback_ttl_ms=holdback_ttl_ms,
                created_at_ms=now_ms,
            )

    def close_causal_session(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
    ) -> None:
        """Close a completed causal session and reclaim its per-tenant session slot."""
        _validate_tenant_id(expected_tenant_id)
        _validate_clean_str(session_id, "session_id", max_len=128)
        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="causal:manage",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                t_map = self._sessions.get(claims.tenant_id)
                removed = None if t_map is None else t_map.pop(session_id, None)
                if removed is None:
                    raise CausalOrderingError(f"Unknown causal session '{session_id}' in tenant '{claims.tenant_id}'.")
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="CAUSAL_SESSION_CLOSED",
                    details={
                        "final_causal_tip_sha256": removed.causal_tip_sha256,
                        "final_vector_clock": dict(removed.delivered_vc),
                        "session_id": session_id,
                    },
                )
            settle(self.OP_COST_MICROS)

    def get_session_signing_nonce(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
    ) -> str:
        """Return (or transparently refresh on TTL expiry) the active single-slot causal signing nonce."""
        _validate_tenant_id(expected_tenant_id)
        _validate_clean_str(session_id, "session_id", max_len=128)
        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="causal:deliver",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                t_map = self._sessions.get(claims.tenant_id)
                sess = None if t_map is None else t_map.get(session_id)
                if sess is None:
                    raise CausalOrderingError(f"Unknown causal session '{session_id}' in tenant '{claims.tenant_id}'.")
                nonce = self._ensure_session_nonce_locked(sess)
            settle(self.OP_COST_MICROS)
            return nonce

    @staticmethod
    def _prune_expired_holdback_locked(sess: _MutableCausalSession, now_ms: int) -> None:
        for ev_hash, hb in list(sess.holdback_queue.items()):
            if now_ms >= hb.expires_at_ms:
                # Reclaim holdback buffer slot, NEVER erase seen_sender_coords (preserves post-TTL equivocation slashing
                # while permitting honest retransmission of the identical event_hash if still undelivered)!
                sess.holdback_queue.pop(ev_hash, None)

    @staticmethod
    def _is_vector_ready(canonical_vc: Mapping[str, int], sender_canon: str, local_vc: Mapping[str, int]) -> bool:
        if canonical_vc[sender_canon] != local_vc[sender_canon] + 1:
            return False
        for peer, seq in canonical_vc.items():
            if peer != sender_canon and seq > local_vc[peer]:
                return False
        return True

    @staticmethod
    def _evict_oldest_historical_coord_locked(sess: _MutableCausalSession) -> None:
        if len(sess.seen_sender_coords) < MAX_COORD_HISTORY_PER_SESSION:
            return
        for c_key in list(sess.seen_sender_coords.keys()):
            s_id, s_seq = c_key
            if s_seq < sess.delivered_vc.get(s_id, 0):
                sess.seen_sender_coords.pop(c_key, None)
                return
        sess.seen_sender_coords.popitem(last=False)

    def _deliver_single_event_locked(
        self,
        *,
        sess: _MutableCausalSession,
        signed_event: SignedCausalEvent,
        sender_canon: str,
        canonical_vc: Mapping[str, int],
        frozen_payload: Mapping[str, object],
        actor_subject: str,
        now_ms: int,
    ) -> DeliveredCausalRecord:
        sender_seq = canonical_vc[sender_canon]
        sess.delivered_vc[sender_canon] = sender_seq
        sess.latest_delivered_hash_by_sender[sender_canon] = signed_event.event_hash
        sess.last_activity_ms = now_ms
        if len(sess.delivered_event_hashes) >= MAX_DELIVERED_HISTORY_PER_SESSION:
            pinned_tips = set(sess.latest_delivered_hash_by_sender.values())
            evicted_any = False
            for old_h in list(sess.delivered_event_hashes.keys()):
                if old_h not in pinned_tips:
                    sess.delivered_event_hashes.pop(old_h, None)
                    evicted_any = True
                    break
            if not evicted_any:
                sess.delivered_event_hashes.popitem(last=False)
        sess.delivered_event_hashes[signed_event.event_hash] = now_ms

        next_tip = hashlib.sha256(
            f"causal-tip-v1|{sess.causal_tip_sha256}|{signed_event.event_hash}".encode("utf-8")
        ).hexdigest()
        sess.causal_tip_sha256 = next_tip
        vc_snap = dict(sess.delivered_vc)
        proof_nonce = secrets.token_hex(16)

        entry = self._audit.append(
            tenant_id=sess.tenant_id,
            actor=actor_subject,
            action="CAUSAL_EVENT_DELIVERED",
            details={
                "delivered_vector_clock": vc_snap,
                "event_hash": signed_event.event_hash,
                "event_id": signed_event.event_id,
                "event_kind": signed_event.event_kind,
                "parent_event_hashes": list(signed_event.parent_event_hashes),
                "payload_sha256": signed_event.payload_sha256,
                "proof_nonce": proof_nonce,
                "sender_agent": signed_event.sender_agent,
                "sender_seq": sender_seq,
                "session_causal_tip_sha256": next_tip,
                "session_id": sess.session_id,
            },
        )
        proof_doc = {
            "actor_subject": actor_subject,
            "audit_entry_hash": entry.entry_hash,
            "audit_seq": entry.seq,
            "delivered_vector_clock": vc_snap,
            "event_hash": signed_event.event_hash,
            "event_id": signed_event.event_id,
            "event_kind": signed_event.event_kind,
            "issued_at_ms": now_ms,
            "parent_event_hashes": list(signed_event.parent_event_hashes),
            "payload_sha256": signed_event.payload_sha256,
            "proof_nonce": proof_nonce,
            "sender_agent": signed_event.sender_agent,
            "sender_seq": sender_seq,
            "session_causal_tip_sha256": next_tip,
            "session_id": sess.session_id,
            "tenant_id": sess.tenant_id,
        }
        sealed_proof = self._keyring.seal(
            purpose=CAUSAL_DELIVERY_PROOF_PURPOSE,
            payload=json.dumps(
                proof_doc,
                separators=(",", ":"),
                sort_keys=True,
                allow_nan=False,
            ).encode("utf-8"),
        )
        return DeliveredCausalRecord(
            tenant_id=sess.tenant_id,
            session_id=sess.session_id,
            event_id=signed_event.event_id,
            event_kind=signed_event.event_kind,
            sender_agent=signed_event.sender_agent,
            sender_seq=sender_seq,
            event_hash=signed_event.event_hash,
            payload_sha256=signed_event.payload_sha256,
            frozen_payload=frozen_payload,
            delivered_vector_clock=MappingProxyType(vc_snap),
            session_causal_tip_sha256=next_tip,
            audit_seq=entry.seq,
            sealed_causal_proof=sealed_proof,
        )

    def ingest_causal_event(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        signed_event: SignedCausalEvent,
    ) -> CausalIngestOutcome:
        """Authenticate `asig1` causal event, slash equivocators, enforce parent-DAG closure, and deliver/holdback."""
        _validate_tenant_id(expected_tenant_id)
        _validate_clean_str(session_id, "session_id", max_len=128)
        if not isinstance(signed_event, SignedCausalEvent):
            raise TypeError("signed_event must be a SignedCausalEvent.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="causal:deliver",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            if signed_event.tenant_id != claims.tenant_id or signed_event.session_id != session_id:
                raise CausalOrderingError("SignedCausalEvent tenant_id or session_id mismatch.")
            _validate_id(signed_event.event_id, "signed_event.event_id")
            _validate_id(signed_event.event_kind, "signed_event.event_kind")
            _validate_id(signed_event.sender_agent, "signed_event.sender_agent")
            if not _is_hex64(signed_event.event_hash) or not _is_hex64(signed_event.payload_sha256):
                raise CausalOrderingError("SignedCausalEvent missing canonical 64-char SHA-256 digests.")
            if (
                isinstance(signed_event.parent_event_hashes, (str, bytes))
                or not isinstance(signed_event.parent_event_hashes, Sequence)
                or len(signed_event.parent_event_hashes) > MAX_PARENT_HASHES
            ):
                raise CausalOrderingError("Invalid parent_event_hashes on SignedCausalEvent.")

            unique_parents: set[str] = set()
            for ph in signed_event.parent_event_hashes:
                if not _is_hex64(ph):
                    raise CausalOrderingError("Every parent_event_hash must be canonical 64-char lowercase hex.")
                unique_parents.add(ph)
            if len(unique_parents) != len(signed_event.parent_event_hashes):
                raise CausalOrderingError("Duplicate parent_event_hashes rejected.")
            sorted_parents = tuple(sorted(unique_parents))
            if tuple(signed_event.parent_event_hashes) != sorted_parents:
                raise CausalOrderingError("parent_event_hashes must be canonically sorted.")

            key_bucket: list[str] = []
            val_bucket: list[str] = []
            kv_bucket: list[str] = []
            frozen_payload, tagged_payload = _freeze_and_tag_causal_payload(
                signed_event.payload,
                expected_tenant_id=claims.tenant_id,
                key_bucket=key_bucket,
                val_bucket=val_bucket,
                kv_bucket=kv_bucket,
                char_counter=[0],
            )
            assert isinstance(frozen_payload, Mapping)

            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_causal_buckets(
                (
                    [
                        claims.subject,
                        session_id,
                        signed_event.event_id,
                        signed_event.event_kind,
                        signed_event.sender_agent,
                    ],
                    key_bucket,
                    val_bucket,
                    kv_bucket,
                ),
                registered_secrets=secrets_snap,
                context_label="causal event payload",
            )

            with self._lock:
                t_map = self._sessions.get(claims.tenant_id)
                sess_snap = None if t_map is None else t_map.get(session_id)
                if sess_snap is None:
                    raise CausalOrderingError(f"Causal session '{session_id}' is not open in tenant '{claims.tenant_id}'.")
                participants_snap = sess_snap.participants
                proposal_id = sess_snap.proposal_id
                active_nonce = sess_snap.signing_nonce
                prev_nonce = sess_snap.previous_signing_nonce

            canon_vc = _canonicalize_vector_clock(
                signed_event.vector_clock,
                allowed_participants=participants_snap,
            )
            sender_canon = signed_event.sender_agent.lower()
            if sender_canon not in participants_snap:
                raise CausalOrderingError(
                    f"Sender '{signed_event.sender_agent}' is not a registered participant of session '{session_id}'."
                )
            sender_seq = canon_vc[sender_canon]
            if sender_seq <= 0:
                raise CausalOrderingError("Sender vector_clock coordinate must be >= 1.")

            # Recompute canonical digests & verify AgentIdentityBroker HKDF signature BEFORE touching session state!
            expected_event_hash, expected_payload_sha = _compute_causal_digests(
                tenant_id=claims.tenant_id,
                session_id=session_id,
                event_id=signed_event.event_id,
                event_kind=signed_event.event_kind,
                sender_canonical_id=sender_canon,
                canonical_vc=canon_vc,
                sorted_parents=sorted_parents,
                tagged_payload=tagged_payload,
            )
            if not hmac.compare_digest(signed_event.payload_sha256, expected_payload_sha) or not hmac.compare_digest(
                signed_event.event_hash, expected_event_hash
            ):
                self._containment.record_tenant_anomaly(claims.tenant_id, f"TamperedCausalEventHash:{session_id}")
                raise CausalOrderingError("SignedCausalEvent digest does not match canonical recomputed content.")

            verified_att = None
            last_att_exc: AgentIdentityError | None = None
            candidate_nonces = [active_nonce]
            if prev_nonce is not None and prev_nonce != active_nonce:
                candidate_nonces.append(prev_nonce)
            for cand_nonce in candidate_nonces:
                try:
                    verified_att = self._identity.verify_agent_attestation(
                        signed_attestation=signed_event.signed_attestation,
                        expected_proposal_id=proposal_id,
                        expected_challenge_nonce=cand_nonce,
                        reject_consumed=False,
                    )
                    break
                except AgentIdentityError as exc:
                    last_att_exc = exc

            if verified_att is None:
                any_nonce_active = any(
                    self._identity.is_challenge_nonce_active(
                        challenge_nonce=cn,
                        expected_proposal_id=proposal_id,
                    )
                    for cn in candidate_nonces
                )
                if any_nonce_active or self._identity.is_agent_revoked(signed_event.sender_agent):
                    self._containment.record_tenant_anomaly(claims.tenant_id, f"InvalidCausalSignature:{sender_canon}")
                raise CausalOrderingError(
                    f"Causal event HKDF signature verification failed: {last_att_exc}"
                ) from last_att_exc

            if (
                verified_att.canonical_agent_id != sender_canon
                or verified_att.verdict != AttestationVerdict.APPROVE
                or not hmac.compare_digest(verified_att.artifact_sha256, expected_event_hash)
                or not hmac.compare_digest(verified_att.proof_bundle_sha256, expected_payload_sha)
            ):
                self._containment.record_tenant_anomaly(claims.tenant_id, f"SpoofedCausalSender:{sender_canon}")
                raise CausalOrderingError("Causal event attestation claims do not match envelope sender or hashes.")

            # Algebraic parent-DAG cardinality & non-root parent non-emptiness checks!
            total_causal_past = sum(canon_vc.values()) - 1
            if len(sorted_parents) > total_causal_past:
                self._containment.record_tenant_anomaly(claims.tenant_id, f"CausalPhantomParentCardinality:{session_id}")
                raise CausalWormholeOrOmissionError(
                    f"Causal wormhole blocked: event '{signed_event.event_id}' declares {len(sorted_parents)} "
                    f"parent_event_hashes with only {total_causal_past} total causal ancestors in vector_clock!"
                )
            if total_causal_past >= 1 and len(sorted_parents) == 0:
                self._containment.record_tenant_anomaly(claims.tenant_id, f"CausalMissingParentOnNonRoot:{session_id}")
                raise CausalWormholeOrOmissionError(
                    f"Causal omission blocked: non-root event '{signed_event.event_id}' (causal past={total_causal_past}) "
                    f"omitted all parent_event_hashes!"
                )
            if expected_event_hash in unique_parents:
                raise CausalWormholeOrOmissionError("Self-referential parent_event_hash cycle rejected.")

            anomaly_reason: str | None = None
            anomaly_exc: CausalOrderingError | None = None
            deferred_anomalies: list[str] = []

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                t_map2 = self._sessions.get(claims.tenant_id)
                sess = None if t_map2 is None else t_map2.get(session_id)
                if sess is None:
                    raise CausalOrderingError(f"Causal session '{session_id}' not found.")

                self._prune_expired_holdback_locked(sess, now_ms)
                pinned_tips = set(sess.latest_delivered_hash_by_sender.values())

                # 1. O(1) Byzantine Sender Equivocation & Duplicate Detection (persists across holdback TTL expiry!)
                coord = (sender_canon, sender_seq)
                existing_coord_hash = sess.seen_sender_coords.get(coord)
                is_expired_holdback_retransmit = False
                if existing_coord_hash is not None:
                    if hmac.compare_digest(existing_coord_hash, expected_event_hash):
                        if (
                            expected_event_hash in sess.delivered_event_hashes
                            or expected_event_hash in pinned_tips
                            or expected_event_hash in sess.holdback_queue
                            or sender_seq <= sess.delivered_vc[sender_canon]
                        ):
                            raise CausalDuplicateEventError(
                                f"Duplicate causal event at coordinate ({sender_canon}, {sender_seq}) rejected."
                            )
                        is_expired_holdback_retransmit = True
                    else:
                        # Same sender signed TWO DIFFERENT event hashes at the exact same (session_id, sender_seq)!
                        self._identity.revoke_agent(signed_event.sender_agent)
                        for hb_hash, hb_entry in list(sess.holdback_queue.items()):
                            if hb_entry.sender_canonical_id == sender_canon:
                                sess.holdback_queue.pop(hb_hash, None)
                        self._audit.append(
                            tenant_id=claims.tenant_id,
                            actor=claims.subject,
                            action="CAUSAL_EQUIVOCATION_SLASHED",
                            details={
                                "conflicting_event_hash": expected_event_hash,
                                "original_event_hash": existing_coord_hash,
                                "revoked_sender": signed_event.sender_agent,
                                "sender_seq": sender_seq,
                                "session_id": session_id,
                            },
                        )
                        anomaly_reason = f"CausalEquivocationSlashed:{sender_canon}:seq={sender_seq}"
                        anomaly_exc = CausalEquivocationError(
                            f"Byzantine equivocation detected & slashed: '{signed_event.sender_agent}' signed two "
                            f"conflicting events at coordinate ({session_id}, {sender_seq})!"
                        )

                if anomaly_exc is None:
                    existing_id_hash = sess.seen_event_ids.get(signed_event.event_id)
                    if existing_id_hash is not None and not (
                        is_expired_holdback_retransmit and hmac.compare_digest(existing_id_hash, expected_event_hash)
                    ):
                        raise CausalDuplicateEventError(
                            f"Event ID '{signed_event.event_id}' was already used in session '{session_id}'."
                        )
                    if sender_seq <= sess.delivered_vc[sender_canon]:
                        raise CausalDuplicateEventError(
                            f"Stale sender vector coordinate ({sender_seq} <= {sess.delivered_vc[sender_canon]}) rejected."
                        )

                    # Check whether event is immediately vector-ready or must enter holdback
                    is_ready = self._is_vector_ready(canon_vc, sender_canon, sess.delivered_vc)
                    if is_ready:
                        missing_parents = [
                            p
                            for p in sorted_parents
                            if p not in sess.delivered_event_hashes and p not in pinned_tips
                        ]
                        if missing_parents:
                            anomaly_reason = f"CausalParentWormholeOrEclipse:{session_id}:{signed_event.event_id}"
                            anomaly_exc = CausalWormholeOrOmissionError(
                                f"Causal wormhole / selective omission blocked on '{signed_event.event_id}': "
                                f"vector clock is ready, but parent_event_hash '{missing_parents[0]}' was never delivered!"
                            )
                        else:
                            if coord not in sess.seen_sender_coords:
                                self._evict_oldest_historical_coord_locked(sess)
                                sess.seen_sender_coords[coord] = expected_event_hash
                            if signed_event.event_id not in sess.seen_event_ids:
                                if len(sess.seen_event_ids) >= MAX_COORD_HISTORY_PER_SESSION:
                                    sess.seen_event_ids.popitem(last=False)
                                sess.seen_event_ids[signed_event.event_id] = expected_event_hash

                            delivered_list: list[DeliveredCausalRecord] = [
                                self._deliver_single_event_locked(
                                    sess=sess,
                                    signed_event=signed_event,
                                    sender_canon=sender_canon,
                                    canonical_vc=canon_vc,
                                    frozen_payload=frozen_payload,
                                    actor_subject=claims.subject,
                                    now_ms=now_ms,
                                )
                            ]

                            # Cascading topological drain of any unblocked holdback events!
                            progressed = True
                            while progressed and sess.holdback_queue:
                                progressed = False
                                live_tips = set(sess.latest_delivered_hash_by_sender.values())
                                ordered_hb = sorted(
                                    sess.holdback_queue.values(),
                                    key=lambda item: (
                                        sum(item.canonical_vc.values()),
                                        item.sender_canonical_id,
                                        item.signed_event.event_id,
                                    ),
                                )
                                for hb_item in ordered_hb:
                                    if self._identity.is_agent_revoked(hb_item.signed_event.sender_agent):
                                        sess.holdback_queue.pop(hb_item.signed_event.event_hash, None)
                                        continue
                                    if self._is_vector_ready(
                                        hb_item.canonical_vc,
                                        hb_item.sender_canonical_id,
                                        sess.delivered_vc,
                                    ):
                                        sess.holdback_queue.pop(hb_item.signed_event.event_hash, None)
                                        hb_missing = [
                                            p
                                            for p in hb_item.signed_event.parent_event_hashes
                                            if p not in sess.delivered_event_hashes and p not in live_tips
                                        ]
                                        if hb_missing:
                                            # Quarantine poisoned peer holdback event without griefing honest delivery!
                                            self._audit.append(
                                                tenant_id=claims.tenant_id,
                                                actor=claims.subject,
                                                action="CAUSAL_HOLDBACK_WORMHOLE_DROPPED",
                                                details={
                                                    "event_hash": hb_item.signed_event.event_hash,
                                                    "event_id": hb_item.signed_event.event_id,
                                                    "missing_parent_hash": hb_missing[0],
                                                    "sender_agent": hb_item.signed_event.sender_agent,
                                                    "session_id": session_id,
                                                },
                                            )
                                            deferred_anomalies.append(
                                                f"HoldbackWormholeDropped:{hb_item.sender_canonical_id}"
                                            )
                                            continue
                                        delivered_list.append(
                                            self._deliver_single_event_locked(
                                                sess=sess,
                                                signed_event=hb_item.signed_event,
                                                sender_canon=hb_item.sender_canonical_id,
                                                canonical_vc=hb_item.canonical_vc,
                                                frozen_payload=hb_item.frozen_payload,
                                                actor_subject=claims.subject,
                                                now_ms=now_ms,
                                            )
                                        )
                                        progressed = True
                                        break

                            vc_out = MappingProxyType(dict(sess.delivered_vc))
                            hb_rem = len(sess.holdback_queue)
                    else:
                        # Out-of-order future arrival -> enforce per-sender & per-session holdback caps!
                        per_sender_cap = max(2, sess.max_holdback_events // max(1, len(sess.participants)))
                        sender_buffered = sum(
                            1 for item in sess.holdback_queue.values() if item.sender_canonical_id == sender_canon
                        )
                        if sender_buffered >= per_sender_cap or len(sess.holdback_queue) >= sess.max_holdback_events:
                            raise CausalHoldbackOverflowError(
                                f"Causal holdback capacity exceeded for sender '{signed_event.sender_agent}' "
                                f"in session '{session_id}'."
                            )
                        sess.last_activity_ms = now_ms
                        if coord not in sess.seen_sender_coords:
                            self._evict_oldest_historical_coord_locked(sess)
                            sess.seen_sender_coords[coord] = expected_event_hash
                        if signed_event.event_id not in sess.seen_event_ids:
                            if len(sess.seen_event_ids) >= MAX_COORD_HISTORY_PER_SESSION:
                                sess.seen_event_ids.popitem(last=False)
                            sess.seen_event_ids[signed_event.event_id] = expected_event_hash
                        sess.holdback_queue[expected_event_hash] = _BufferedHoldbackEntry(
                            signed_event=signed_event,
                            sender_canonical_id=sender_canon,
                            canonical_vc=canon_vc,
                            frozen_payload=frozen_payload,
                            expires_at_ms=now_ms + sess.holdback_ttl_ms,
                        )
                        delivered_list = []
                        vc_out = MappingProxyType(dict(sess.delivered_vc))
                        hb_rem = len(sess.holdback_queue)

            for def_anom in deferred_anomalies:
                self._containment.record_tenant_anomaly(claims.tenant_id, def_anom)

            if anomaly_exc is not None:
                assert anomaly_reason is not None
                self._containment.record_tenant_anomaly(claims.tenant_id, anomaly_reason)
                raise anomaly_exc

            settle(self.OP_COST_MICROS)
            status = CausalDeliveryStatus.DELIVERED if delivered_list else CausalDeliveryStatus.BUFFERED_HOLDBACK
            return CausalIngestOutcome(
                status=status,
                delivered_records=tuple(delivered_list),
                buffered_holdback_count=hb_rem,
                current_vector_clock=vc_out,
            )

    def verify_causal_delivery_proof(
        self,
        *,
        sealed_causal_proof: str,
        expected_tenant_id: str,
        expected_session_id: str,
        expected_event_id: str,
        expected_event_hash: str,
        enforce_live_sender_unrevoked: bool = True,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `runtime:causal-delivery-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_clean_str(expected_session_id, "expected_session_id", max_len=128)
        _validate_id(expected_event_id, "expected_event_id")
        if not _is_hex64(expected_event_hash):
            raise ValueError("expected_event_hash must be canonical 64-char lowercase SHA-256 hex.")
        if not isinstance(enforce_live_sender_unrevoked, bool) or not isinstance(consume_once, bool):
            raise TypeError("enforce_live_sender_unrevoked and consume_once must be bools.")
        if not isinstance(sealed_causal_proof, str) or not sealed_causal_proof or len(sealed_causal_proof) > 16_384:
            raise CausalDeliveryProofError("sealed_causal_proof must be a non-empty bounded string.")

        self._ensure_active_key()
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_causal_proof,
                expected_purpose=CAUSAL_DELIVERY_PROOF_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 32)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, ValueError, UnicodeDecodeError) as exc:
            raise CausalDeliveryProofError(f"Invalid or forged causal delivery proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise CausalDeliveryProofError("Causal delivery proof payload must be a JSON object.")

        if (
            doc.get("tenant_id") != expected_tenant_id
            or doc.get("session_id") != expected_session_id
            or doc.get("event_id") != expected_event_id
            or not _is_hex64(doc.get("event_hash"))
            or not hmac.compare_digest(str(doc.get("event_hash")), expected_event_hash)
        ):
            raise CausalDeliveryProofError("Causal delivery proof header claim mismatch.")

        audit_seq = doc.get("audit_seq")
        audit_hash = doc.get("audit_entry_hash")
        proof_nonce = doc.get("proof_nonce")
        sender_agent = doc.get("sender_agent")
        if (
            not _is_strict_int(audit_seq)
            or int(audit_seq) <= 0
            or not _is_hex64(audit_hash)
            or not isinstance(proof_nonce, str)
            or len(proof_nonce) < 16
            or not isinstance(sender_agent, str)
            or not _ID_RE.match(sender_agent)
        ):
            raise CausalDeliveryProofError("Causal delivery proof missing valid audit anchor or sender_agent.")

        if enforce_live_sender_unrevoked and self._identity.is_agent_revoked(sender_agent):
            raise CausalDeliveryProofError(
                f"Sender '{sender_agent}' was revoked after causal delivery proof issuance."
            )

        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise CausalDeliveryProofError(f"Audit ledger tamper detected during causal proof check: {exc}") from exc
        idx = int(audit_seq) - 1
        if idx < 0 or idx >= len(entries):
            raise CausalDeliveryProofError("Causal delivery proof audit_seq not present in ledger.")
        ledger_entry = entries[idx]
        if (
            ledger_entry.seq != int(audit_seq)
            or not hmac.compare_digest(ledger_entry.entry_hash, str(audit_hash))
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.actor != doc.get("actor_subject")
            or ledger_entry.action != "CAUSAL_EVENT_DELIVERED"
        ):
            raise CausalDeliveryProofError("Causal delivery proof does not match ledger entry header.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 32)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ValueError) as exc:
            raise CausalDeliveryProofError(f"Invalid anchored ledger details on causal proof: {exc}") from exc

        if (
            ledger_details.get("proof_nonce") != proof_nonce
            or ledger_details.get("session_id") != expected_session_id
            or ledger_details.get("event_id") != expected_event_id
            or ledger_details.get("event_kind") != doc.get("event_kind")
            or ledger_details.get("event_hash") != expected_event_hash
            or ledger_details.get("payload_sha256") != doc.get("payload_sha256")
            or ledger_details.get("sender_agent") != sender_agent
            or ledger_details.get("sender_seq") != doc.get("sender_seq")
            or ledger_details.get("parent_event_hashes") != doc.get("parent_event_hashes")
            or ledger_details.get("delivered_vector_clock") != doc.get("delivered_vector_clock")
            or ledger_details.get("session_causal_tip_sha256") != doc.get("session_causal_tip_sha256")
        ):
            raise CausalDeliveryProofError("Causal delivery proof details do not match anchored ledger payload.")

        seq_int = int(audit_seq)
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if seq_int <= self._evicted_proof_seq_watermark or seq_int in self._consumed_proof_seqs:
                raise CausalDeliveryProofError("Replay blocked: causal delivery proof already consumed.")
            if consume_once:
                if len(self._consumed_proof_seqs) >= 8_192:
                    evicted_seq = min(self._consumed_proof_seqs)
                    del self._consumed_proof_seqs[evicted_seq]
                    if evicted_seq > self._evicted_proof_seq_watermark:
                        self._evicted_proof_seq_watermark = evicted_seq
                self._consumed_proof_seqs[seq_int] = now_ms

        return MappingProxyType(dict(doc))
