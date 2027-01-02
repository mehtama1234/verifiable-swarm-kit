"""Phase 27 (North Star 18.0): Zero-Float East-West Agentic Service-Mesh Microsegmentation & SPIFFE Guard.

Defeats east-west lateral confused-deputy pivots, SPIFFE workload URI prefix/dot-traversal spoofing,
cyclic RPC hop amplification, internal service reconnaissance fan-out scans, and low-and-slow trickle
exfiltration across internal multi-agent Kubernetes / VPC service meshes (`SPIFFE/SPIRE`, `Istio Ambient`,
`Cilium eBPF`):
1. Shamir-Ratcheted Directed SPIFFE Adjacency Matrix (`register_microsegmentation_policy`):
   - Enforces canonical wildcard-free `spiffe://<trust_domain>/ns/<namespace>/sa/<service_account>`
     workload identities (rejecting `*`, `?`, `%`-encoding, `..`/`.` traversal, ports, queries, and
     cross-trust-domain spoofing).
   - Pins per-edge `allowed_rpc_methods` and `allow_transitive_delegation`, `max_hop_chain_depth`,
     `max_east_west_payload_bytes`, sliding-window `max_unique_destinations_per_window`, and
     `max_window_egress_bytes`. Any policy widening requires a two-phase Shamir `(k, n)` break-glass
     receipt (`microsegmentation:relax_topology_policy_v1`).
2. Channel-Bound `svid1` mTLS Hop-Chain Merkle Receipts (`WorkloadMtlsIdentitySigner`):
   - Authenticates per-hop SPIRE/ztunnel `svid1` HMAC-SHA512 receipts binding `mtls_channel_binding_sha256`,
     `payload_sha256`, `payload_bytes`, `rpc_method`, `target_spiffe_id`, and an RFC 6962 Section 2.1
     `hop_chain_merkle_root` over all upstream caller SPIFFE IDs.
3. Acyclic Transitive Method-Intersection & Zero-Float Recon / Exfil Sliding Window:
   - Blocks cyclic call chains (`caller == callee` or repeated SPIFFE workload in `hop_spiffe_chain + [target]`).
   - Enforces transitive confused-deputy attenuation: multi-hop `W_0 -> W_1 -> ... -> W_k` requires
     `allow_transitive_delegation == True` on every upstream hop AND `rpc_method` inside the intersection
     of `allowed_rpc_methods` across EVERY hop in the chain!
   - Tracks per-origin sliding-window unique destination fan-out (blocking internal port/service recon scans)
     and cumulative east-west payload bytes (blocking low-and-slow lateral exfiltration), minting single-use
     `security:agentic-microsegmentation-v1` proofs.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import html
import itertools
import json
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


MICROSEGMENTATION_PROOF_PURPOSE = "security:agentic-microsegmentation-v1"
MICROSEGMENTATION_RELAX_ACTION = "microsegmentation:relax_topology_policy_v1"

MAX_TRACKED_TENANTS = 256
MAX_POLICIES_PER_TENANT = 128
MAX_EDGES_PER_POLICY = 512
MAX_HOP_DEPTH_CAP = 8
MAX_ORIGIN_WINDOWS_PER_POLICY = 1_024
MAX_WINDOW_EVENTS_PER_ORIGIN = 512
MAX_USED_RECEIPT_NONCES_PER_TENANT = 4_096
MAX_CONSUMED_PROOFS_PER_TENANT = 8_192
DEFAULT_MAX_RECEIPT_AGE_MS = 120_000
DEFAULT_MAX_PROOF_AGE_MS = 60_000

_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:-]{0,63}\Z")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
_RPC_METHOD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._/-]{1,63}\Z")
_TRUST_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,63}\Z"
)
_SPIFFE_SEG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}\Z")
_HEX_CHARS = frozenset("0123456789abcdef")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_STRIP_PAD_RE = re.compile(r"[^A-Za-z0-9+/_-]")
_WS_RE = re.compile(r"\s+")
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
_EXPECTED_SVID1_HEADER_KEYS = frozenset(
    {
        "alg",
        "hop_chain_merkle_root",
        "hop_count",
        "issued_at_ms",
        "mtls_channel_binding_sha256",
        "origin_spiffe_id",
        "payload_bytes",
        "payload_sha256",
        "policy_id",
        "receipt_nonce",
        "rpc_method",
        "target_spiffe_id",
        "tenant_id",
        "v",
    }
)


class AgenticMicrosegmentationError(PermissionError):
    """Base fail-closed exception for east-west agentic service-mesh microsegmentation."""


class LateralMovementBlockedError(AgenticMicrosegmentationError):
    """Raised on unauthorized directed SPIFFE hops, URI/prefix spoofs, cycles, or transitive confused-deputy calls."""


class EastWestReconOrExfilBlockedError(AgenticMicrosegmentationError):
    """Raised on east-west payload oversize, internal destination fan-out recon scans, or window byte exfiltration."""


class WorkloadSvidAttestationError(AgenticMicrosegmentationError):
    """Raised when a channel-bound `svid1` mTLS workload hop receipt is invalid, mismatched, or replayed."""


class AgenticMicrosegmentationProofError(AgenticMicrosegmentationError):
    """Raised when a `security:agentic-microsegmentation-v1` proof fails verification."""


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
            raise AgenticMicrosegmentationError(
                f"Forbidden control/Tag/Variation-Selector/Cf char blocked in {context_label}."
            )
        if cat in ("Mn", "Me"):
            mark_run += 1
            if mark_run >= 2:
                raise AgenticMicrosegmentationError(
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


def _validate_rpc_method(value: object, label: str = "rpc_method") -> str:
    if not isinstance(value, str) or not _RPC_METHOD_RE.match(value) or ".." in value or "//" in value:
        raise ValueError(f"{label} must match ^[A-Za-z][A-Za-z0-9._/-]{{1,63}}$ without '..' or '//'.")
    return value


def _validate_hex64(value: object, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise ValueError(f"{label} must be a 64-character lowercase hex SHA-256 digest.")
    low = value.lower()
    if low != value or any(c not in _HEX_CHARS for c in low):
        raise ValueError(f"{label} must be lowercase hexadecimal.")
    return low


def validate_canonical_spiffe_id(
    spiffe_uri: object,
    *,
    expected_trust_domain: str | None = None,
    label: str = "spiffe_id",
) -> str:
    """Validate canonical wildcard-free `spiffe://<trust_domain>/ns/<namespace>/sa/<service_account>` URI."""
    if not isinstance(spiffe_uri, str) or not (18 <= len(spiffe_uri) <= 255):
        raise LateralMovementBlockedError(f"{label} must be a canonical SPIFFE URI string (18..255 chars).")
    _assert_no_stego_codepoints(spiffe_uri, label)
    if any(ch in spiffe_uri for ch in ("*", "?", "%", "\\", "#", "@", " ", "\t", "\n")):
        raise LateralMovementBlockedError(
            f"Wildcard, percent-encoding, userinfo, query, or whitespace forbidden in {label}: '{spiffe_uri}'."
        )
    if not spiffe_uri.startswith("spiffe://"):
        raise LateralMovementBlockedError(f"{label} must start with lowercase 'spiffe://'.")
    rest = spiffe_uri[len("spiffe://") :]
    parts = rest.split("/")
    if len(parts) != 5:
        raise LateralMovementBlockedError(
            f"{label} must match exact 5-segment 'spiffe://<trust_domain>/ns/<namespace>/sa/<service_account>'."
        )
    trust_dom, ns_lit, namespace, sa_lit, service_account = parts
    if ":" in trust_dom or "xn--" in trust_dom or not _TRUST_DOMAIN_RE.match(trust_dom):
        raise LateralMovementBlockedError(f"Invalid or Punycode/port trust_domain '{trust_dom}' in {label}.")
    if expected_trust_domain is not None and trust_dom != expected_trust_domain:
        raise LateralMovementBlockedError(
            f"Cross-trust-domain SPIFFE workload '{trust_dom}' blocked (expected '{expected_trust_domain}')!"
        )
    if ns_lit != "ns" or sa_lit != "sa":
        raise LateralMovementBlockedError(f"{label} must use canonical '/ns/<namespace>/sa/<service_account>' path.")
    for seg_name, seg_val in (("namespace", namespace), ("service_account", service_account)):
        if seg_val in (".", "..") or ".." in seg_val or not _SPIFFE_SEG_RE.match(seg_val):
            raise LateralMovementBlockedError(f"Invalid or traversal SPIFFE {seg_name} '{seg_val}' in {label}.")
    return spiffe_uri


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _canonical_b64url_decode(seg: str, label: str) -> bytes:
    if not isinstance(seg, str) or not seg or "=" in seg or not _B64URL_RE.match(seg):
        raise WorkloadSvidAttestationError(f"Non-canonical base64url encoding in {label}.")
    rem = len(seg) % 4
    if rem == 1:
        raise WorkloadSvidAttestationError(f"Invalid base64url length in {label}.")
    padded = seg + ("=" * ((4 - rem) % 4))
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    reencoded = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    if reencoded != seg:
        raise WorkloadSvidAttestationError(f"Non-zero trailing padding bits rejected in {label}.")
    return raw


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


def _probe_mesh_text(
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
                raise AgenticMicrosegmentationError(f"Prompt-injection or role-tag worm blocked in {context_label}.")
        elif len(v) >= 5 and (
            _ENCODED_ROLE_OR_ANSI_RE.search(v) is not None
            or (len(v) >= 8 and _matches_normalized_injection(v_low))
            or (len(v) >= 12 and _PROMPT_WORM_GAP_RE.search(v_low) is not None)
        ):
            raise AgenticMicrosegmentationError(f"Encoded prompt-injection or role-tag worm blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v) is not None:
                raise AgenticMicrosegmentationError(f"High-confidence credential pattern blocked in {context_label}.")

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
                raise AgenticMicrosegmentationError(f"Registered runtime secret blocked in {context_label}.")
        if len(sec_no_ws_low) >= 8 and sec_no_ws_low in no_ws_low:
            raise AgenticMicrosegmentationError(f"Whitespace-split runtime secret blocked in {context_label}.")
        for rb in raw_blobs:
            if sec_bytes in rb or (len(sec_bytes_low) >= 8 and sec_bytes_low in rb.lower()):
                raise AgenticMicrosegmentationError(f"Encoded runtime secret blocked in {context_label}.")


def _scan_mesh_items(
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
        _probe_mesh_text(item, registered_secrets=registered_secrets, context_label=context_label)
    if len(dedup) >= 2:
        for seq_view in (clean, list(reversed(clean)), sorted(dedup)):
            for sep in (" ", ""):
                _probe_mesh_text(sep.join(seq_view), registered_secrets=registered_secrets, context_label=context_label)
        cred_toks: list[str] = []
        for s_item in dedup:
            norm_s = _strip_marks_cf_and_nfkc(_unquote_fixed_point(s_item))
            for tok in re.findall(r"[A-Za-z0-9_+=/:-]{3,}", norm_s):
                if len(tok) >= 4 or any(ch.isupper() or ch.isdigit() or ch in "_+=/:" for ch in tok):
                    cred_toks.append(tok)
        for t_view in (cred_toks, list(reversed(cred_toks))):
            if len(t_view) >= 2:
                _probe_mesh_text("".join(t_view), registered_secrets=registered_secrets, context_label=context_label)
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
                            raise AgenticMicrosegmentationError(
                                f"Split runtime secret across tokens blocked in {context_label}."
                            )
        pair_pool = dedup[:28]
        for pair in itertools.permutations(pair_pool, 2):
            for sep in (" ", ""):
                _probe_mesh_text(sep.join(pair), registered_secrets=registered_secrets, context_label=context_label)
    if 3 <= len(dedup) <= 7:
        for triple in itertools.permutations(dedup, 3):
            for sep in (" ", ""):
                _probe_mesh_text(sep.join(triple), registered_secrets=registered_secrets, context_label=context_label)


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


def compute_hop_chain_merkle_root(
    *,
    hop_spiffe_chain: Sequence[str],
    target_spiffe_id: str,
    rpc_method: str,
) -> str:
    """Compute RFC 6962 Merkle root over each directed hop `(hop_index, caller_spiffe_id, callee_spiffe_id, rpc_method)`."""
    if not hop_spiffe_chain:
        raise ValueError("hop_spiffe_chain must contain at least 1 caller SPIFFE ID.")
    full = [*hop_spiffe_chain, target_spiffe_id]
    leaves: list[bytes] = []
    for idx in range(len(full) - 1):
        doc = {
            "callee_spiffe_id": full[idx + 1],
            "caller_spiffe_id": full[idx],
            "hop_index": idx,
            "rpc_method": rpc_method,
            "schema": "vsk-spiffe-hop-v1",
        }
        raw = json.dumps(doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        leaves.append(hashlib.sha256(b"\x00" + raw).digest())
    return compute_rfc6962_merkle_root(leaves)


@dataclass(frozen=True)
class DirectedServiceEdgeRule:
    """Explicit directed east-west workload adjacency allowlist entry."""

    caller_spiffe_id: str
    callee_spiffe_id: str
    allowed_rpc_methods: tuple[str, ...]
    allow_transitive_delegation: bool = False

    def __post_init__(self) -> None:
        caller = validate_canonical_spiffe_id(self.caller_spiffe_id, label="caller_spiffe_id")
        callee = validate_canonical_spiffe_id(self.callee_spiffe_id, label="callee_spiffe_id")
        if caller == callee:
            raise LateralMovementBlockedError("Self-loop east-west SPIFFE edge rules (caller == callee) are forbidden.")
        if (
            not isinstance(self.allowed_rpc_methods, Sequence)
            or isinstance(self.allowed_rpc_methods, (str, bytes))
            or not (1 <= len(self.allowed_rpc_methods) <= 64)
        ):
            raise ValueError("allowed_rpc_methods must contain 1..64 RPC method names.")
        clean_methods = tuple(sorted({_validate_rpc_method(m) for m in self.allowed_rpc_methods}))
        if not isinstance(self.allow_transitive_delegation, bool):
            raise TypeError("allow_transitive_delegation must be a bool.")
        object.__setattr__(self, "allowed_rpc_methods", clean_methods)

    def canonical_dict(self) -> dict[str, object]:
        return {
            "allow_transitive_delegation": self.allow_transitive_delegation,
            "allowed_rpc_methods": list(self.allowed_rpc_methods),
            "callee_spiffe_id": self.callee_spiffe_id,
            "caller_spiffe_id": self.caller_spiffe_id,
        }


@dataclass(frozen=True)
class MicrosegmentationTopologyPolicy:
    """Shamir-ratcheted zero-float east-west agentic service-mesh microsegmentation policy."""

    tenant_id: str
    policy_id: str
    trust_domain: str
    edge_rules: tuple[DirectedServiceEdgeRule, ...]
    max_hop_chain_depth: int = 3
    max_east_west_payload_bytes: int = 65_536
    window_duration_ms: int = 60_000
    max_unique_destinations_per_window: int = 4
    max_window_egress_bytes: int = 262_144

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id)
        _validate_id(self.policy_id, "policy_id")
        object.__setattr__(self, "policy_id", self.policy_id.lower())
        if (
            not isinstance(self.trust_domain, str)
            or "xn--" in self.trust_domain
            or not _TRUST_DOMAIN_RE.match(self.trust_domain)
        ):
            raise ValueError("trust_domain must be a lowercase canonical DNS domain without Punycode.")
        if (
            not isinstance(self.edge_rules, Sequence)
            or isinstance(self.edge_rules, (str, bytes))
            or not (1 <= len(self.edge_rules) <= MAX_EDGES_PER_POLICY)
        ):
            raise ValueError(f"edge_rules must contain 1..{MAX_EDGES_PER_POLICY} DirectedServiceEdgeRule entries.")
        seen_pairs: set[tuple[str, str]] = set()
        clean_edges: list[DirectedServiceEdgeRule] = []
        for e in self.edge_rules:
            if not isinstance(e, DirectedServiceEdgeRule):
                raise TypeError("Each edge_rules entry must be a DirectedServiceEdgeRule.")
            validate_canonical_spiffe_id(
                e.caller_spiffe_id, expected_trust_domain=self.trust_domain, label="edge.caller_spiffe_id"
            )
            validate_canonical_spiffe_id(
                e.callee_spiffe_id, expected_trust_domain=self.trust_domain, label="edge.callee_spiffe_id"
            )
            pair = (e.caller_spiffe_id, e.callee_spiffe_id)
            if pair in seen_pairs:
                raise ValueError(f"Duplicate directed SPIFFE edge rule {pair}.")
            seen_pairs.add(pair)
            clean_edges.append(e)
        clean_edges.sort(key=lambda x: (x.caller_spiffe_id, x.callee_spiffe_id))
        object.__setattr__(self, "edge_rules", tuple(clean_edges))

        if not _is_strict_int(self.max_hop_chain_depth) or not (1 <= self.max_hop_chain_depth <= MAX_HOP_DEPTH_CAP):
            raise ValueError(f"max_hop_chain_depth must be an int in 1..{MAX_HOP_DEPTH_CAP}.")
        if not _is_strict_int(self.max_east_west_payload_bytes) or not (
            64 <= self.max_east_west_payload_bytes <= 16_777_216
        ):
            raise ValueError("max_east_west_payload_bytes must be an int in 64..16777216.")
        if not _is_strict_int(self.window_duration_ms) or not (1_000 <= self.window_duration_ms <= 3_600_000):
            raise ValueError("window_duration_ms must be an int in 1000..3600000.")
        if not _is_strict_int(self.max_unique_destinations_per_window) or not (
            1 <= self.max_unique_destinations_per_window <= 128
        ):
            raise ValueError("max_unique_destinations_per_window must be an int in 1..128.")
        if not _is_strict_int(self.max_window_egress_bytes) or not (
            self.max_east_west_payload_bytes <= self.max_window_egress_bytes <= 268_435_456
        ):
            raise ValueError("max_window_egress_bytes must be an int in [max_east_west_payload_bytes, 268435456].")

    def canonical_dict(self) -> dict[str, object]:
        return {
            "edge_rules": [e.canonical_dict() for e in self.edge_rules],
            "max_east_west_payload_bytes": self.max_east_west_payload_bytes,
            "max_hop_chain_depth": self.max_hop_chain_depth,
            "max_unique_destinations_per_window": self.max_unique_destinations_per_window,
            "max_window_egress_bytes": self.max_window_egress_bytes,
            "policy_id": self.policy_id,
            "tenant_id": self.tenant_id,
            "trust_domain": self.trust_domain,
            "window_duration_ms": self.window_duration_ms,
        }


def _derive_svid_subkey(*, mesh_svid_secret_512: bytes, tenant_id: str, policy_id_lower: str) -> bytes:
    return hkdf_sha512(
        ikm=mesh_svid_secret_512,
        salt=hashlib.sha512(f"vsk-svid1-salt|{tenant_id}".encode("utf-8")).digest(),
        info=f"vsk-svid1-subkey-v1|{tenant_id}|{policy_id_lower}".encode("utf-8"),
        length=64,
    )


@dataclass(frozen=True)
class VerifiedMicrosegmentationOutcome:
    """Result of verified east-west SPIFFE hop-chain & zero-float recon/exfiltration evaluation."""

    tenant_id: str
    policy_id: str
    origin_spiffe_id: str
    target_spiffe_id: str
    rpc_method: str
    hop_count: int
    payload_bytes: int
    window_unique_destinations: int
    window_cumulative_bytes: int
    hop_chain_merkle_root: str
    audit_seq: int
    sealed_microsegmentation_proof: str


class WorkloadMtlsIdentitySigner:
    """SPIRE / Ambient ztunnel workload identity signer minting channel-bound `svid1` hop receipts."""

    def __init__(self, *, mesh_svid_secret_512: bytes) -> None:
        if not isinstance(mesh_svid_secret_512, (bytes, bytearray)) or len(mesh_svid_secret_512) != 64:
            raise ValueError("mesh_svid_secret_512 must be exactly 64 bytes (512 bits).")
        self._secret = bytes(mesh_svid_secret_512)

    def sign_workload_hop_receipt(
        self,
        *,
        tenant_id: str,
        policy_id: str,
        hop_spiffe_chain: Sequence[str],
        target_spiffe_id: str,
        rpc_method: str,
        payload_bytes: int,
        payload_sha256: str,
        mtls_channel_binding_sha256: str,
        issued_at_ms: int,
        receipt_nonce: str | None = None,
    ) -> str:
        _validate_tenant_id(tenant_id)
        pol_low = _validate_id(policy_id, "policy_id").lower()
        if (
            not isinstance(hop_spiffe_chain, Sequence)
            or isinstance(hop_spiffe_chain, (str, bytes))
            or not (1 <= len(hop_spiffe_chain) <= MAX_HOP_DEPTH_CAP)
        ):
            raise ValueError(f"hop_spiffe_chain must contain 1..{MAX_HOP_DEPTH_CAP} caller SPIFFE IDs.")
        clean_hops = tuple(validate_canonical_spiffe_id(h, label="hop_spiffe_id") for h in hop_spiffe_chain)
        clean_target = validate_canonical_spiffe_id(target_spiffe_id, label="target_spiffe_id")
        clean_method = _validate_rpc_method(rpc_method)
        if not _is_strict_int(payload_bytes) or payload_bytes < 0:
            raise ValueError("payload_bytes must be a non-negative integer.")
        _validate_hex64(payload_sha256, "payload_sha256")
        _validate_hex64(mtls_channel_binding_sha256, "mtls_channel_binding_sha256")
        if not _is_strict_int(issued_at_ms) or issued_at_ms < 0:
            raise ValueError("issued_at_ms must be a non-negative integer.")

        nonce = secrets.token_urlsafe(24) if receipt_nonce is None else receipt_nonce
        if not isinstance(nonce, str) or not (16 <= len(nonce) <= 96) or not _B64URL_RE.match(nonce):
            raise ValueError("receipt_nonce must be 16..96 base64url chars.")

        hop_root = compute_hop_chain_merkle_root(
            hop_spiffe_chain=clean_hops,
            target_spiffe_id=clean_target,
            rpc_method=clean_method,
        )
        header = {
            "alg": "HKDF-HMAC-SHA512",
            "hop_chain_merkle_root": hop_root,
            "hop_count": len(clean_hops),
            "issued_at_ms": issued_at_ms,
            "mtls_channel_binding_sha256": mtls_channel_binding_sha256,
            "origin_spiffe_id": clean_hops[0],
            "payload_bytes": payload_bytes,
            "payload_sha256": payload_sha256,
            "policy_id": pol_low,
            "receipt_nonce": nonce,
            "rpc_method": clean_method,
            "target_spiffe_id": clean_target,
            "tenant_id": tenant_id,
            "v": 1,
        }
        raw_hdr = json.dumps(header, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        b64_hdr = base64.urlsafe_b64encode(raw_hdr).rstrip(b"=").decode("ascii")
        subkey = _derive_svid_subkey(
            mesh_svid_secret_512=self._secret,
            tenant_id=tenant_id,
            policy_id_lower=pol_low,
        )
        mac = hmac.new(subkey, f"svid1.{b64_hdr}".encode("ascii"), hashlib.sha512).digest()
        b64_mac = base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")
        return f"svid1.{b64_hdr}.{b64_mac}"


class ZeroFloatServiceMeshMicrosegmentationGuard:
    """Enforces `INV-AGENTIC-NETWORK-MICROSEGMENTATION-40` across internal east-west agentic RPC hops."""

    def __init__(
        self,
        *,
        mesh_svid_secret_512: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        clock: Callable[[], float] = time.time,
        max_receipt_age_ms: int = DEFAULT_MAX_RECEIPT_AGE_MS,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
    ) -> None:
        if not isinstance(mesh_svid_secret_512, (bytes, bytearray)) or len(mesh_svid_secret_512) != 64:
            raise ValueError("mesh_svid_secret_512 must be exactly 64 bytes.")
        if not _is_strict_int(max_receipt_age_ms) or max_receipt_age_ms <= 0:
            raise ValueError("max_receipt_age_ms must be a positive integer.")
        if not _is_strict_int(max_proof_age_ms) or max_proof_age_ms <= 0:
            raise ValueError("max_proof_age_ms must be a positive integer.")
        self._svid_secret = bytes(mesh_svid_secret_512)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold_custody = threshold_custody
        self._clock = clock
        self._max_receipt_age_ms = max_receipt_age_ms
        self._max_proof_age_ms = max_proof_age_ms

        self._lock = threading.RLock()
        self._last_now_ms = 0
        self._microsegmentation_epoch = 1
        self._min_valid_microsegmentation_epoch = 1
        self._registered_secrets: list[str] = []
        # tenant_id -> policy_id -> (policy, pin_gen, admin_token_id)
        self._policies_by_tenant: dict[str, dict[str, tuple[MicrosegmentationTopologyPolicy, int, str]]] = {}
        # (tenant_id, policy_id) -> origin_spiffe_id -> list[(ts_ms, target_spiffe_id, payload_bytes)]
        self._origin_window_events: dict[tuple[str, str], dict[str, list[tuple[int, str, int]]]] = {}
        # tenant_id -> {receipt_nonce: expires_at_ms}
        self._used_receipt_nonces: dict[str, dict[str, int]] = {}
        self._consumed_seqs_by_tenant: dict[str, dict[int, None]] = {}
        self._evicted_seq_watermark_by_tenant: dict[str, int] = {}

    def _now_ms_locked(self) -> int:
        if self._clock is time.time:
            raw_ms = time.time_ns() // 1_000_000
        else:
            raw_val = self._clock()
            if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
                raise AgenticMicrosegmentationError("Clock must return a strict int or finite float.")
            if isinstance(raw_val, int):
                raw_ms = raw_val * 1_000 if raw_val < 10_000_000_000 else raw_val
            else:
                if raw_val != raw_val or raw_val in (float("inf"), float("-inf")) or raw_val < 0:
                    raise AgenticMicrosegmentationError("Clock returned non-finite or negative timestamp.")
                raw_ms = round(raw_val * 1_000)
        if raw_ms < 0:
            raise AgenticMicrosegmentationError("Clock returned negative timestamp.")
        if raw_ms < self._last_now_ms:
            raw_ms = self._last_now_ms
        self._last_now_ms = raw_ms
        return raw_ms

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("ZeroFloatServiceMeshMicrosegmentationGuard requires an ACTIVE signing key.")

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

    def rotate_microsegmentation_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        self._ensure_active_key()
        with self._lock:
            self._microsegmentation_epoch += 1
            if invalidate_previous_epochs:
                self._min_valid_microsegmentation_epoch = self._microsegmentation_epoch
            ep = self._microsegmentation_epoch
            min_ep = self._min_valid_microsegmentation_epoch
            self._audit.append(
                tenant_id="system",
                actor="microsegmentation-guard",
                action="MICROSEGMENTATION_EPOCH_ROTATED",
                details={
                    "invalidate_previous_epochs": invalidate_previous_epochs,
                    "microsegmentation_epoch": ep,
                    "min_valid_microsegmentation_epoch": min_ep,
                },
            )
            return ep

    @staticmethod
    def _requires_shamir_for_policy_update(
        prev: MicrosegmentationTopologyPolicy,
        new: MicrosegmentationTopologyPolicy,
    ) -> bool:
        if new.trust_domain != prev.trust_domain:
            return True
        if new.max_hop_chain_depth > prev.max_hop_chain_depth:
            return True
        if new.max_east_west_payload_bytes > prev.max_east_west_payload_bytes:
            return True
        if new.window_duration_ms < prev.window_duration_ms:
            return True
        if new.max_unique_destinations_per_window > prev.max_unique_destinations_per_window:
            return True
        if new.max_window_egress_bytes > prev.max_window_egress_bytes:
            return True
        prev_edges = {(e.caller_spiffe_id, e.callee_spiffe_id): e for e in prev.edge_rules}
        for ne in new.edge_rules:
            pe = prev_edges.get((ne.caller_spiffe_id, ne.callee_spiffe_id))
            if pe is None:
                return True
            if not set(ne.allowed_rpc_methods).issubset(set(pe.allowed_rpc_methods)):
                return True
            if ne.allow_transitive_delegation and not pe.allow_transitive_delegation:
                return True
        return False

    def register_microsegmentation_policy(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy: MicrosegmentationTopologyPolicy,
        sealed_break_glass_receipt: str | None = None,
    ) -> int:
        """Register or Shamir-ratchet a directed east-west `MicrosegmentationTopologyPolicy`."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        if not isinstance(policy, MicrosegmentationTopologyPolicy):
            raise TypeError("policy must be a MicrosegmentationTopologyPolicy.")
        if not hmac.compare_digest(policy.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise AgenticMicrosegmentationError("policy.tenant_id mismatch against expected_tenant_id.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="microsegmentation:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=65) as settle:
            settle(65)

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
            existing_tup = self._policies_by_tenant.get(expected_tenant_id, {}).get(policy.policy_id)

        _scan_mesh_items(
            (
                claims.subject,
                policy.policy_id,
                policy.trust_domain,
                *(e.caller_spiffe_id for e in policy.edge_rules),
                *(e.callee_spiffe_id for e in policy.edge_rules),
                *(m for e in policy.edge_rules for m in e.allowed_rpc_methods),
            ),
            registered_secrets=secrets_snap,
            context_label=f"MeshPolicy:{policy.policy_id}",
        )

        needs_bg = existing_tup is not None and self._requires_shamir_for_policy_update(existing_tup[0], policy)
        if needs_bg:
            if self._threshold_custody is None or not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                raise AgenticMicrosegmentationError(
                    f"Widening microsegmentation topology '{policy.policy_id}' requires Shamir break-glass."
                )
            try:
                self._threshold_custody.verify_break_glass_receipt(
                    sealed_break_glass_receipt=sealed_break_glass_receipt,
                    expected_tenant_id=expected_tenant_id,
                    expected_action_name=MICROSEGMENTATION_RELAX_ACTION,
                    expected_action_payload=policy.canonical_dict(),
                    consume_once=False,
                )
            except BreakGlassReceiptError as exc:
                raise AgenticMicrosegmentationError(f"Shamir break-glass verification failed: {exc}") from exc

        with self._lock:
            if expected_tenant_id not in self._policies_by_tenant and len(self._policies_by_tenant) >= MAX_TRACKED_TENANTS:
                raise AgenticMicrosegmentationError("Maximum tracked tenants reached in MicrosegmentationGuard.")
            t_pols = self._policies_by_tenant.setdefault(expected_tenant_id, {})
            live_tup = t_pols.get(policy.policy_id)
            if policy.policy_id not in t_pols and len(t_pols) >= MAX_POLICIES_PER_TENANT:
                raise AgenticMicrosegmentationError("Maximum microsegmentation policies per tenant reached.")

            live_needs_bg = live_tup is not None and self._requires_shamir_for_policy_update(live_tup[0], policy)
            if live_needs_bg:
                if self._threshold_custody is None or not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                    raise AgenticMicrosegmentationError("Concurrent microsegmentation widening requires Shamir break-glass.")
                try:
                    self._threshold_custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_name=MICROSEGMENTATION_RELAX_ACTION,
                        expected_action_payload=policy.canonical_dict(),
                        consume_once=True,
                    )
                except BreakGlassReceiptError as exc:
                    raise AgenticMicrosegmentationError(f"Shamir break-glass commit failed: {exc}") from exc

            pin_gen = 1 if live_tup is None else (live_tup[1] + 1)
            t_pols[policy.policy_id] = (policy, pin_gen, claims.token_id)
            self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="MICROSEGMENTATION_POLICY_PINNED",
                details={
                    "edge_count": len(policy.edge_rules),
                    "max_hop_chain_depth": policy.max_hop_chain_depth,
                    "max_unique_destinations_per_window": policy.max_unique_destinations_per_window,
                    "max_window_egress_bytes": policy.max_window_egress_bytes,
                    "pin_generation": pin_gen,
                    "policy_id": policy.policy_id,
                    "shamir_break_glass_used": live_needs_bg,
                    "trust_domain": policy.trust_domain,
                },
            )
        return pin_gen

    def _verify_svid1_receipt(
        self,
        *,
        signed_svid_hop_receipt: str,
        policy: MicrosegmentationTopologyPolicy,
        expected_origin_spiffe_id: str,
        expected_target_spiffe_id: str,
        expected_rpc_method: str,
        expected_hop_count: int,
        expected_hop_merkle_root: str,
        expected_payload_bytes: int,
        expected_payload_sha256: str,
        expected_mtls_channel_binding_sha256: str,
    ) -> None:
        parts = signed_svid_hop_receipt.split(".")
        if len(parts) != 3 or parts[0] != "svid1":
            raise WorkloadSvidAttestationError("Malformed svid1 workload hop receipt envelope.")
        b64_hdr, b64_mac = parts[1], parts[2]
        raw_hdr = _canonical_b64url_decode(b64_hdr, "svid1.header")
        raw_mac = _canonical_b64url_decode(b64_mac, "svid1.mac")
        if len(raw_mac) != 64:
            raise WorkloadSvidAttestationError("Invalid HMAC-SHA512 length in svid1 receipt.")

        subkey = _derive_svid_subkey(
            mesh_svid_secret_512=self._svid_secret,
            tenant_id=policy.tenant_id,
            policy_id_lower=policy.policy_id,
        )
        expected_mac = hmac.new(subkey, f"svid1.{b64_hdr}".encode("ascii"), hashlib.sha512).digest()
        if not hmac.compare_digest(raw_mac, expected_mac):
            raise WorkloadSvidAttestationError("svid1 workload identity signature mismatch.")

        try:
            hdr_txt = raw_hdr.decode("utf-8")
            _precheck_json_nesting_depth(hdr_txt, 8)
            hdr = json.loads(hdr_txt, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise WorkloadSvidAttestationError(f"Invalid svid1 JSON header: {exc}") from exc

        if not isinstance(hdr, dict) or frozenset(hdr.keys()) != _EXPECTED_SVID1_HEADER_KEYS:
            raise WorkloadSvidAttestationError("Unexpected schema keys in svid1 receipt header.")
        if (
            not _is_strict_int(hdr.get("v"))
            or hdr.get("v") != 1
            or hdr.get("alg") != "HKDF-HMAC-SHA512"
            or hdr.get("tenant_id") != policy.tenant_id
            or hdr.get("policy_id") != policy.policy_id
            or hdr.get("origin_spiffe_id") != expected_origin_spiffe_id
            or hdr.get("target_spiffe_id") != expected_target_spiffe_id
            or hdr.get("rpc_method") != expected_rpc_method
            or hdr.get("hop_chain_merkle_root") != expected_hop_merkle_root
            or hdr.get("payload_sha256") != expected_payload_sha256
            or hdr.get("mtls_channel_binding_sha256") != expected_mtls_channel_binding_sha256
        ):
            raise WorkloadSvidAttestationError(
                "svid1 receipt SPIFFE identity, hop Merkle root, payload, or mTLS channel binding mismatch!"
            )
        if (
            not _is_strict_int(hdr.get("hop_count"))
            or hdr.get("hop_count") != expected_hop_count
            or not _is_strict_int(hdr.get("payload_bytes"))
            or hdr.get("payload_bytes") != expected_payload_bytes
        ):
            raise WorkloadSvidAttestationError("svid1 hop_count or payload_bytes mismatch.")

        issued_ms = hdr.get("issued_at_ms")
        nonce = hdr.get("receipt_nonce")
        if not _is_strict_int(issued_ms) or issued_ms < 0:
            raise WorkloadSvidAttestationError("Invalid issued_at_ms in svid1 receipt.")
        if not isinstance(nonce, str) or not (16 <= len(nonce) <= 96) or not _B64URL_RE.match(nonce):
            raise WorkloadSvidAttestationError("Invalid receipt_nonce in svid1 receipt.")

        with self._lock:
            now_ms = self._now_ms_locked()
            if issued_ms > now_ms or (now_ms - issued_ms) > self._max_receipt_age_ms:
                raise WorkloadSvidAttestationError("svid1 workload receipt expired or future-dated.")
            if policy.tenant_id not in self._used_receipt_nonces and len(self._used_receipt_nonces) >= MAX_TRACKED_TENANTS:
                raise WorkloadSvidAttestationError("Maximum tracked tenants reached in svid1 nonce cache.")
            t_nonces = self._used_receipt_nonces.setdefault(policy.tenant_id, {})
            stale = [n for n, exp in t_nonces.items() if exp < now_ms]
            for n in stale:
                del t_nonces[n]
            if nonce in t_nonces:
                raise WorkloadSvidAttestationError("Replayed svid1 receipt_nonce rejected.")
            if len(t_nonces) >= MAX_USED_RECEIPT_NONCES_PER_TENANT:
                raise WorkloadSvidAttestationError("Unexpired svid1 receipt_nonce cache saturated; failing closed.")
            t_nonces[nonce] = now_ms + self._max_receipt_age_ms

    def authorize_east_west_service_call(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy_id: str,
        session_id: str,
        tool_name: str,
        hop_spiffe_chain: Sequence[str],
        target_spiffe_id: str,
        rpc_method: str,
        payload_bytes: int,
        payload_sha256: str,
        mtls_channel_binding_sha256: str,
        signed_svid_hop_receipt: str,
    ) -> VerifiedMicrosegmentationOutcome:
        """Verify directed acyclic SPIFFE hop chain, transitive method intersection, mTLS `svid1`, and recon/exfil caps."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        pol_low = _validate_id(policy_id, "policy_id").lower()
        _validate_id(session_id, "session_id")
        _validate_id(tool_name, "tool_name")
        clean_method = _validate_rpc_method(rpc_method)
        if not _is_strict_int(payload_bytes) or payload_bytes < 0:
            raise ValueError("payload_bytes must be a non-negative integer.")
        _validate_hex64(payload_sha256, "payload_sha256")
        _validate_hex64(mtls_channel_binding_sha256, "mtls_channel_binding_sha256")
        if not isinstance(signed_svid_hop_receipt, str) or not signed_svid_hop_receipt:
            raise WorkloadSvidAttestationError("signed_svid_hop_receipt must be a non-empty string.")
        if (
            not isinstance(hop_spiffe_chain, Sequence)
            or isinstance(hop_spiffe_chain, (str, bytes))
            or not (1 <= len(hop_spiffe_chain) <= MAX_HOP_DEPTH_CAP)
        ):
            raise LateralMovementBlockedError(
                f"hop_spiffe_chain must contain 1..{MAX_HOP_DEPTH_CAP} upstream caller SPIFFE IDs."
            )

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="microsegmentation:authorize",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=65) as settle:
            settle(65)

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
            pol_tup = self._policies_by_tenant.get(expected_tenant_id, {}).get(pol_low)
            if pol_tup is None:
                raise AgenticMicrosegmentationError(f"Unknown microsegmentation policy '{policy_id}'.")
            pol, pin_gen, admin_tok = pol_tup

        if self._policy.is_token_revoked(admin_tok):
            raise AgenticMicrosegmentationError("Admin token backing microsegmentation policy has been revoked.")

        clean_hops = tuple(
            validate_canonical_spiffe_id(h, expected_trust_domain=pol.trust_domain, label="hop_spiffe_id")
            for h in hop_spiffe_chain
        )
        clean_target = validate_canonical_spiffe_id(
            target_spiffe_id, expected_trust_domain=pol.trust_domain, label="target_spiffe_id"
        )
        _scan_mesh_items(
            (claims.subject, pol_low, session_id, tool_name, clean_method, *clean_hops, clean_target),
            registered_secrets=secrets_snap,
            context_label=f"MeshAuthorize:{pol_low}",
        )

        if len(clean_hops) > pol.max_hop_chain_depth:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"MeshHopDepthExceeded:{pol_low}")
            raise LateralMovementBlockedError(
                f"SPIFFE hop chain depth {len(clean_hops)} exceeds max_hop_chain_depth={pol.max_hop_chain_depth}."
            )
        if payload_bytes > pol.max_east_west_payload_bytes:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"MeshPayloadOversize:{pol_low}")
            raise EastWestReconOrExfilBlockedError(
                f"East-west payload {payload_bytes} bytes exceeds max_east_west_payload_bytes={pol.max_east_west_payload_bytes}."
            )

        # 1. Verify acyclic SPIFFE path & transitive confused-deputy method intersection across EVERY hop!
        full_chain = [*clean_hops, clean_target]
        if len(set(full_chain)) != len(full_chain):
            self._containment.record_tenant_anomaly(expected_tenant_id, f"MeshCyclicHopBlocked:{pol_low}")
            raise LateralMovementBlockedError("Cyclic east-west SPIFFE hop chain blocked (repeated workload in call path)!")

        edge_lookup = {(e.caller_spiffe_id, e.callee_spiffe_id): e for e in pol.edge_rules}
        total_hops = len(full_chain) - 1
        for hop_idx in range(total_hops):
            caller_id = full_chain[hop_idx]
            callee_id = full_chain[hop_idx + 1]
            edge = edge_lookup.get((caller_id, callee_id))
            if edge is None:
                self._containment.record_tenant_anomaly(
                    expected_tenant_id, f"UnauthorizedEastWestEdge:{caller_id}->{callee_id}"
                )
                raise LateralMovementBlockedError(
                    f"Unauthorized east-west lateral hop '{caller_id}' -> '{callee_id}'!"
                )
            if total_hops > 1 and hop_idx < (total_hops - 1) and not edge.allow_transitive_delegation:
                self._containment.record_tenant_anomaly(
                    expected_tenant_id, f"TransitiveConfusedDeputyBlocked:{caller_id}->{callee_id}"
                )
                raise LateralMovementBlockedError(
                    f"Edge '{caller_id}' -> '{callee_id}' forbids multi-hop transitive delegation "
                    f"(allow_transitive_delegation=False — confused-deputy lateral pivot blocked)!"
                )
            if clean_method not in edge.allowed_rpc_methods:
                self._containment.record_tenant_anomaly(
                    expected_tenant_id, f"TransitiveMethodEscalationBlocked:{clean_method}"
                )
                raise LateralMovementBlockedError(
                    f"RPC method '{clean_method}' is not authorized across hop '{caller_id}' -> '{callee_id}' "
                    f"(transitive method-intersection attenuation enforced)!"
                )

        # 2. Authenticate channel-bound `svid1` mTLS hop-chain receipt BEFORE updating sliding window counters!
        hop_root = compute_hop_chain_merkle_root(
            hop_spiffe_chain=clean_hops,
            target_spiffe_id=clean_target,
            rpc_method=clean_method,
        )
        origin_id = clean_hops[0]
        self._verify_svid1_receipt(
            signed_svid_hop_receipt=signed_svid_hop_receipt,
            policy=pol,
            expected_origin_spiffe_id=origin_id,
            expected_target_spiffe_id=clean_target,
            expected_rpc_method=clean_method,
            expected_hop_count=len(clean_hops),
            expected_hop_merkle_root=hop_root,
            expected_payload_bytes=payload_bytes,
            expected_payload_sha256=payload_sha256,
            expected_mtls_channel_binding_sha256=mtls_channel_binding_sha256,
        )

        # 3. Evaluate zero-float sliding-window destination fan-out recon & cumulative byte exfiltration caps!
        with self._lock:
            now_ms = self._now_ms_locked()
            scope_key = (expected_tenant_id, pol_low)
            orig_map = self._origin_window_events.setdefault(scope_key, {})
            cutoff_ms = now_ms - pol.window_duration_ms
            for k_orig in list(orig_map.keys()):
                pruned = [ev for ev in orig_map[k_orig] if ev[0] >= cutoff_ms]
                if pruned:
                    orig_map[k_orig] = pruned
                else:
                    del orig_map[k_orig]
            if origin_id not in orig_map and len(orig_map) >= MAX_ORIGIN_WINDOWS_PER_POLICY:
                raise EastWestReconOrExfilBlockedError("Maximum tracked origin SPIFFE workloads reached in window.")

            cur_events = orig_map.get(origin_id, [])
            if len(cur_events) >= MAX_WINDOW_EVENTS_PER_ORIGIN:
                raise EastWestReconOrExfilBlockedError("Origin east-west RPC rate cap exceeded in active window.")

            prospective_dests = {ev[1] for ev in cur_events} | set(full_chain[1:])
            prospective_bytes = sum(ev[2] for ev in cur_events) + payload_bytes
            if len(prospective_dests) > pol.max_unique_destinations_per_window:
                self._containment.record_tenant_anomaly(expected_tenant_id, f"EastWestReconFanout:{origin_id}")
                raise EastWestReconOrExfilBlockedError(
                    f"Origin '{origin_id}' touched {len(prospective_dests)} unique internal destinations in window "
                    f"(max={pol.max_unique_destinations_per_window} — internal service reconnaissance scan blocked)!"
                )
            if prospective_bytes > pol.max_window_egress_bytes:
                self._containment.record_tenant_anomaly(expected_tenant_id, f"EastWestWindowExfil:{origin_id}")
                raise EastWestReconOrExfilBlockedError(
                    f"Origin '{origin_id}' cumulative east-west bytes {prospective_bytes} exceeds window cap "
                    f"{pol.max_window_egress_bytes} (low-and-slow lateral exfiltration blocked)!"
                )

            # Record all downstream destinations touched by this call chain
            updated_events = list(cur_events)
            for idx_d, dst_id in enumerate(full_chain[1:]):
                updated_events.append((now_ms, dst_id, payload_bytes if idx_d == 0 else 0))
            orig_map[origin_id] = updated_events

            epoch_snap = self._microsegmentation_epoch
            entry = self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="MICROSEGMENTATION_HOP_VERIFIED",
                details={
                    "hop_chain": list(clean_hops),
                    "hop_chain_merkle_root": hop_root,
                    "hop_count": len(clean_hops),
                    "mtls_channel_binding_sha256": mtls_channel_binding_sha256,
                    "origin_spiffe_id": origin_id,
                    "payload_bytes": payload_bytes,
                    "payload_sha256": payload_sha256,
                    "pin_generation": pin_gen,
                    "policy_id": pol_low,
                    "rpc_method": clean_method,
                    "session_id": session_id,
                    "target_spiffe_id": clean_target,
                    "tool_name": tool_name,
                    "window_cumulative_bytes": prospective_bytes,
                    "window_unique_destinations": len(prospective_dests),
                },
            )
            proof_payload = {
                "actor_subject": claims.subject,
                "actor_token_id": claims.token_id,
                "audit_entry_hash": entry.entry_hash,
                "audit_seq": entry.seq,
                "hop_chain": list(clean_hops),
                "hop_chain_merkle_root": hop_root,
                "hop_count": len(clean_hops),
                "issued_at_ms": now_ms,
                "microsegmentation_epoch": epoch_snap,
                "mtls_channel_binding_sha256": mtls_channel_binding_sha256,
                "origin_spiffe_id": origin_id,
                "payload_bytes": payload_bytes,
                "payload_sha256": payload_sha256,
                "pin_generation": pin_gen,
                "policy_id": pol_low,
                "rpc_method": clean_method,
                "session_id": session_id,
                "target_spiffe_id": clean_target,
                "tenant_id": expected_tenant_id,
                "tool_name": tool_name,
                "window_cumulative_bytes": prospective_bytes,
                "window_unique_destinations": len(prospective_dests),
            }
            raw_proof = json.dumps(proof_payload, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
            sealed_proof = self._keyring.seal(purpose=MICROSEGMENTATION_PROOF_PURPOSE, payload=raw_proof)

        return VerifiedMicrosegmentationOutcome(
            tenant_id=expected_tenant_id,
            policy_id=pol_low,
            origin_spiffe_id=origin_id,
            target_spiffe_id=clean_target,
            rpc_method=clean_method,
            hop_count=len(clean_hops),
            payload_bytes=payload_bytes,
            window_unique_destinations=len(prospective_dests),
            window_cumulative_bytes=prospective_bytes,
            hop_chain_merkle_root=hop_root,
            audit_seq=entry.seq,
            sealed_microsegmentation_proof=sealed_proof,
        )

    def verify_microsegmentation_proof(
        self,
        *,
        sealed_microsegmentation_proof: str,
        expected_tenant_id: str,
        expected_session_id: str,
        expected_tool_name: str,
        expected_actor_subject: str,
        expected_policy_id: str | None = None,
        expected_target_spiffe_id: str | None = None,
        expected_rpc_method: str | None = None,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `security:agentic-microsegmentation-v1` proof."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        _validate_id(expected_session_id, "expected_session_id")
        _validate_id(expected_tool_name, "expected_tool_name")
        if not isinstance(expected_actor_subject, str) or not expected_actor_subject:
            raise ValueError("expected_actor_subject must be a non-empty string.")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if not isinstance(sealed_microsegmentation_proof, str) or not sealed_microsegmentation_proof:
            raise AgenticMicrosegmentationProofError("sealed_microsegmentation_proof must be a non-empty string.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_microsegmentation_proof,
                expected_purpose=MICROSEGMENTATION_PROOF_PURPOSE,
            )
            raw_text = raw_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_text, 16)
            doc = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AgenticMicrosegmentationProofError(
                f"Failed to authenticate microsegmentation proof: {exc}"
            ) from exc

        if not isinstance(doc, dict):
            raise AgenticMicrosegmentationProofError("Decoded microsegmentation proof must be a JSON object.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise AgenticMicrosegmentationProofError("Microsegmentation proof tenant_id mismatch.")
        if doc.get("session_id") != expected_session_id:
            raise AgenticMicrosegmentationProofError("Microsegmentation proof session_id mismatch.")
        if doc.get("tool_name") != expected_tool_name:
            raise AgenticMicrosegmentationProofError("Microsegmentation proof tool_name mismatch.")
        if not hmac.compare_digest(
            str(doc.get("actor_subject", "")).encode("utf-8"), expected_actor_subject.encode("utf-8")
        ):
            raise AgenticMicrosegmentationProofError("Microsegmentation proof actor_subject mismatch.")

        pol_low = str(doc.get("policy_id", "")).lower()
        if expected_policy_id is not None and pol_low != expected_policy_id.lower():
            raise AgenticMicrosegmentationProofError("Microsegmentation proof policy_id mismatch.")
        if expected_target_spiffe_id is not None and doc.get("target_spiffe_id") != expected_target_spiffe_id:
            raise AgenticMicrosegmentationProofError("Microsegmentation proof target_spiffe_id mismatch.")
        if expected_rpc_method is not None and doc.get("rpc_method") != expected_rpc_method:
            raise AgenticMicrosegmentationProofError("Microsegmentation proof rpc_method mismatch.")

        actor_tok = str(doc.get("actor_token_id", ""))
        if not actor_tok or self._policy.is_token_revoked(actor_tok):
            raise AgenticMicrosegmentationProofError("Actor token backing microsegmentation proof has been revoked.")

        audit_seq = doc.get("audit_seq")
        issued_ms = doc.get("issued_at_ms")
        proof_epoch = doc.get("microsegmentation_epoch")
        pin_gen = doc.get("pin_generation")
        hop_cnt = doc.get("hop_count")
        pay_bytes = doc.get("payload_bytes")
        win_dests = doc.get("window_unique_destinations")
        win_bytes = doc.get("window_cumulative_bytes")
        hop_list = doc.get("hop_chain")
        if (
            not all(
                _is_strict_int(x)
                for x in (audit_seq, issued_ms, proof_epoch, pin_gen, hop_cnt, pay_bytes, win_dests, win_bytes)
            )
            or not isinstance(hop_list, list)
            or len(hop_list) != hop_cnt
            or not all(isinstance(x, str) for x in hop_list)
        ):
            raise AgenticMicrosegmentationProofError("Corrupt metadata in microsegmentation proof.")
        assert isinstance(audit_seq, int) and isinstance(issued_ms, int) and isinstance(proof_epoch, int)
        assert isinstance(pin_gen, int) and isinstance(hop_cnt, int) and isinstance(pay_bytes, int)
        assert isinstance(win_dests, int) and isinstance(win_bytes, int)
        if (
            audit_seq <= 0
            or issued_ms < 0
            or proof_epoch <= 0
            or pin_gen <= 0
            or hop_cnt <= 0
            or pay_bytes < 0
            or win_dests <= 0
            or win_bytes < pay_bytes
        ):
            raise AgenticMicrosegmentationProofError("Invalid sequence/timestamp/epoch in microsegmentation proof.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise AgenticMicrosegmentationProofError(f"Audit log integrity check failed: {exc}") from exc
        if audit_seq > len(entries):
            raise AgenticMicrosegmentationProofError("Microsegmentation proof references unknown audit_seq.")
        ledger_entry = entries[audit_seq - 1]
        if (
            ledger_entry.action != "MICROSEGMENTATION_HOP_VERIFIED"
            or ledger_entry.tenant_id != expected_tenant_id
            or not hmac.compare_digest(ledger_entry.actor.encode("utf-8"), expected_actor_subject.encode("utf-8"))
            or ledger_entry.entry_hash != doc.get("audit_entry_hash")
        ):
            raise AgenticMicrosegmentationProofError("Microsegmentation proof ledger lineage verification failed.")
        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise AgenticMicrosegmentationProofError(f"Corrupt ledger details for microsegmentation proof: {exc}") from exc
        for chk_fld in (
            "hop_chain",
            "hop_chain_merkle_root",
            "hop_count",
            "mtls_channel_binding_sha256",
            "origin_spiffe_id",
            "payload_bytes",
            "payload_sha256",
            "pin_generation",
            "policy_id",
            "rpc_method",
            "session_id",
            "target_spiffe_id",
            "tool_name",
            "window_cumulative_bytes",
            "window_unique_destinations",
        ):
            if ledger_details.get(chk_fld) != doc.get(chk_fld):
                raise AgenticMicrosegmentationProofError(f"Microsegmentation proof '{chk_fld}' mismatch against ledger.")

        origin_id = str(doc.get("origin_spiffe_id", ""))
        with self._lock:
            now_ms = self._now_ms_locked()
            secrets_snap = tuple(self._registered_secrets)
            if not (self._min_valid_microsegmentation_epoch <= proof_epoch <= self._microsegmentation_epoch):
                raise AgenticMicrosegmentationProofError("Microsegmentation proof invalidated by epoch rotation.")
            if issued_ms > now_ms or (now_ms - issued_ms) > self._max_proof_age_ms:
                raise AgenticMicrosegmentationProofError("Microsegmentation proof expired or future-dated.")

            live_tup = self._policies_by_tenant.get(expected_tenant_id, {}).get(pol_low)
            if live_tup is None:
                raise AgenticMicrosegmentationProofError("Live MicrosegmentationTopologyPolicy missing for proof.")
            live_pol, _, admin_tok = live_tup
            live_cutoff = now_ms - live_pol.window_duration_ms
            live_events = [
                ev
                for ev in self._origin_window_events.get((expected_tenant_id, pol_low), {}).get(origin_id, ())
                if ev[0] >= live_cutoff
            ]

        if self._policy.is_token_revoked(admin_tok):
            raise AgenticMicrosegmentationProofError("Admin token backing live MicrosegmentationTopologyPolicy revoked.")
        live_active_dests = len({ev[1] for ev in live_events})
        live_active_bytes = sum(ev[2] for ev in live_events)
        if (
            hop_cnt > live_pol.max_hop_chain_depth
            or pay_bytes > live_pol.max_east_west_payload_bytes
            or win_dests > live_pol.max_unique_destinations_per_window
            or win_bytes > live_pol.max_window_egress_bytes
            or live_active_dests > live_pol.max_unique_destinations_per_window
            or live_active_bytes > live_pol.max_window_egress_bytes
        ):
            raise AgenticMicrosegmentationProofError(
                "Proof hop_count, payload_bytes, or sliding-window recon/exfil telemetry breaches live tightened policy."
            )

        # Re-verify every hop in the proof against live tightened edge_rules and rescan for late-registered secrets!
        live_edges = {(e.caller_spiffe_id, e.callee_spiffe_id): e for e in live_pol.edge_rules}
        full_chain = [*hop_list, str(doc.get("target_spiffe_id", ""))]
        rpc_m = str(doc.get("rpc_method", ""))
        for idx in range(len(full_chain) - 1):
            edg = live_edges.get((full_chain[idx], full_chain[idx + 1]))
            if edg is None or rpc_m not in edg.allowed_rpc_methods:
                raise AgenticMicrosegmentationProofError("Proof hop or RPC method revoked by live tightened policy.")
            if (len(full_chain) - 1) > 1 and idx < (len(full_chain) - 2) and not edg.allow_transitive_delegation:
                raise AgenticMicrosegmentationProofError("Transitive delegation revoked on live tightened policy.")
        try:
            _scan_mesh_items(
                (expected_actor_subject, pol_low, expected_session_id, expected_tool_name, rpc_m, *full_chain),
                registered_secrets=secrets_snap,
                context_label=f"MeshProofLive:{pol_low}",
            )
        except AgenticMicrosegmentationError as exc:
            if isinstance(exc, AgenticMicrosegmentationProofError):
                raise
            raise AgenticMicrosegmentationProofError(str(exc)) from exc

        with self._lock:
            watermark = self._evicted_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            t_consumed = self._consumed_seqs_by_tenant.get(expected_tenant_id)
            if audit_seq <= watermark:
                raise AgenticMicrosegmentationProofError(
                    f"Single-use microsegmentation proof replay detected (seq={audit_seq})."
                )
            if t_consumed is not None and audit_seq in t_consumed:
                raise AgenticMicrosegmentationProofError(
                    f"Single-use microsegmentation proof replay detected (seq={audit_seq})."
                )
            if t_consumed is not None and len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT and audit_seq <= min(t_consumed):
                raise AgenticMicrosegmentationProofError(
                    "Out-of-order proof below bounded eviction watermark rejected."
                )

            if consume_once:
                if t_consumed is None:
                    if len(self._consumed_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise AgenticMicrosegmentationProofError("Maximum tracked tenants reached in proof replay cache.")
                    t_consumed = {}
                    self._consumed_seqs_by_tenant[expected_tenant_id] = t_consumed
                if len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    min_seq = min(t_consumed)
                    del t_consumed[min_seq]
                    if min_seq > watermark:
                        self._evicted_seq_watermark_by_tenant[expected_tenant_id] = min_seq
                t_consumed[audit_seq] = None

        return MappingProxyType(dict(doc))
