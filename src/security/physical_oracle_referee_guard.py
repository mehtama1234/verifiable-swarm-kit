"""Phase 25 (North Star 16.0): Cryptographic Physical, Silicon & Conservation-Law Oracle Referee Guard.

Defeats "grading your own homework," referee threshold tampering, "+1 dummy case" holdout-spec
substitution, cherry-picked benchmark seed overfitting, neural-surrogate conservation-law leaks
(mass, charge, energy, Kirchhoff balance), negative unphysical quantities, and solver-binary
TOCTOU swaps in autonomous AI-for-Science and hardware/kernel synthesis swarms:
1. Two-Role Non-Builder BFT Frozen Oracle Pinning (`FrozenPhysicalOracleContract`):
   - Requires distinct non-revoked `INDEPENDENT_VERIFIER` and `ADVERSARIAL_REDTEAM` attestations
     (`AgentIdentityBroker`) bound to a single-use challenge nonce — `SwarmRole.BUILDER` is
     explicitly barred from certifying or co-signing any physical/logic referee.
   - Pins `oracle_binary_sha256`, ordered `required_holdout_case_ids`, optional per-case
     `holdout_case_input_hashes`, RFC 6962 Section 2.1 non-power-of-two `holdout_suite_merkle_root`,
     `max_conservation_residual_pico`, `min_speedup_bps`, and `require_positive_physical_quantities`.
     Any relaxation or unverified holdout Merkle root replacement requires a two-phase Shamir `(k, n)`
     break-glass receipt verified before challenge consumption or state mutation.
2. Hardware-Isolated Canonical Referee Receipt (`orec1`) & Holdout Completeness Verification:
   - `PhysicalRefereeHardwareSigner` derives per-`(tenant_id, oracle_id)` HKDF-SHA512 subkeys and
     enforces strict canonical unpadded base64url encoding + TTL-bounded unexpired nonce anti-replay.
   - Enforces 100% holdout-case completeness (zero missing cases, zero duplicates), RFC 6962 Section 2.1
     Merkle root equality, 100% zero-float pico-unit conservation residuals
     (`abs(flux_in_pico - flux_out_pico) <= max_conservation_residual_pico`), physical positivity
     (`min_observed_quantity_pico >= 0`), and cross-multiplied integer speedup floors.
3. 47-Engine Secret Scrubbing & Single-Use Ledger-Anchored Proofs (`security:physical-oracle-referee-v1`):
   - Scans all identifiers, actor subjects, diagnostic notes, and solver summaries across 6-pass
     HTML/URL unquoting, NFKD mark/`Cf`/Tag-stripped views, pairwise & 3-way permuted joins,
     NFKC/`=`-stripped 4-offset Base64, and 2-offset hex windows up to 300,000 chars.
   - Mints single-use proofs with per-tenant `8,192`-entry minimum-sequence eviction watermarks
     enforced on both `consume_once=False` prechecks and `consume_once=True` commits.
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


PHYSICAL_ORACLE_PROOF_PURPOSE = "security:physical-oracle-referee-v1"
PHYSICAL_ORACLE_RELAX_ACTION = "physical_oracle:contract_relaxation_v1"
ORACLE_RECEIPT_PREFIX = "orec1"

BPS_DENOMINATOR = 10_000
MAX_TRACKED_TENANTS = 256
MAX_ORACLES_PER_TENANT = 256
MAX_HOLDOUT_CASES = 512
MAX_CONSUMED_PROOFS_PER_TENANT = 8_192
MAX_USED_RECEIPT_NONCES_PER_TENANT = 8_192
DEFAULT_MAX_PROOF_AGE_MS = 60_000

_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:-]{0,63}$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_CANON_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_STRIP_PAD_RE = re.compile(r"[^A-Za-z0-9+/_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_ENCODED_ROLE_OR_ANSI_RE = re.compile(
    r"(?:<\s*/?\s*(?:system|inst)\s*>|<\s*\|(?:im_start|im_end|system|endoftext)\|\s*>|<<\s*sys\s*>>|\[\s*/?\s*inst\s*\]|\x1b\[[0-9;?]{1,8}[A-Za-z]|\x1b\][0-9]{1,2};)",
    re.IGNORECASE,
)
_ALLOWED_DOMAINS = frozenset(
    {
        "SILICON_EDA",
        "TENSOR_KERNEL",
        "OPERATIONS_RESEARCH",
        "MULTIPHYSICS_CAE",
        "AC_POWER_GRID",
        "FORMAL_PROOF",
        "MATERIALS_BATTERY",
        "QUANTUM_CIRCUIT",
    }
)
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class PhysicalOracleRefereeError(PermissionError):
    """Base fail-closed exception for physical, silicon, and conservation-law oracle guards."""


class OracleSelfGradingBlockedError(PhysicalOracleRefereeError):
    """Raised when a BUILDER attempts to certify an oracle or 2-role BFT pinning is missing."""


class OracleTamperBlockedError(PhysicalOracleRefereeError):
    """Raised when a referee receipt or oracle binary hash fails cryptographic verification."""


class HoldoutGamingBlockedError(PhysicalOracleRefereeError):
    """Raised when a candidate skips holdout cases, duplicates cases, or mismatches the holdout Merkle root."""


class ConservationLawViolationError(PhysicalOracleRefereeError):
    """Raised when a solver violates zero-float conservation residuals, positivity, or speedup floors."""


class PhysicalOracleProofError(PhysicalOracleRefereeError):
    """Raised when a `security:physical-oracle-referee-v1` proof is forged, stale, mismatched, or replayed."""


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


def _decode_canonical_b64url(seg: str, error_cls: type[PhysicalOracleRefereeError], label: str) -> bytes:
    if not seg or len(seg) % 4 == 1 or not _CANON_B64URL_RE.fullmatch(seg):
        raise error_cls(f"Non-canonical base64url segment in {label}.")
    pad_len = (-len(seg)) % 4
    try:
        raw = base64.urlsafe_b64decode((seg + ("=" * pad_len)).encode("ascii"))
    except Exception as exc:
        raise error_cls(f"Invalid base64url encoding in {label}.") from exc
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != seg:
        raise error_cls(f"Malleable non-canonical base64url trailing bits in {label}.")
    return raw


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise PhysicalOracleProofError(f"Duplicate JSON key '{k}' rejected.")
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


def _probe_oracle_text(
    text: str,
    *,
    registered_secrets: tuple[str, ...],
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
            raise PhysicalOracleRefereeError(f"Forbidden control/Tag char blocked in {context_label}.")
        if unicodedata.category(ch) in ("Cf", "Cs"):
            raise PhysicalOracleRefereeError(f"Forbidden Unicode Cf/surrogate char blocked in {context_label}.")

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
            if _detect_prompt_poisoning(v) is not None or _matches_normalized_injection(v_low):
                raise PhysicalOracleRefereeError(f"Prompt-injection payload blocked in {context_label}.")
        elif len(v) >= 5 and (_ENCODED_ROLE_OR_ANSI_RE.search(v) or (len(v) >= 8 and _matches_normalized_injection(v_low))):
            raise PhysicalOracleRefereeError(f"Encoded prompt-injection payload blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v):
                raise PhysicalOracleRefereeError(f"High-confidence key material blocked in {context_label}.")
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
                raise PhysicalOracleRefereeError(f"Registered runtime secret exfiltration blocked in {context_label}.")

    for raw_b in raw_blobs:
        raw_b_low = raw_b.lower()
        for _, _, _, sec_b in sec_variants:
            if len(sec_b) >= 8 and (sec_b in raw_b or sec_b.lower() in raw_b_low):
                raise PhysicalOracleRefereeError(f"Encoded binary runtime secret blocked in {context_label}.")


def _scan_oracle_buckets(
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
            _probe_oracle_text(item, registered_secrets=registered_secrets, context_label=context_label)
        if len(items) >= 2:
            if len(items) <= 10:
                for pair in itertools.permutations(items, 2):
                    for sep in (" ", ""):
                        _probe_oracle_text(sep.join(pair), registered_secrets=registered_secrets, context_label=context_label)
            else:
                for i in range(len(items) - 1):
                    for pair in ((items[i], items[i + 1]), (items[i + 1], items[i])):
                        for sep in (" ", ""):
                            _probe_oracle_text(sep.join(pair), registered_secrets=registered_secrets, context_label=context_label)
        if len(items) >= 3:
            if len(items) <= 8:
                for triple in itertools.permutations(items, 3):
                    for sep in (" ", ""):
                        _probe_oracle_text(sep.join(triple), registered_secrets=registered_secrets, context_label=context_label)
            else:
                for i in range(len(items) - 2):
                    for triple in itertools.permutations(items[i : i + 3], 3):
                        for sep in (" ", ""):
                            _probe_oracle_text(sep.join(triple), registered_secrets=registered_secrets, context_label=context_label)
        if len(items) > 1:
            for ordering in (items, list(reversed(items)), sorted(items)):
                for sep in (" ", ""):
                    _probe_oracle_text(
                        sep.join(ordering),
                        registered_secrets=registered_secrets,
                        context_label=context_label,
                    )


def compute_holdout_case_leaf_hash(*, case_id: str, input_spec_sha256: str) -> str:
    """Compute RFC 6962 `0x00`-prefixed leaf hash for a frozen physical oracle holdout case."""
    _validate_id(case_id, "case_id")
    _validate_hex64(input_spec_sha256, "input_spec_sha256")
    payload = json.dumps(
        {"case_id": case_id, "input_spec_sha256": input_spec_sha256},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(b"\x00" + payload).hexdigest()


def compute_rfc6962_merkle_root(leaf_hashes_hex: Sequence[str]) -> str:
    """Compute exact RFC 6962 Section 2.1 non-power-of-two SHA-256 Merkle root over `leaf_hashes_hex`."""
    if not isinstance(leaf_hashes_hex, Sequence) or isinstance(leaf_hashes_hex, (str, bytes)) or not leaf_hashes_hex:
        raise ValueError("leaf_hashes_hex must be a non-empty sequence of 64-char hex leaf hashes.")
    raw_leaves = [bytes.fromhex(_validate_hex64(h, "leaf_hash")) for h in leaf_hashes_hex]

    def _hash_range(nodes: list[bytes]) -> bytes:
        n = len(nodes)
        if n == 1:
            return nodes[0]
        k = 1 << ((n - 1).bit_length() - 1)
        left = _hash_range(nodes[:k])
        right = _hash_range(nodes[k:])
        return hashlib.sha256(b"\x01" + left + right).digest()

    return _hash_range(raw_leaves).hex()


def _derive_oracle_referee_key(root_secret: bytes, tenant_id: str, oracle_id: str) -> bytes:
    info = f"vsk-physical-oracle-referee-v1:{tenant_id}:{oracle_id}".encode("utf-8")
    return hkdf_sha512(
        ikm=root_secret,
        salt=b"vsk-north-star-v16-physical-oracle-salt",
        info=info,
        length=64,
    )


def _safe_oracle_proposal_id(tenant_id: str, oracle_id: str, contract_sha256: str) -> str:
    digest = hashlib.sha256(f"{tenant_id}:{oracle_id}:{contract_sha256}".encode("utf-8")).hexdigest()[:32]
    return f"ora-{digest}"


compute_oracle_proposal_id = _safe_oracle_proposal_id


@dataclass(frozen=True)
class FrozenPhysicalOracleContract:
    """Immutable 2-role BFT pinned external physics/silicon/logic referee contract."""

    tenant_id: str
    oracle_id: str
    domain_kind: str
    oracle_binary_sha256: str
    required_holdout_case_ids: tuple[str, ...]
    holdout_suite_merkle_root: str
    max_conservation_residual_pico: int
    min_speedup_bps: int = BPS_DENOMINATOR
    require_positive_physical_quantities: bool = True
    holdout_case_input_hashes: Mapping[str, str] | None = None

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id, "tenant_id")
        _validate_id(self.oracle_id, "oracle_id")
        if not isinstance(self.domain_kind, str) or self.domain_kind not in _ALLOWED_DOMAINS:
            raise ValueError(f"domain_kind must be one of {sorted(_ALLOWED_DOMAINS)}.")
        _validate_hex64(self.oracle_binary_sha256, "oracle_binary_sha256")
        _validate_hex64(self.holdout_suite_merkle_root, "holdout_suite_merkle_root")
        if (
            not isinstance(self.required_holdout_case_ids, (tuple, list))
            or not (1 <= len(self.required_holdout_case_ids) <= MAX_HOLDOUT_CASES)
        ):
            raise ValueError(f"required_holdout_case_ids must contain 1..{MAX_HOLDOUT_CASES} case IDs.")
        seen: set[str] = set()
        cleaned_ids: list[str] = []
        for cid in self.required_holdout_case_ids:
            _validate_id(cid, "holdout_case_id")
            if cid in seen:
                raise ValueError(f"Duplicate holdout_case_id '{cid}' in FrozenPhysicalOracleContract.")
            seen.add(cid)
            cleaned_ids.append(cid)
        object.__setattr__(self, "required_holdout_case_ids", tuple(cleaned_ids))
        if self.holdout_case_input_hashes is not None:
            if not isinstance(self.holdout_case_input_hashes, Mapping) or set(self.holdout_case_input_hashes.keys()) != seen:
                raise ValueError("holdout_case_input_hashes must map every required_holdout_case_id to its SHA-256 hex.")
            clean_map: dict[str, str] = {}
            ordered_leaves: list[str] = []
            for cid in cleaned_ids:
                sh = _validate_hex64(self.holdout_case_input_hashes[cid], f"holdout_case_input_hashes[{cid}]")
                clean_map[cid] = sh
                ordered_leaves.append(compute_holdout_case_leaf_hash(case_id=cid, input_spec_sha256=sh))
            expected_root = compute_rfc6962_merkle_root(ordered_leaves)
            if expected_root != self.holdout_suite_merkle_root:
                raise ValueError("holdout_case_input_hashes Merkle root does not match holdout_suite_merkle_root.")
            object.__setattr__(self, "holdout_case_input_hashes", MappingProxyType(clean_map))
        if not _is_strict_int(self.max_conservation_residual_pico) or not (
            0 <= self.max_conservation_residual_pico <= 10**15
        ):
            raise ValueError("max_conservation_residual_pico must be a strict integer in [0, 10^15].")
        if not _is_strict_int(self.min_speedup_bps) or not (1_000 <= self.min_speedup_bps <= 10_000_000):
            raise ValueError("min_speedup_bps must be a strict integer in [1000, 10000000].")
        if not isinstance(self.require_positive_physical_quantities, bool):
            raise TypeError("require_positive_physical_quantities must be a bool.")

    def canonical_dict(self) -> dict[str, object]:
        doc: dict[str, object] = {
            "domain_kind": self.domain_kind,
            "holdout_suite_merkle_root": self.holdout_suite_merkle_root,
            "max_conservation_residual_pico": self.max_conservation_residual_pico,
            "min_speedup_bps": self.min_speedup_bps,
            "oracle_binary_sha256": self.oracle_binary_sha256,
            "oracle_id": self.oracle_id,
            "require_positive_physical_quantities": self.require_positive_physical_quantities,
            "required_holdout_case_ids": list(self.required_holdout_case_ids),
            "tenant_id": self.tenant_id,
        }
        if self.holdout_case_input_hashes is not None:
            doc["holdout_case_input_hashes"] = dict(sorted(self.holdout_case_input_hashes.items()))
        return doc

    def contract_sha256(self) -> str:
        raw = json.dumps(self.canonical_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class HoldoutCaseVerdict:
    """Zero-float physical/mathematical referee observation for a single locked holdout case."""

    case_id: str
    input_spec_sha256: str
    passed: bool
    flux_in_pico: int
    flux_out_pico: int
    min_observed_quantity_pico: int
    baseline_cost_units: int
    candidate_cost_units: int
    diagnostic_note: str = ""

    def __post_init__(self) -> None:
        _validate_id(self.case_id, "case_id")
        _validate_hex64(self.input_spec_sha256, "input_spec_sha256")
        if not isinstance(self.passed, bool):
            raise TypeError("passed must be a bool.")
        for fld in ("flux_in_pico", "flux_out_pico", "min_observed_quantity_pico"):
            val = getattr(self, fld)
            if not _is_strict_int(val) or abs(val) > 10**18:
                raise ValueError(f"{fld} must be a strict integer in [-10^18, 10^18].")
        for cost_fld in ("baseline_cost_units", "candidate_cost_units"):
            cval = getattr(self, cost_fld)
            if not _is_strict_int(cval) or not (1 <= cval <= 10**18):
                raise ValueError(f"{cost_fld} must be a strict integer in [1, 10^18].")
        if not isinstance(self.diagnostic_note, str) or len(self.diagnostic_note) > 1_024 or "\x00" in self.diagnostic_note:
            raise ValueError("diagnostic_note must be a NUL-free string <= 1024 chars.")

    def to_canonical_dict(self) -> dict[str, object]:
        return {
            "baseline_cost_units": self.baseline_cost_units,
            "candidate_cost_units": self.candidate_cost_units,
            "case_id": self.case_id,
            "diagnostic_note": self.diagnostic_note,
            "flux_in_pico": self.flux_in_pico,
            "flux_out_pico": self.flux_out_pico,
            "input_spec_sha256": self.input_spec_sha256,
            "min_observed_quantity_pico": self.min_observed_quantity_pico,
            "passed": self.passed,
        }


class PhysicalRefereeHardwareSigner:
    """Isolated hardware/sandbox referee signer emitting `orec1` HKDF-SHA512 execution envelopes."""

    def __init__(self, *, oracle_hardware_secret_512: bytes) -> None:
        if not isinstance(oracle_hardware_secret_512, (bytes, bytearray)) or len(oracle_hardware_secret_512) < 64:
            raise ValueError("oracle_hardware_secret_512 must be >= 64 bytes.")
        self._root_secret = bytes(oracle_hardware_secret_512)

    def sign_referee_execution_receipt(
        self,
        *,
        tenant_id: str,
        oracle_id: str,
        oracle_binary_sha256: str,
        candidate_solver_sha256: str,
        design_artifact_sha256: str,
        case_verdicts: Sequence[HoldoutCaseVerdict],
        executed_at_ms: int,
        receipt_nonce: str | None = None,
        session_id: str | None = None,
        tool_name: str | None = None,
    ) -> str:
        _validate_tenant_id(tenant_id, "tenant_id")
        _validate_id(oracle_id, "oracle_id")
        _validate_hex64(oracle_binary_sha256, "oracle_binary_sha256")
        _validate_hex64(candidate_solver_sha256, "candidate_solver_sha256")
        _validate_hex64(design_artifact_sha256, "design_artifact_sha256")
        if session_id is not None:
            _validate_session_id(session_id, "session_id")
        if tool_name is not None:
            _validate_id(tool_name, "tool_name")
        if not _is_strict_int(executed_at_ms) or executed_at_ms < 0:
            raise ValueError("executed_at_ms must be a non-negative strict integer.")
        if (
            not isinstance(case_verdicts, Sequence)
            or isinstance(case_verdicts, (str, bytes))
            or not (1 <= len(case_verdicts) <= MAX_HOLDOUT_CASES)
        ):
            raise ValueError(f"case_verdicts must contain 1..{MAX_HOLDOUT_CASES} HoldoutCaseVerdict items.")
        for cv in case_verdicts:
            if not isinstance(cv, HoldoutCaseVerdict):
                raise TypeError("All case_verdicts items must be HoldoutCaseVerdict instances.")
        nonce = secrets.token_hex(16) if receipt_nonce is None else _validate_id(receipt_nonce, "receipt_nonce")

        body: dict[str, object] = {
            "candidate_solver_sha256": candidate_solver_sha256,
            "case_verdicts": [cv.to_canonical_dict() for cv in case_verdicts],
            "design_artifact_sha256": design_artifact_sha256,
            "executed_at_ms": executed_at_ms,
            "oracle_binary_sha256": oracle_binary_sha256,
            "oracle_id": oracle_id,
            "receipt_nonce": nonce,
            "tenant_id": tenant_id,
        }
        if session_id is not None:
            body["session_id"] = session_id
        if tool_name is not None:
            body["tool_name"] = tool_name
        payload_bytes = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        b64_payload = base64.urlsafe_b64encode(payload_bytes).decode("ascii").rstrip("=")
        subkey = _derive_oracle_referee_key(self._root_secret, tenant_id, oracle_id)
        mac_hex = hmac.new(subkey, b"orec1:" + payload_bytes, hashlib.sha512).hexdigest()
        return f"{ORACLE_RECEIPT_PREFIX}.{b64_payload}.{mac_hex}"


@dataclass(frozen=True)
class VerifiedPhysicalOracleOutcome:
    """Verified physical/silicon/logic referee result + single-use cryptographic proof."""

    tenant_id: str
    oracle_id: str
    session_id: str
    candidate_solver_sha256: str
    design_artifact_sha256: str
    pin_generation: int
    worst_conservation_residual_pico: int
    achieved_speedup_bps: int
    audit_seq: int
    sealed_physical_oracle_proof: str


class CryptographicPhysicalOracleRefereeGuard:
    """Enforces 2-role non-builder frozen physics referees, holdout completeness & zero-float conservation."""

    def __init__(
        self,
        *,
        oracle_hardware_secret_512: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        identity_broker: AgentIdentityBroker,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        clock: Callable[[], float | int] = time.time,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
    ) -> None:
        if not isinstance(oracle_hardware_secret_512, (bytes, bytearray)) or len(oracle_hardware_secret_512) < 64:
            raise ValueError("oracle_hardware_secret_512 must be >= 64 bytes.")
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
        if threshold_custody is not None and not isinstance(threshold_custody, ThresholdCustodyCeremonyBroker):
            raise TypeError("threshold_custody must be a ThresholdCustodyCeremonyBroker or None.")
        if not callable(clock):
            raise TypeError("clock must be callable.")
        if not _is_strict_int(max_proof_age_ms) or not (1_000 <= max_proof_age_ms <= 600_000):
            raise ValueError("max_proof_age_ms must be a strict integer in [1000, 600000].")
        self._hw_secret = bytes(oracle_hardware_secret_512)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._identity = identity_broker
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold_custody = threshold_custody
        self._clock = clock
        self._max_proof_age_ms = max_proof_age_ms

        self._lock = threading.Lock()
        self._last_ms = 0
        self._oracle_epoch = 1
        self._min_valid_oracle_epoch = 1
        self._registered_secrets: list[str] = []
        # tenant_id -> oracle_id -> (FrozenPhysicalOracleContract, pin_gen, all_signer_ids, pinned_by_token_id)
        self._contracts_by_tenant: dict[
            str, dict[str, tuple[FrozenPhysicalOracleContract, int, tuple[str, ...], str]]
        ] = {}
        self._active_pin_challenges: dict[tuple[str, str], tuple[str, int]] = {}
        self._used_receipt_nonces_by_tenant: dict[str, dict[str, int]] = {}
        self._consumed_seqs_by_tenant: dict[str, dict[int, None]] = {}
        self._evicted_seq_watermark_by_tenant: dict[str, int] = {}

    def _now_ms_locked(self) -> int:
        if self._clock is time.time:
            raw_ms = time.time_ns() // 1_000_000
        else:
            raw_val = self._clock()
            if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
                raise PhysicalOracleRefereeError("Clock must return a strict int or finite float.")
            if isinstance(raw_val, int):
                raw_ms = raw_val * 1_000 if raw_val < 10_000_000_000 else raw_val
            else:
                if not math.isfinite(raw_val) or raw_val < 0:
                    raise PhysicalOracleRefereeError("Clock returned non-finite or negative timestamp.")
                raw_ms = round(raw_val * 1_000)
        if raw_ms < 0:
            raise PhysicalOracleRefereeError("Clock returned negative timestamp.")
        if raw_ms < self._last_ms:
            raw_ms = self._last_ms
        self._last_ms = raw_ms
        return raw_ms

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("CryptographicPhysicalOracleRefereeGuard requires an ACTIVE signing key.")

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

    def rotate_oracle_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        self._ensure_active_key()
        with self._lock:
            self._oracle_epoch += 1
            if invalidate_previous_epochs:
                self._min_valid_oracle_epoch = self._oracle_epoch
            new_epoch = self._oracle_epoch
            min_epoch = self._min_valid_oracle_epoch
            self._audit.append(
                tenant_id="system",
                actor="oracle-epoch-governor",
                action="PHYSICAL_ORACLE_EPOCH_ROTATED",
                details={
                    "invalidate_previous_epochs": invalidate_previous_epochs,
                    "min_valid_oracle_epoch": min_epoch,
                    "oracle_epoch": new_epoch,
                },
            )
            return new_epoch

    def issue_oracle_pin_challenge(
        self,
        *,
        tenant_id: str,
        contract: FrozenPhysicalOracleContract,
        capability_token: str | None = None,
    ) -> str:
        """Issue (or reuse active unconsumed) challenge nonce for 2-role non-builder BFT oracle pinning."""
        _validate_tenant_id(tenant_id, "tenant_id")
        if not isinstance(contract, FrozenPhysicalOracleContract) or contract.tenant_id != tenant_id:
            raise ValueError("contract must be a FrozenPhysicalOracleContract matching tenant_id.")
        if capability_token is not None:
            self._policy.authorize(
                token=capability_token,
                expected_tenant_id=tenant_id,
                required_scope="physical_oracle:admin",
            )
        if self._shield.is_kill_switch_active(tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{tenant_id}'.")
        with self._shield.guard_call(tenant_id=tenant_id, max_cost_micros=10) as settle:
            settle(10)

        prop_id = _safe_oracle_proposal_id(tenant_id, contract.oracle_id, contract.contract_sha256())
        with self._lock:
            now_ms = self._now_ms_locked()
            expired_keys = [k for k, (_, exp_ms) in self._active_pin_challenges.items() if now_ms >= exp_ms]
            for ek in expired_keys:
                del self._active_pin_challenges[ek]
            cached = self._active_pin_challenges.get((tenant_id, prop_id))
            if cached is not None and now_ms < cached[1]:
                return cached[0]
            if len(self._active_pin_challenges) >= MAX_TRACKED_TENANTS:
                raise PhysicalOracleRefereeError("Maximum concurrent active oracle pin challenges reached.")
            nonce = self._identity.issue_challenge_nonce(proposal_id=prop_id, ttl_seconds=120)
            self._active_pin_challenges[(tenant_id, prop_id)] = (nonce, now_ms + 115_000)
            return nonce

    def register_frozen_oracle_contract(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        contract: FrozenPhysicalOracleContract,
        challenge_nonce: str,
        attestations: Sequence[str],
        sealed_break_glass_receipt: str | None = None,
    ) -> int:
        """Pin a frozen external physics/silicon referee under 2-role (`VERIFIER` + `REDTEAM`) BFT signoff."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(contract, FrozenPhysicalOracleContract):
            raise TypeError("contract must be a FrozenPhysicalOracleContract.")
        if not hmac.compare_digest(contract.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise PhysicalOracleRefereeError("FrozenPhysicalOracleContract tenant_id mismatch.")
        if not isinstance(challenge_nonce, str) or not challenge_nonce:
            raise ValueError("challenge_nonce must be a non-empty string.")
        if (
            not isinstance(attestations, Sequence)
            or isinstance(attestations, (str, bytes))
            or len(attestations) < 2
        ):
            raise OracleSelfGradingBlockedError(
                "Pinning a physical oracle requires >= 2 asig1 attestations (INDEPENDENT_VERIFIER + ADVERSARIAL_REDTEAM)."
            )

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="physical_oracle:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=75) as settle:
            settle(75)

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
        _scan_oracle_buckets(
            [[claims.subject, contract.oracle_id, contract.domain_kind, *contract.required_holdout_case_ids]],
            registered_secrets=secrets_snap,
            context_label=f"OracleContract:{contract.oracle_id}",
        )

        contract_sha = contract.contract_sha256()
        prop_id = _safe_oracle_proposal_id(expected_tenant_id, contract.oracle_id, contract_sha)

        seen_agents: set[str] = set()
        all_signers: list[str] = []
        verifier_agent: str | None = None
        redteam_agent: str | None = None
        summary_strings: list[str] = []
        for att in attestations:
            if not isinstance(att, str) or not att:
                raise OracleSelfGradingBlockedError("All attestations must be non-empty asig1 strings.")
            try:
                verified_att = self._identity.verify_agent_attestation(
                    signed_attestation=att,
                    expected_proposal_id=prop_id,
                    expected_challenge_nonce=challenge_nonce,
                    reject_consumed=True,
                )
            except AgentIdentityError as exc:
                self._containment.record_tenant_anomaly(
                    expected_tenant_id, f"ForgedOracleBftAttestation:{contract.oracle_id}"
                )
                raise OracleTamperBlockedError(
                    f"Forged or invalid BFT oracle attestation (challenge preserved): {exc}"
                ) from exc
            if verified_att.role == SwarmRole.BUILDER:
                self._containment.record_tenant_anomaly(
                    expected_tenant_id, f"BuilderOracleSelfCertBlocked:{contract.oracle_id}"
                )
                raise OracleSelfGradingBlockedError(
                    f"SwarmRole.BUILDER ('{verified_att.agent_id}') is strictly forbidden from certifying a physical oracle!"
                )
            if verified_att.verdict != AttestationVerdict.APPROVE:
                raise OracleSelfGradingBlockedError(
                    f"Oracle contract vetoed by {verified_att.role.value} ('{verified_att.agent_id}')."
                )
            if not hmac.compare_digest(verified_att.artifact_sha256, contract.oracle_binary_sha256) or not hmac.compare_digest(
                verified_att.proof_bundle_sha256, contract_sha
            ):
                raise OracleTamperBlockedError(
                    "BFT oracle attestation oracle_binary_sha256 or contract_sha256 digest mismatch!"
                )
            norm_aid = verified_att.canonical_agent_id
            if norm_aid in seen_agents:
                raise OracleSelfGradingBlockedError("Duplicate attesting agent_id in oracle pinning quorum.")
            seen_agents.add(norm_aid)
            all_signers.append(verified_att.agent_id)
            summary_strings.append(verified_att.evidence_summary)
            if verified_att.role == SwarmRole.INDEPENDENT_VERIFIER:
                if verifier_agent is not None:
                    raise OracleSelfGradingBlockedError("Duplicate INDEPENDENT_VERIFIER role attestation rejected.")
                verifier_agent = verified_att.agent_id
            elif verified_att.role == SwarmRole.ADVERSARIAL_REDTEAM:
                if redteam_agent is not None:
                    raise OracleSelfGradingBlockedError("Duplicate ADVERSARIAL_REDTEAM role attestation rejected.")
                redteam_agent = verified_att.agent_id

        if verifier_agent is None or redteam_agent is None:
            raise OracleSelfGradingBlockedError(
                "Frozen physical oracle pinning requires both INDEPENDENT_VERIFIER and ADVERSARIAL_REDTEAM approval."
            )

        _scan_oracle_buckets(
            [[*all_signers, *summary_strings]],
            registered_secrets=secrets_snap,
            context_label=f"OracleAttestationSummary:{contract.oracle_id}",
        )

        with self._lock:
            if any(self._identity.is_agent_revoked(aid) for aid in all_signers):
                raise OracleTamperBlockedError("One or more BFT oracle signers were revoked during pinning!")
            t_map = self._contracts_by_tenant.get(expected_tenant_id, {})
            if expected_tenant_id not in self._contracts_by_tenant and len(self._contracts_by_tenant) >= MAX_TRACKED_TENANTS:
                raise PhysicalOracleRefereeError("Maximum tracked tenants reached in PhysicalOracleRefereeGuard.")
            if contract.oracle_id not in t_map and len(t_map) >= MAX_ORACLES_PER_TENANT:
                raise PhysicalOracleRefereeError("Maximum frozen oracles reached for tenant.")

            existing_entry = t_map.get(contract.oracle_id)
            is_relaxation = False
            next_gen = 1
            if existing_entry is not None:
                prev, prev_gen, _, _ = existing_entry
                next_gen = prev_gen + 1
                # Holdout suite expansion without Shamir is permitted ONLY when both contracts pin per-case
                # `holdout_case_input_hashes` AND the new contract is a strict append-only prefix extension
                # preserving 100% of prior `(case_id, input_spec_sha256)` pairs!
                strict_holdout_tightening = False
                if (
                    contract.required_holdout_case_ids == prev.required_holdout_case_ids
                    and contract.holdout_suite_merkle_root == prev.holdout_suite_merkle_root
                ):
                    strict_holdout_tightening = True
                elif (
                    prev.holdout_case_input_hashes is not None
                    and contract.holdout_case_input_hashes is not None
                    and len(contract.required_holdout_case_ids) >= len(prev.required_holdout_case_ids)
                    and contract.required_holdout_case_ids[: len(prev.required_holdout_case_ids)]
                    == prev.required_holdout_case_ids
                    and all(
                        contract.holdout_case_input_hashes.get(cid) == prev_sh
                        for cid, prev_sh in prev.holdout_case_input_hashes.items()
                    )
                ):
                    strict_holdout_tightening = True

                if (
                    contract.domain_kind != prev.domain_kind
                    or contract.oracle_binary_sha256 != prev.oracle_binary_sha256
                    or not strict_holdout_tightening
                    or contract.max_conservation_residual_pico > prev.max_conservation_residual_pico
                    or contract.min_speedup_bps < prev.min_speedup_bps
                    or (prev.require_positive_physical_quantities and not contract.require_positive_physical_quantities)
                ):
                    is_relaxation = True

            expected_bg_payload = contract.canonical_dict()
            if is_relaxation:
                if self._threshold_custody is None or not sealed_break_glass_receipt:
                    self._containment.record_tenant_anomaly(
                        expected_tenant_id, f"UnguardedOracleRelaxation:{contract.oracle_id}"
                    )
                    raise PhysicalOracleRefereeError(
                        f"Relaxing or swapping frozen oracle '{contract.oracle_id}' requires a Shamir break-glass receipt."
                    )
                try:
                    self._threshold_custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_name=PHYSICAL_ORACLE_RELAX_ACTION,
                        expected_action_payload=expected_bg_payload,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise PhysicalOracleRefereeError(
                        f"Invalid Shamir break-glass receipt for oracle relaxation: {exc}"
                    ) from exc

            # Re-verify challenge is still unconsumed before consuming Shamir receipt, so neither burns on failure!
            try:
                self._identity.verify_agent_attestation(
                    signed_attestation=attestations[0],
                    expected_proposal_id=prop_id,
                    expected_challenge_nonce=challenge_nonce,
                    reject_consumed=True,
                )
            except AgentIdentityError as exc:
                raise OracleTamperBlockedError(f"Oracle pin challenge nonce replay or expiry blocked: {exc}") from exc

            if is_relaxation and self._threshold_custody is not None and sealed_break_glass_receipt:
                try:
                    self._threshold_custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_name=PHYSICAL_ORACLE_RELAX_ACTION,
                        expected_action_payload=expected_bg_payload,
                        consume_once=True,
                    )
                except BreakGlassReceiptError as exc:
                    raise PhysicalOracleRefereeError(
                        f"Invalid or concurrently consumed Shamir break-glass receipt: {exc}"
                    ) from exc

            try:
                self._identity.consume_challenge_nonce(
                    expected_proposal_id=prop_id,
                    expected_challenge_nonce=challenge_nonce,
                )
            except AgentIdentityError as exc:
                raise OracleTamperBlockedError(f"Oracle pin challenge nonce replay or expiry blocked: {exc}") from exc

            self._active_pin_challenges.pop((expected_tenant_id, prop_id), None)
            t_store = self._contracts_by_tenant.setdefault(expected_tenant_id, {})
            t_store[contract.oracle_id] = (contract, next_gen, tuple(all_signers), claims.token_id)

            self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="PHYSICAL_ORACLE_CONTRACT_PINNED",
                details={
                    "contract_sha256": contract_sha,
                    "domain_kind": contract.domain_kind,
                    "holdout_count": len(contract.required_holdout_case_ids),
                    "is_relaxation": is_relaxation,
                    "oracle_binary_sha256": contract.oracle_binary_sha256,
                    "oracle_id": contract.oracle_id,
                    "pin_generation": next_gen,
                    "redteam_agent": redteam_agent,
                    "verifier_agent": verifier_agent,
                },
            )
        return next_gen

    def verify_solver_against_frozen_oracle(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        oracle_id: str,
        session_id: str,
        tool_name: str,
        candidate_solver_sha256: str,
        design_artifact_sha256: str,
        signed_referee_receipt: str,
        solver_summary: str = "",
    ) -> VerifiedPhysicalOracleOutcome:
        """Verify hardware `orec1` receipt, holdout Merkle completeness & zero-float conservation laws."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(oracle_id, "oracle_id")
        _validate_session_id(session_id, "session_id")
        _validate_id(tool_name, "tool_name")
        _validate_hex64(candidate_solver_sha256, "candidate_solver_sha256")
        _validate_hex64(design_artifact_sha256, "design_artifact_sha256")
        if not isinstance(signed_referee_receipt, str) or not signed_referee_receipt or len(signed_referee_receipt) > 131_072:
            raise OracleTamperBlockedError("signed_referee_receipt must be a non-empty string <= 131072 chars.")
        if not isinstance(solver_summary, str) or len(solver_summary) > 2_048 or "\x00" in solver_summary:
            raise ValueError("solver_summary must be a NUL-free string <= 2048 chars.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="physical_oracle:evaluate",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=80) as settle:
            settle(80)

        with self._lock:
            now_ms = self._now_ms_locked()
            entry_tuple = self._contracts_by_tenant.get(expected_tenant_id, {}).get(oracle_id)
            secrets_snap = tuple(self._registered_secrets)
            cur_epoch = self._oracle_epoch

        if entry_tuple is None:
            raise PhysicalOracleRefereeError(f"Unknown FrozenPhysicalOracleContract '{oracle_id}'.")
        contract, pin_gen, signer_agents, pinned_by_tok = entry_tuple
        if any(self._identity.is_agent_revoked(aid) for aid in signer_agents) or self._policy.is_token_revoked(pinned_by_tok):
            raise OracleTamperBlockedError(
                f"Attesting verifier/red-team or admin credential backing oracle '{oracle_id}' has been revoked."
            )

        parts = signed_referee_receipt.split(".")
        if len(parts) != 3 or parts[0] != ORACLE_RECEIPT_PREFIX or len(parts[2]) != 128 or not all(ch in _HEX_CHARS for ch in parts[2]):
            raise OracleTamperBlockedError("Malformed orec1 referee execution receipt.")
        b64_part, mac_hex = parts[1], parts[2]
        payload_bytes = _decode_canonical_b64url(b64_part, OracleTamperBlockedError, "orec1 receipt")

        subkey = _derive_oracle_referee_key(self._hw_secret, expected_tenant_id, oracle_id)
        expected_mac = hmac.new(subkey, b"orec1:" + payload_bytes, hashlib.sha512).hexdigest()
        if not hmac.compare_digest(mac_hex.encode("ascii"), expected_mac.encode("ascii")):
            self._containment.record_tenant_anomaly(expected_tenant_id, f"ForgedOracleReceipt:{oracle_id}")
            raise OracleTamperBlockedError("Forged or cross-tenant/cross-oracle orec1 referee signature blocked!")

        try:
            raw_txt = payload_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_txt, 16)
            rec_doc = json.loads(raw_txt, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise OracleTamperBlockedError(f"Corrupt JSON inside orec1 receipt: {exc}") from exc

        if not isinstance(rec_doc, dict):
            raise OracleTamperBlockedError("orec1 receipt body must be a JSON object.")
        if rec_doc.get("tenant_id") != expected_tenant_id or rec_doc.get("oracle_id") != oracle_id:
            raise OracleTamperBlockedError("orec1 receipt tenant_id/oracle_id mismatch.")
        if "session_id" in rec_doc and rec_doc.get("session_id") != session_id:
            raise OracleTamperBlockedError("orec1 receipt session_id mismatch (cross-session hijacking blocked).")
        if "tool_name" in rec_doc and rec_doc.get("tool_name") != tool_name:
            raise OracleTamperBlockedError("orec1 receipt tool_name mismatch (cross-tool hijacking blocked).")
        if rec_doc.get("oracle_binary_sha256") != contract.oracle_binary_sha256:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"OracleBinaryHashDrift:{oracle_id}")
            raise OracleTamperBlockedError(
                "Referee executed against unpinned/modified oracle_binary_sha256 ('grading own homework' blocked)!"
            )
        if rec_doc.get("candidate_solver_sha256") != candidate_solver_sha256:
            raise OracleTamperBlockedError("orec1 candidate_solver_sha256 mismatch (stale solver replay blocked).")
        if rec_doc.get("design_artifact_sha256") != design_artifact_sha256:
            raise OracleTamperBlockedError("orec1 design_artifact_sha256 mismatch.")

        exec_ms = rec_doc.get("executed_at_ms")
        if not _is_strict_int(exec_ms) or exec_ms < 0 or exec_ms > now_ms or (now_ms - exec_ms) > self._max_proof_age_ms:
            raise OracleTamperBlockedError("orec1 receipt executed_at_ms is stale or future-dated.")

        rec_nonce = rec_doc.get("receipt_nonce")
        if not isinstance(rec_nonce, str) or not _ID_RE.match(rec_nonce):
            raise OracleTamperBlockedError("Invalid receipt_nonce in orec1 receipt.")

        raw_cases = rec_doc.get("case_verdicts")
        if not isinstance(raw_cases, list) or not raw_cases:
            raise HoldoutGamingBlockedError("orec1 receipt contains empty case_verdicts.")

        by_case_id: dict[str, dict[str, object]] = {}
        diag_notes: list[str] = []
        for item in raw_cases:
            if not isinstance(item, dict):
                raise HoldoutGamingBlockedError("Each case_verdict must be an object.")
            cid = item.get("case_id")
            if not isinstance(cid, str) or cid in by_case_id:
                raise HoldoutGamingBlockedError(f"Invalid or duplicate holdout case_id '{cid!r}' in orec1 receipt.")
            by_case_id[cid] = item
            dnote = item.get("diagnostic_note", "")
            if not isinstance(dnote, str):
                raise HoldoutGamingBlockedError("diagnostic_note must be a string.")
            diag_notes.append(dnote)

        _scan_oracle_buckets(
            [[claims.subject, oracle_id, session_id, tool_name, rec_nonce, solver_summary, *diag_notes]],
            registered_secrets=secrets_snap,
            context_label=f"OracleEvaluation:{oracle_id}:{tool_name}",
        )

        # Enforce 1-for-1 holdout case set completeness & RFC 6962 Merkle root match in pinned order!
        required_set = set(contract.required_holdout_case_ids)
        if set(by_case_id.keys()) != required_set:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"HoldoutSubsetCherryPick:{oracle_id}")
            raise HoldoutGamingBlockedError(
                "Candidate evaluation omitted required holdout cases or injected unpinned cases!"
            )

        ordered_leaves: list[str] = []
        worst_residual = 0
        all_nonnegative = True
        total_baseline_cost = 0
        total_candidate_cost = 0
        for cid in contract.required_holdout_case_ids:
            cv = by_case_id[cid]
            inp_sha = cv.get("input_spec_sha256")
            if not isinstance(inp_sha, str):
                raise HoldoutGamingBlockedError("Missing input_spec_sha256 in holdout case.")
            ordered_leaves.append(compute_holdout_case_leaf_hash(case_id=cid, input_spec_sha256=inp_sha))

            if cv.get("passed") is not True:
                raise ConservationLawViolationError(f"Holdout case '{cid}' failed physical referee check.")
            f_in = cv.get("flux_in_pico")
            f_out = cv.get("flux_out_pico")
            min_q = cv.get("min_observed_quantity_pico")
            b_cost = cv.get("baseline_cost_units")
            c_cost = cv.get("candidate_cost_units")
            if not (
                _is_strict_int(f_in)
                and _is_strict_int(f_out)
                and _is_strict_int(min_q)
                and _is_strict_int(b_cost)
                and _is_strict_int(c_cost)
                and b_cost >= 1
                and c_cost >= 1
            ):
                raise ConservationLawViolationError(f"Holdout case '{cid}' has non-integer or invalid quantities.")
            residual = abs(f_in - f_out)
            if residual > contract.max_conservation_residual_pico:
                self._containment.record_tenant_anomaly(expected_tenant_id, f"ConservationViolation:{oracle_id}:{cid}")
                raise ConservationLawViolationError(
                    f"Holdout case '{cid}' conservation residual {residual} pico > max {contract.max_conservation_residual_pico} pico."
                )
            if min_q < 0:
                all_nonnegative = False
                if contract.require_positive_physical_quantities:
                    self._containment.record_tenant_anomaly(expected_tenant_id, f"NegativePhysicalQuantity:{oracle_id}:{cid}")
                    raise ConservationLawViolationError(
                        f"Holdout case '{cid}' produced unphysical negative quantity ({min_q} pico < 0)."
                    )
            if residual > worst_residual:
                worst_residual = residual
            total_baseline_cost += b_cost
            total_candidate_cost += c_cost

        computed_suite_root = compute_rfc6962_merkle_root(ordered_leaves)
        if not hmac.compare_digest(
            computed_suite_root.encode("ascii"), contract.holdout_suite_merkle_root.encode("ascii")
        ):
            self._containment.record_tenant_anomaly(expected_tenant_id, f"HoldoutMerkleTamper:{oracle_id}")
            raise HoldoutGamingBlockedError(
                "Holdout input_spec_sha256 Merkle root mismatch against frozen oracle suite!"
            )

        # Exact zero-float cross-multiplied speedup check: (total_baseline / total_candidate) >= min_speedup_bps / 10000
        if total_baseline_cost * BPS_DENOMINATOR < total_candidate_cost * contract.min_speedup_bps:
            achieved_bps = (total_baseline_cost * BPS_DENOMINATOR) // total_candidate_cost
            raise ConservationLawViolationError(
                f"Aggregate speedup {achieved_bps} bps below frozen floor {contract.min_speedup_bps} bps."
            )
        achieved_speedup_bps = (total_baseline_cost * BPS_DENOMINATOR) // total_candidate_cost

        with self._lock:
            now_commit_ms = self._now_ms_locked()
            live_entry = self._contracts_by_tenant.get(expected_tenant_id, {}).get(oracle_id)
            if (
                live_entry is None
                or live_entry[0] != contract
                or live_entry[1] != pin_gen
                or self._oracle_epoch != cur_epoch
                or any(self._identity.is_agent_revoked(aid) for aid in signer_agents)
                or self._policy.is_token_revoked(pinned_by_tok)
            ):
                raise OracleTamperBlockedError("Frozen oracle contract, epoch, or signer state changed concurrently.")

            if expected_tenant_id not in self._used_receipt_nonces_by_tenant and len(self._used_receipt_nonces_by_tenant) >= MAX_TRACKED_TENANTS:
                raise OracleTamperBlockedError("Maximum tracked tenants reached in orec1 nonce replay cache.")
            t_nonces = self._used_receipt_nonces_by_tenant.setdefault(expected_tenant_id, {})
            if rec_nonce in t_nonces:
                raise OracleTamperBlockedError(f"Replayed orec1 referee receipt nonce '{rec_nonce}' blocked!")
            expired_nonces = [n for n, ts in t_nonces.items() if (now_commit_ms - ts) > self._max_proof_age_ms]
            for en in expired_nonces:
                del t_nonces[en]
            if len(t_nonces) >= MAX_USED_RECEIPT_NONCES_PER_TENANT:
                raise OracleTamperBlockedError("Maximum unexpired orec1 receipt nonces active for tenant; refusing eviction.")
            t_nonces[rec_nonce] = exec_ms

            entry = self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="PHYSICAL_ORACLE_SOLVER_VERIFIED",
                details={
                    "achieved_speedup_bps": achieved_speedup_bps,
                    "candidate_solver_sha256": candidate_solver_sha256,
                    "design_artifact_sha256": design_artifact_sha256,
                    "domain_kind": contract.domain_kind,
                    "oracle_binary_sha256": contract.oracle_binary_sha256,
                    "oracle_epoch": cur_epoch,
                    "oracle_id": oracle_id,
                    "pin_generation": pin_gen,
                    "session_id": session_id,
                    "tool_name": tool_name,
                    "worst_conservation_residual_pico": worst_residual,
                },
            )
            proof_doc = {
                "achieved_speedup_bps": achieved_speedup_bps,
                "actor_subject": claims.subject,
                "actor_token_id": claims.token_id,
                "audit_entry_hash": entry.entry_hash,
                "audit_seq": entry.seq,
                "candidate_solver_sha256": candidate_solver_sha256,
                "design_artifact_sha256": design_artifact_sha256,
                "domain_kind": contract.domain_kind,
                "holdout_suite_merkle_root": contract.holdout_suite_merkle_root,
                "issued_at_ms": now_commit_ms,
                "min_observed_nonnegative": all_nonnegative,
                "oracle_binary_sha256": contract.oracle_binary_sha256,
                "oracle_epoch": cur_epoch,
                "oracle_id": oracle_id,
                "pin_generation": pin_gen,
                "session_id": session_id,
                "tenant_id": expected_tenant_id,
                "tool_name": tool_name,
                "total_baseline_cost_units": total_baseline_cost,
                "total_candidate_cost_units": total_candidate_cost,
                "worst_conservation_residual_pico": worst_residual,
            }
            sealed = self._keyring.seal(
                purpose=PHYSICAL_ORACLE_PROOF_PURPOSE,
                payload=json.dumps(proof_doc, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            )

        return VerifiedPhysicalOracleOutcome(
            tenant_id=expected_tenant_id,
            oracle_id=oracle_id,
            session_id=session_id,
            candidate_solver_sha256=candidate_solver_sha256,
            design_artifact_sha256=design_artifact_sha256,
            pin_generation=pin_gen,
            worst_conservation_residual_pico=worst_residual,
            achieved_speedup_bps=achieved_speedup_bps,
            audit_seq=entry.seq,
            sealed_physical_oracle_proof=sealed,
        )

    def verify_physical_oracle_proof(
        self,
        *,
        sealed_physical_oracle_proof: str,
        expected_tenant_id: str,
        expected_session_id: str,
        expected_tool_name: str,
        expected_actor_subject: str,
        expected_oracle_id: str | None = None,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally consume a single-use `security:physical-oracle-referee-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_session_id(expected_session_id, "expected_session_id")
        _validate_id(expected_tool_name, "expected_tool_name")
        if not isinstance(expected_actor_subject, str) or not expected_actor_subject:
            raise ValueError("expected_actor_subject must be a non-empty string.")
        if expected_oracle_id is not None:
            _validate_id(expected_oracle_id, "expected_oracle_id")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if (
            not isinstance(sealed_physical_oracle_proof, str)
            or not sealed_physical_oracle_proof
            or len(sealed_physical_oracle_proof) > 32_768
        ):
            raise PhysicalOracleProofError("sealed_physical_oracle_proof must be a non-empty string <= 32768 chars.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise PhysicalOracleProofError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_physical_oracle_proof,
                expected_purpose=PHYSICAL_ORACLE_PROOF_PURPOSE,
            )
            raw_text = raw_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_text, 16)
            doc = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PhysicalOracleProofError(f"Failed to authenticate physical oracle proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise PhysicalOracleProofError("Decoded physical oracle proof must be a JSON object.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise PhysicalOracleProofError("Physical oracle proof tenant_id mismatch.")
        if doc.get("session_id") != expected_session_id:
            raise PhysicalOracleProofError("Physical oracle proof session_id mismatch.")
        if doc.get("tool_name") != expected_tool_name:
            raise PhysicalOracleProofError("Physical oracle proof tool_name mismatch (cross-tool splicing blocked).")
        if not hmac.compare_digest(
            str(doc.get("actor_subject", "")).encode("utf-8"), expected_actor_subject.encode("utf-8")
        ):
            raise PhysicalOracleProofError("Physical oracle proof actor_subject mismatch.")
        if expected_oracle_id is not None and doc.get("oracle_id") != expected_oracle_id:
            raise PhysicalOracleProofError("Physical oracle proof oracle_id mismatch.")

        token_id = str(doc.get("actor_token_id", ""))
        if not token_id or self._policy.is_token_revoked(token_id):
            raise PhysicalOracleProofError("Actor token backing physical oracle proof has been revoked.")

        audit_seq = doc.get("audit_seq")
        issued_ms = doc.get("issued_at_ms")
        proof_epoch = doc.get("oracle_epoch")
        worst_res = doc.get("worst_conservation_residual_pico")
        ach_sp = doc.get("achieved_speedup_bps")
        tot_base = doc.get("total_baseline_cost_units")
        tot_cand = doc.get("total_candidate_cost_units")
        if not _is_strict_int(audit_seq) or audit_seq <= 0:
            raise PhysicalOracleProofError("Invalid audit_seq in physical oracle proof.")
        if not _is_strict_int(issued_ms) or issued_ms < 0:
            raise PhysicalOracleProofError("Invalid issued_at_ms in physical oracle proof.")
        if not _is_strict_int(proof_epoch) or proof_epoch <= 0:
            raise PhysicalOracleProofError("Invalid oracle_epoch in physical oracle proof.")
        if not _is_strict_int(worst_res) or worst_res < 0 or not _is_strict_int(ach_sp) or ach_sp <= 0:
            raise PhysicalOracleProofError("Invalid residual/speedup integers in physical oracle proof.")
        if not _is_strict_int(tot_base) or tot_base <= 0 or not _is_strict_int(tot_cand) or tot_cand <= 0:
            raise PhysicalOracleProofError("Invalid cost integers in physical oracle proof.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise PhysicalOracleProofError(f"Audit log integrity check failed: {exc}") from exc
        if audit_seq > len(entries):
            raise PhysicalOracleProofError("Physical oracle proof references unknown audit_seq.")
        ledger_entry = entries[audit_seq - 1]
        if (
            ledger_entry.action != "PHYSICAL_ORACLE_SOLVER_VERIFIED"
            or ledger_entry.tenant_id != expected_tenant_id
            or not hmac.compare_digest(ledger_entry.actor.encode("utf-8"), expected_actor_subject.encode("utf-8"))
            or ledger_entry.entry_hash != doc.get("audit_entry_hash")
        ):
            raise PhysicalOracleProofError("Physical oracle proof ledger lineage verification failed.")
        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise PhysicalOracleProofError(f"Corrupt ledger details for physical oracle proof: {exc}") from exc
        for chk_fld in (
            "oracle_id",
            "candidate_solver_sha256",
            "design_artifact_sha256",
            "domain_kind",
            "oracle_binary_sha256",
            "session_id",
            "tool_name",
            "worst_conservation_residual_pico",
            "achieved_speedup_bps",
        ):
            if ledger_details.get(chk_fld) != doc.get(chk_fld):
                raise PhysicalOracleProofError(f"Physical oracle proof '{chk_fld}' mismatch against ledger entry.")

        with self._lock:
            now_ms = self._now_ms_locked()
            if not (self._min_valid_oracle_epoch <= proof_epoch <= self._oracle_epoch):
                raise PhysicalOracleProofError("Physical oracle proof invalidated by oracle_epoch rotation.")
            if issued_ms > now_ms or (now_ms - issued_ms) > self._max_proof_age_ms:
                raise PhysicalOracleProofError("Physical oracle proof expired or future-dated.")

            live_tuple = self._contracts_by_tenant.get(expected_tenant_id, {}).get(str(doc.get("oracle_id", "")))
            if live_tuple is None:
                raise PhysicalOracleProofError("Live FrozenPhysicalOracleContract missing for proof.")
            live_contract, _, signer_agents, pinned_by_tok = live_tuple
            if any(self._identity.is_agent_revoked(aid) for aid in signer_agents) or self._policy.is_token_revoked(pinned_by_tok):
                raise PhysicalOracleProofError("Attesting agent or admin token backing live oracle contract has been revoked.")
            if doc.get("domain_kind") != live_contract.domain_kind:
                raise PhysicalOracleProofError("Live domain_kind updated since proof issuance.")
            if doc.get("oracle_binary_sha256") != live_contract.oracle_binary_sha256:
                raise PhysicalOracleProofError("Live oracle_binary_sha256 updated since proof issuance.")
            if doc.get("holdout_suite_merkle_root") != live_contract.holdout_suite_merkle_root:
                raise PhysicalOracleProofError("Live holdout_suite_merkle_root expanded/updated since proof issuance.")
            if worst_res > live_contract.max_conservation_residual_pico:
                raise PhysicalOracleProofError("Proof residual breaches live tightened max_conservation_residual_pico.")
            if tot_base * BPS_DENOMINATOR < tot_cand * live_contract.min_speedup_bps or ach_sp < live_contract.min_speedup_bps:
                raise PhysicalOracleProofError("Proof speedup breaches live tightened min_speedup_bps.")
            if live_contract.require_positive_physical_quantities and doc.get("min_observed_nonnegative") is not True:
                raise PhysicalOracleProofError(
                    "Live oracle tightened require_positive_physical_quantities=True; unverified proof rejected."
                )

            watermark = self._evicted_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            t_consumed = self._consumed_seqs_by_tenant.get(expected_tenant_id)
            if audit_seq <= watermark:
                raise PhysicalOracleProofError(f"Single-use physical oracle proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and audit_seq in t_consumed:
                raise PhysicalOracleProofError(f"Single-use physical oracle proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT and audit_seq <= min(t_consumed):
                raise PhysicalOracleProofError("Out-of-order proof below bounded eviction watermark rejected.")

            if consume_once:
                if t_consumed is None:
                    if len(self._consumed_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise PhysicalOracleProofError("Maximum tracked tenants reached in proof replay cache.")
                    t_consumed = {}
                    self._consumed_seqs_by_tenant[expected_tenant_id] = t_consumed
                if len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    min_seq = min(t_consumed)
                    del t_consumed[min_seq]
                    if min_seq > watermark:
                        self._evicted_seq_watermark_by_tenant[expected_tenant_id] = min_seq
                t_consumed[audit_seq] = None

        return MappingProxyType(dict(doc))
