"""Phase 24 (North Star 15.0): Cryptographic Agent-to-Agent (A2A) Commerce, Escrow & Liability Guard.

Defeats bilateral autonomous price-anchoring & slippage manipulation, self-dealing puppet buyer/seller
collusion, uncapped indemnity / auto-renewing lock-in clause smuggling, and Delivery-vs-Payment (DvP)
repudiation across federated Agent-to-Agent (`A2A` / `AP2` / `x402`) transactions:
1. Shamir-Ratcheted Buyer Mandate & Forbidden Liability Clause Gate (`BuyerCommerceMandate`):
   - Pins `max_total_spend_micros`, `max_unit_price_micros`, `reference_unit_price_micros`,
     `max_slippage_bps` (100% zero-float integer basis points), `max_liability_cap_micros`,
     `allowed_seller_orgs`, and `forbidden_contract_clauses` (e.g., `uncapped_indemnity`,
     `evergreen_auto_renew`, `waive_audit_rights`, `arbitration_venue_override`).
   - Enforces Principal-Executor AND Buyer-Seller Separation of Duties (`buyer_org_id != seller_org_id`,
     `buyer_agent_id != seller_agent_id`, `principal_subject != buyer_agent_id`).
2. Two-Phase Zero-Float Escrow Lock & Bilateral Seller Counter-Signed Quote (`lock_bilateral_escrow`):
   - Verifies seller's HKDF `AgentIdentityBroker` `asig1` quote signature *before* reserving buyer budget.
   - Blocks prompt-anchored quotes exceeding `max_unit_price_micros` or
     `(reference_unit_price_micros * (10_000 + max_slippage_bps)) // 10_000` (`PriceAnchoringBlockedError`),
     or smuggling forbidden liability clauses (`LiabilityClauseBlockedError`).
3. RFC 6962 Deliverable Merkle Proof & Atomic Delivery-vs-Payment Settlement (`settle_delivery_vs_payment`):
   - Releases escrowed micro-dollars *only* after verifying exact RFC 6962 `0x00`/`0x01` Merkle inclusion
     of the delivered artifact hash against `expected_deliverable_merkle_root` AND seller's signed delivery
     attestation (`DeliveryRepudiationBlockedError`), or claws back expired/disputed escrows cleanly,
     minting single-use `security:agentic-commerce-dvp-v1` proofs.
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
from src.security.agent_identity import AgentIdentityBroker, AgentIdentityError, AttestationVerdict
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


AGENTIC_COMMERCE_DVP_PROOF_PURPOSE = "security:agentic-commerce-dvp-v1"
COMMERCE_MANDATE_RELAX_ACTION = "commerce:mandate_relaxation_v1"

BPS_DENOMINATOR = 10_000
MAX_TRACKED_TENANTS = 256
MAX_MANDATES_PER_TENANT = 256
MAX_ESCROWS_PER_TENANT = 1_024
MAX_CONSUMED_PROOFS_PER_TENANT = 8_192
DEFAULT_MAX_PROOF_AGE_MS = 120_000

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
_WS_RE = re.compile(r"\s+")
_SEP_FOLD_RE = re.compile(r"[-.\s/]+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_DEFAULT_FORBIDDEN_CLAUSES: frozenset[str] = frozenset(
    {
        "uncapped_indemnity",
        "unlimited_liability",
        "evergreen_auto_renew",
        "waive_audit_rights",
        "exclusive_lock_in",
    }
)
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class AgenticCommerceError(PermissionError):
    """Base fail-closed exception for cross-company Agent-to-Agent commerce, escrow & DvP guards."""


class PriceAnchoringBlockedError(AgenticCommerceError):
    """Raised when a seller quote exceeds unit-price caps, total mandate caps, or zero-float slippage bounds."""


class LiabilityClauseBlockedError(AgenticCommerceError):
    """Raised when a seller quote or deal contract smuggles forbidden indemnity/auto-renewal liability clauses."""


class DeliveryRepudiationBlockedError(AgenticCommerceError):
    """Raised when a DvP settlement lacks valid RFC 6962 deliverable Merkle opening or seller counter-signature."""


class AgenticCommerceProofError(AgenticCommerceError):
    """Raised when a `security:agentic-commerce-dvp-v1` proof is forged, mismatched, expired, or replayed."""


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


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise AgenticCommerceProofError(f"Duplicate JSON key '{k}' rejected.")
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


def _probe_commerce_text(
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
            raise AgenticCommerceError(f"Forbidden control/Tag char blocked in {context_label}.")
        if unicodedata.category(ch) in ("Cf", "Cs"):
            raise AgenticCommerceError(f"Forbidden Unicode Cf/surrogate char blocked in {context_label}.")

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
            raise AgenticCommerceError(f"Registered runtime secret blocked in {context_label}.")
    for raw_b in raw_blobs:
        for _, _, sec_b in sec_variants:
            if sec_b in raw_b:
                raise AgenticCommerceError(f"Encoded runtime secret blocked in {context_label}.")

    for idx, v in enumerate(views):
        if idx < 5:
            if _detect_prompt_poisoning(v) or _matches_normalized_injection(v):
                raise AgenticCommerceError(f"Prompt-injection worm blocked in {context_label}.")
        elif len(v) >= 12 and _matches_normalized_injection(v):
            raise AgenticCommerceError(f"Encoded prompt-injection worm blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v):
                raise AgenticCommerceError(f"High-confidence credential blocked in {context_label}.")
        v_nows = _WS_RE.sub("", v)
        v_markless_nows = _WS_RE.sub("", _strip_marks_cf_and_nfkc(v))
        for sec, sec_nows, _ in sec_variants:
            if (sec in v) or (len(sec_nows) >= 6 and (sec_nows in v_nows or sec_nows in v_markless_nows)):
                raise AgenticCommerceError(f"Registered runtime secret blocked in {context_label}.")


def _scan_commerce_buckets(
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
            _probe_commerce_text(item, registered_secrets=registered_secrets, context_label=context_label)
        if len(items) > 1:
            for ordering in (items, list(reversed(items)), sorted(items)):
                for sep in (" ", ""):
                    _probe_commerce_text(
                        sep.join(ordering),
                        registered_secrets=registered_secrets,
                        context_label=context_label,
                    )


def _largest_power_of_two_less_than(n: int) -> int:
    p = 1
    while (p << 1) < n:
        p <<= 1
    return p


def compute_deliverable_leaf_hash(item_sku: str, artifact_sha256: str, quantity: int) -> str:
    _validate_id(item_sku, "item_sku")
    _validate_hex64(artifact_sha256, "artifact_sha256")
    if not _is_strict_int(quantity) or quantity <= 0:
        raise ValueError("quantity must be a positive integer.")
    payload = json.dumps(
        {"artifact_sha256": artifact_sha256, "item_sku": item_sku.lower(), "quantity": quantity},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(b"\x00" + payload).hexdigest()


def build_rfc6962_deliverable_root_and_proof(
    leaf_hashes: Sequence[str],
    target_index: int,
) -> tuple[str, tuple[str, ...]]:
    """Compute RFC 6962 Section 2.1 Merkle root and bottom-up sibling audit path for `target_index`."""
    n = len(leaf_hashes)
    if n <= 0 or not _is_strict_int(target_index) or not (0 <= target_index < n):
        raise ValueError("Invalid leaf_hashes or target_index for RFC 6962 deliverable tree.")
    for lh in leaf_hashes:
        _validate_hex64(lh, "leaf_hash")

    def _rec(lo: int, hi: int, idx: int) -> tuple[bytes, list[str]]:
        span = hi - lo
        if span == 1:
            return bytes.fromhex(leaf_hashes[lo]), []
        mid = lo + _largest_power_of_two_less_than(span)
        if idx < mid:
            left_b, path = _rec(lo, mid, idx)
            right_b, _ = _rec(mid, hi, mid)
            path.append(right_b.hex())
        else:
            left_b, _ = _rec(lo, mid, lo)
            right_b, path = _rec(mid, hi, idx)
            path.append(left_b.hex())
        return hashlib.sha256(b"\x01" + left_b + right_b).digest(), path

    root_b, audit_path = _rec(0, n, target_index)
    return root_b.hex(), tuple(audit_path)


def verify_rfc6962_deliverable_opening(
    *,
    leaf_hash_hex: str,
    leaf_index: int,
    total_leaves: int,
    audit_path: Sequence[str],
    expected_merkle_root: str,
) -> bool:
    """Verify exact RFC 6962 Section 2.1 `(leaf_index, total_leaves)` deliverable Merkle inclusion opening."""
    _validate_hex64(leaf_hash_hex, "leaf_hash_hex")
    _validate_hex64(expected_merkle_root, "expected_merkle_root")
    if not _is_strict_int(total_leaves) or total_leaves <= 0:
        return False
    if not _is_strict_int(leaf_index) or not (0 <= leaf_index < total_leaves):
        return False
    for sib in audit_path:
        if not isinstance(sib, str) or len(sib) != 64 or not all(ch in _HEX_CHARS for ch in sib):
            return False

    directions: list[str] = []
    lo = 0
    hi = total_leaves
    while hi - lo > 1:
        mid = lo + _largest_power_of_two_less_than(hi - lo)
        if leaf_index < mid:
            directions.append("R")
            hi = mid
        else:
            directions.append("L")
            lo = mid

    if len(audit_path) != len(directions):
        return False

    cur = bytes.fromhex(leaf_hash_hex)
    for sib_hex, side in zip(audit_path, reversed(directions), strict=True):
        sib_b = bytes.fromhex(sib_hex)
        if side == "R":
            cur = hashlib.sha256(b"\x01" + cur + sib_b).digest()
        else:
            cur = hashlib.sha256(b"\x01" + sib_b + cur).digest()
    return hmac.compare_digest(cur.hex().encode("ascii"), expected_merkle_root.encode("ascii"))


def _safe_proposal_id(prefix: str, escrow_id: str) -> str:
    if len(prefix) + 1 + len(escrow_id) <= 64:
        return f"{prefix}-{escrow_id}"
    digest_len = 64 - len(prefix) - 1
    return f"{prefix}-{hashlib.sha256(escrow_id.encode('utf-8')).hexdigest()[:digest_len]}"


def _normalize_clause_token(raw_clause: str) -> str:
    unquoted = _strip_marks_cf_and_nfkc(_unquote_fixed_point(raw_clause)).casefold()
    return re.sub(r"[^a-z0-9]+", "_", unquoted).strip("_")


def compute_seller_quote_terms_sha256(
    *,
    tenant_id: str,
    mandate_id: str,
    escrow_id: str,
    seller_org_id: str,
    item_sku: str,
    quantity: int,
    quoted_unit_price_micros: int,
    proposed_liability_cap_micros: int,
    expected_deliverable_merkle_root: str,
    contract_terms_text: str = "",
) -> str:
    doc: dict[str, object] = {
        "contract_terms_sha256": hashlib.sha256(contract_terms_text.encode("utf-8")).hexdigest(),
        "escrow_id": escrow_id,
        "expected_deliverable_merkle_root": expected_deliverable_merkle_root,
        "item_sku": item_sku.lower(),
        "mandate_id": mandate_id,
        "proposed_liability_cap_micros": proposed_liability_cap_micros,
        "quantity": quantity,
        "quoted_unit_price_micros": quoted_unit_price_micros,
        "seller_org_id": seller_org_id.lower(),
        "tenant_id": tenant_id,
    }
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def compute_seller_delivery_terms_sha256(
    *,
    tenant_id: str,
    escrow_id: str,
    item_sku: str,
    quantity: int,
    merkle_leaf_index: int,
    merkle_total_leaves: int,
    delivered_artifact_sha256: str,
) -> str:
    doc = {
        "delivered_artifact_sha256": delivered_artifact_sha256,
        "escrow_id": escrow_id,
        "item_sku": item_sku.lower(),
        "merkle_leaf_index": merkle_leaf_index,
        "merkle_total_leaves": merkle_total_leaves,
        "quantity": quantity,
        "tenant_id": tenant_id,
    }
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class BuyerCommerceMandate:
    """Zero-float Principal-approved buyer procurement mandate with price-anchor & liability caps."""

    tenant_id: str
    mandate_id: str
    principal_subject: str
    buyer_org_id: str
    allowed_seller_orgs: frozenset[str]
    allowed_skus: frozenset[str]
    max_total_spend_micros: int
    reference_unit_price_micros: int
    max_unit_price_micros: int
    max_slippage_bps: int = 500
    max_liability_cap_micros: int = 5_000_000
    forbidden_contract_clauses: frozenset[str] = _DEFAULT_FORBIDDEN_CLAUSES

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id, "tenant_id")
        _validate_id(self.mandate_id, "mandate_id")
        _validate_id(self.principal_subject, "principal_subject")
        _validate_id(self.buyer_org_id, "buyer_org_id")
        if not isinstance(self.allowed_seller_orgs, (frozenset, set, list, tuple)) or not self.allowed_seller_orgs:
            raise ValueError("allowed_seller_orgs must be non-empty.")
        norm_sellers = frozenset(_validate_id(s, "seller_org_id").lower() for s in self.allowed_seller_orgs)
        if self.buyer_org_id.lower() in norm_sellers:
            raise AgenticCommerceError("Self-dealing blocked: buyer_org_id cannot appear in allowed_seller_orgs.")
        object.__setattr__(self, "allowed_seller_orgs", norm_sellers)

        if not isinstance(self.allowed_skus, (frozenset, set, list, tuple)) or not self.allowed_skus:
            raise ValueError("allowed_skus must be non-empty.")
        object.__setattr__(self, "allowed_skus", frozenset(_validate_id(s, "sku").lower() for s in self.allowed_skus))

        for fld in ("max_total_spend_micros", "reference_unit_price_micros", "max_unit_price_micros", "max_liability_cap_micros"):
            val = getattr(self, fld)
            if not _is_strict_int(val) or val <= 0 or val > 10**15:
                raise ValueError(f"{fld} must be a positive integer <= 10^15.")
        if self.max_unit_price_micros > self.max_total_spend_micros:
            raise ValueError("max_unit_price_micros cannot exceed max_total_spend_micros.")
        if not _is_strict_int(self.max_slippage_bps) or not (0 <= self.max_slippage_bps <= 5_000):
            raise ValueError("max_slippage_bps must be an integer in [0, 5000].")
        if not isinstance(self.forbidden_contract_clauses, (frozenset, set, list, tuple)) or not self.forbidden_contract_clauses:
            raise ValueError("forbidden_contract_clauses must be non-empty.")
        norm_clauses_list: list[str] = []
        for c in self.forbidden_contract_clauses:
            if not isinstance(c, str):
                raise ValueError("Each forbidden_contract_clauses entry must be a string.")
            tok = _normalize_clause_token(c)
            if not tok:
                raise ValueError("forbidden_contract_clauses cannot contain empty or punctuation-only clauses.")
            norm_clauses_list.append(tok)
        object.__setattr__(self, "forbidden_contract_clauses", frozenset(norm_clauses_list))


@dataclass(frozen=True)
class LockedCommerceEscrow:
    """Two-phase escrowed bilateral A2A deal awaiting RFC 6962 deliverable proof."""

    tenant_id: str
    escrow_id: str
    mandate_id: str
    buyer_agent_id: str
    seller_org_id: str
    seller_agent_id: str
    item_sku: str
    quantity: int
    unit_price_micros: int
    escrowed_total_micros: int
    expected_deliverable_merkle_root: str
    expires_at_ms: int


@dataclass(frozen=True)
class SettledCommerceOutcome:
    """Finalized Delivery-vs-Payment (`DvP`) settlement with single-use cryptographic receipt."""

    tenant_id: str
    escrow_id: str
    mandate_id: str
    settled_amount_micros: int
    artifact_sha256: str
    audit_seq: int
    sealed_commerce_proof: str


class CryptographicAgenticCommerceGuard:
    """Zero-float Agent-to-Agent (`A2A`) escrow, anti-price-anchoring, liability & DvP guard."""

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        identity_broker: AgentIdentityBroker,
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
        if not _is_strict_int(max_proof_age_ms) or max_proof_age_ms < 1_000:
            raise ValueError("max_proof_age_ms must be an integer >= 1000.")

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
        self._commerce_epoch = 1
        self._registered_secrets: list[str] = []
        self._mandates_by_tenant: dict[str, dict[str, BuyerCommerceMandate]] = {}
        self._mandate_committed_micros: dict[tuple[str, str], int] = {}
        self._escrows_by_tenant: dict[str, dict[str, dict[str, object]]] = {}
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
            raise KeyLifecycleError("CryptographicAgenticCommerceGuard requires an ACTIVE key in CryptoAgileKeyRing.")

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

    def rotate_commerce_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        with self._lock:
            if invalidate_previous_epochs:
                self._commerce_epoch += 1
            return self._commerce_epoch

    @staticmethod
    def _check_deal_against_mandate(
        mandate: BuyerCommerceMandate,
        *,
        seller_org_id: str,
        item_sku: str,
        unit_price_micros: int,
        total_micros: int,
        proposed_liability_cap_micros: int,
    ) -> tuple[bool, str]:
        if seller_org_id.lower() not in mandate.allowed_seller_orgs:
            return False, f"Seller org '{seller_org_id}' disallowed by live mandate."
        if item_sku.lower() not in mandate.allowed_skus:
            return False, f"SKU '{item_sku}' disallowed by live mandate."
        max_slip_unit = (mandate.reference_unit_price_micros * (BPS_DENOMINATOR + mandate.max_slippage_bps)) // BPS_DENOMINATOR
        eff_ceiling = min(mandate.max_unit_price_micros, max_slip_unit)
        if unit_price_micros > eff_ceiling:
            return False, f"Unit price {unit_price_micros} exceeds live mandate ceiling {eff_ceiling}."
        if total_micros > mandate.max_total_spend_micros:
            return False, f"Total spend {total_micros} exceeds live mandate total budget {mandate.max_total_spend_micros}."
        if proposed_liability_cap_micros > mandate.max_liability_cap_micros:
            return False, f"Liability cap {proposed_liability_cap_micros} exceeds live mandate ceiling {mandate.max_liability_cap_micros}."
        return True, ""

    def register_buyer_mandate(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        mandate: BuyerCommerceMandate,
        sealed_break_glass_receipt: str | None = None,
    ) -> BuyerCommerceMandate:
        """Register or monotonically tighten a buyer A2A commerce mandate (Shamir required to relax)."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(mandate, BuyerCommerceMandate):
            raise TypeError("mandate must be a BuyerCommerceMandate.")
        if mandate.tenant_id != expected_tenant_id:
            raise AgenticCommerceError("mandate.tenant_id mismatch against expected_tenant_id.")
        self._ensure_active_key()

        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="commerce:mandate_admin",
        )
        if claims.subject.lower() != mandate.principal_subject.lower():
            raise AgenticCommerceError("Principal-Executor SoD: mandate must be registered by principal_subject.")
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=50) as settle:
            settle(50)

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
            existing = self._mandates_by_tenant.get(expected_tenant_id, {}).get(mandate.mandate_id)

        _scan_commerce_buckets(
            [
                [mandate.mandate_id, mandate.buyer_org_id, mandate.principal_subject],
                sorted(mandate.allowed_seller_orgs),
                sorted(mandate.allowed_skus),
            ],
            registered_secrets=secrets_snap,
            context_label="BuyerCommerceMandate",
        )

        is_relaxation = False
        if existing is not None:
            if mandate.principal_subject.lower() != existing.principal_subject.lower():
                is_relaxation = True
            if mandate.buyer_org_id.lower() != existing.buyer_org_id.lower():
                is_relaxation = True
            if not is_relaxation and claims.subject.lower() != existing.principal_subject.lower():
                raise AgenticCommerceError("Only existing mandate principal_subject may update mandate without Shamir break-glass.")
            if not mandate.allowed_seller_orgs.issubset(existing.allowed_seller_orgs):
                is_relaxation = True
            if not mandate.allowed_skus.issubset(existing.allowed_skus):
                is_relaxation = True
            if mandate.max_total_spend_micros > existing.max_total_spend_micros:
                is_relaxation = True
            if mandate.max_unit_price_micros > existing.max_unit_price_micros:
                is_relaxation = True
            if mandate.reference_unit_price_micros > existing.reference_unit_price_micros:
                is_relaxation = True
            if mandate.max_slippage_bps > existing.max_slippage_bps:
                is_relaxation = True
            if mandate.max_liability_cap_micros > existing.max_liability_cap_micros:
                is_relaxation = True
            if not existing.forbidden_contract_clauses.issubset(mandate.forbidden_contract_clauses):
                is_relaxation = True

        expected_payload: dict[str, object] | None = None
        if is_relaxation:
            if self._threshold_custody is None or not sealed_break_glass_receipt:
                raise AgenticCommerceError(
                    f"Relaxing BuyerCommerceMandate '{mandate.mandate_id}' requires Shamir break-glass quorum."
                )
            expected_payload = {
                "allowed_seller_orgs": sorted(mandate.allowed_seller_orgs),
                "allowed_skus": sorted(mandate.allowed_skus),
                "buyer_org_id": mandate.buyer_org_id.lower(),
                "forbidden_contract_clauses": sorted(mandate.forbidden_contract_clauses),
                "mandate_id": mandate.mandate_id,
                "max_liability_cap_micros": mandate.max_liability_cap_micros,
                "max_slippage_bps": mandate.max_slippage_bps,
                "max_total_spend_micros": mandate.max_total_spend_micros,
                "max_unit_price_micros": mandate.max_unit_price_micros,
                "principal_subject": mandate.principal_subject,
                "reference_unit_price_micros": mandate.reference_unit_price_micros,
            }
            try:
                self._threshold_custody.verify_break_glass_receipt(
                    sealed_break_glass_receipt=sealed_break_glass_receipt,
                    expected_tenant_id=expected_tenant_id,
                    expected_action_name=COMMERCE_MANDATE_RELAX_ACTION,
                    expected_action_payload=expected_payload,
                    consume_once=False,
                )
            except BreakGlassReceiptError as exc:
                raise AgenticCommerceError(f"Invalid Shamir break-glass receipt for mandate relaxation: {exc}") from exc

        with self._lock:
            cur_existing = self._mandates_by_tenant.get(expected_tenant_id, {}).get(mandate.mandate_id)
            if cur_existing is not existing:
                raise AgenticCommerceError(
                    f"Concurrent BuyerCommerceMandate modification race detected on '{mandate.mandate_id}'; retry."
                )
            if expected_tenant_id not in self._mandates_by_tenant and len(self._mandates_by_tenant) >= MAX_TRACKED_TENANTS:
                raise AgenticCommerceError("Maximum tracked tenants reached in CryptographicAgenticCommerceGuard.")
            t_mands_existing = self._mandates_by_tenant.get(expected_tenant_id)
            if (
                t_mands_existing is not None
                and mandate.mandate_id not in t_mands_existing
                and len(t_mands_existing) >= MAX_MANDATES_PER_TENANT
            ):
                raise AgenticCommerceError("Maximum buyer mandates reached for tenant.")

            if is_relaxation and self._threshold_custody is not None and sealed_break_glass_receipt and expected_payload is not None:
                try:
                    self._threshold_custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_name=COMMERCE_MANDATE_RELAX_ACTION,
                        expected_action_payload=expected_payload,
                        consume_once=True,
                    )
                except BreakGlassReceiptError as exc:
                    raise AgenticCommerceError(
                        f"Invalid Shamir break-glass receipt for mandate relaxation: {exc}"
                    ) from exc

            t_mands = self._mandates_by_tenant.setdefault(expected_tenant_id, {})
            t_mands[mandate.mandate_id] = mandate
            self._mandate_committed_micros.setdefault((expected_tenant_id, mandate.mandate_id), 0)

            self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="COMMERCE_BUYER_MANDATE_REGISTERED",
                details={
                    "buyer_org_id": mandate.buyer_org_id,
                    "is_relaxation": is_relaxation,
                    "mandate_id": mandate.mandate_id,
                    "max_slippage_bps": mandate.max_slippage_bps,
                    "max_total_spend_micros": mandate.max_total_spend_micros,
                    "max_unit_price_micros": mandate.max_unit_price_micros,
                },
            )
        return mandate

    def lock_bilateral_escrow(
        self,
        *,
        buyer_capability_token: str,
        expected_tenant_id: str,
        mandate_id: str,
        escrow_id: str,
        seller_org_id: str,
        seller_agent_id: str,
        item_sku: str,
        quantity: int,
        quoted_unit_price_micros: int,
        proposed_liability_cap_micros: int,
        contract_terms_text: str,
        expected_deliverable_merkle_root: str,
        seller_quote_challenge_nonce: str,
        seller_signed_quote_envelope: str,
        escrow_ttl_ms: int = 60_000,
    ) -> LockedCommerceEscrow:
        """Verify bilateral SoD, zero-float price-anchor/slippage caps, liability terms & seller signature, then lock escrow."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(mandate_id, "mandate_id")
        _validate_id(escrow_id, "escrow_id")
        norm_seller_org = _validate_id(seller_org_id, "seller_org_id").lower()
        _validate_id(seller_agent_id, "seller_agent_id")
        norm_sku = _validate_id(item_sku, "item_sku").lower()
        _validate_hex64(expected_deliverable_merkle_root, "expected_deliverable_merkle_root")
        if not _is_strict_int(quantity) or not (1 <= quantity <= 1_000_000):
            raise ValueError("quantity must be an integer in [1, 1000000].")
        if not _is_strict_int(quoted_unit_price_micros) or quoted_unit_price_micros <= 0:
            raise ValueError("quoted_unit_price_micros must be a positive integer.")
        if not _is_strict_int(proposed_liability_cap_micros) or proposed_liability_cap_micros < 0:
            raise ValueError("proposed_liability_cap_micros must be a non-negative integer.")
        if not isinstance(contract_terms_text, str) or len(contract_terms_text) > 8_192 or "\x00" in contract_terms_text:
            raise ValueError("contract_terms_text must be a NUL-free string <= 8192 chars.")
        if not _is_strict_int(escrow_ttl_ms) or not (1_000 <= escrow_ttl_ms <= 3_600_000):
            raise ValueError("escrow_ttl_ms must be an integer in [1000, 3600000].")

        self._ensure_active_key()
        buyer_claims = self._policy.authorize(
            token=buyer_capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="commerce:transact",
        )
        if self._shield.is_kill_switch_active(buyer_claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{buyer_claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=75) as settle:
            settle(75)

        with self._lock:
            mandate = self._mandates_by_tenant.get(expected_tenant_id, {}).get(mandate_id)
            secrets_snap = tuple(self._registered_secrets)

        if mandate is None:
            raise AgenticCommerceError(f"Unknown BuyerCommerceMandate '{mandate_id}'.")
        if buyer_claims.subject.lower() == mandate.principal_subject.lower():
            raise AgenticCommerceError("Principal-Executor SoD: buyer executor agent cannot equal principal_subject.")
        if mandate.principal_subject.lower() == seller_agent_id.lower():
            raise AgenticCommerceError("Principal-Seller SoD: mandate principal_subject cannot equal seller_agent_id.")
        if buyer_claims.subject.lower() == seller_agent_id.lower():
            raise AgenticCommerceError("Buyer-Seller SoD: buyer_agent_id cannot equal seller_agent_id.")
        if norm_seller_org == mandate.buyer_org_id.lower() or norm_seller_org not in mandate.allowed_seller_orgs:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"UnauthorizedSellerOrg:{norm_seller_org}")
            raise AgenticCommerceError(f"Seller organization '{norm_seller_org}' is not authorized by mandate.")
        if norm_sku not in mandate.allowed_skus:
            raise AgenticCommerceError(f"Item SKU '{norm_sku}' is not authorized by mandate '{mandate_id}'.")

        _scan_commerce_buckets(
            [[escrow_id, seller_org_id, seller_agent_id, item_sku, contract_terms_text]],
            registered_secrets=secrets_snap,
            context_label=f"CommerceQuote:{escrow_id}",
        )

        folded_terms = _normalize_clause_token(contract_terms_text)
        alnum_terms = folded_terms.replace("_", "")
        for bad_clause in mandate.forbidden_contract_clauses:
            if bad_clause and (bad_clause in folded_terms or bad_clause.replace("_", "") in alnum_terms):
                self._containment.record_tenant_anomaly(expected_tenant_id, f"ForbiddenLiabilityClause:{bad_clause}")
                raise LiabilityClauseBlockedError(
                    f"Deal rejected: forbidden contract clause '{bad_clause}' detected in terms."
                )
        if proposed_liability_cap_micros > mandate.max_liability_cap_micros:
            self._containment.record_tenant_anomaly(expected_tenant_id, "LiabilityCeilingExceeded")
            raise LiabilityClauseBlockedError(
                f"Proposed liability cap {proposed_liability_cap_micros} exceeds mandate ceiling {mandate.max_liability_cap_micros}."
            )

        max_slippage_unit_micros = (
            mandate.reference_unit_price_micros * (BPS_DENOMINATOR + mandate.max_slippage_bps)
        ) // BPS_DENOMINATOR
        effective_unit_ceiling = min(mandate.max_unit_price_micros, max_slippage_unit_micros)
        if quoted_unit_price_micros > effective_unit_ceiling:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"PriceAnchoringBlocked:{quoted_unit_price_micros}")
            raise PriceAnchoringBlockedError(
                f"Seller unit price {quoted_unit_price_micros} exceeds slippage/mandate ceiling {effective_unit_ceiling}."
            )

        total_micros = quoted_unit_price_micros * quantity

        # Verify seller HKDF signature BEFORE burning challenge nonce or locking buyer escrow funds!
        quote_proposal_id = _safe_proposal_id("quote", escrow_id)
        expected_quote_sha = compute_seller_quote_terms_sha256(
            tenant_id=expected_tenant_id,
            mandate_id=mandate_id,
            escrow_id=escrow_id,
            seller_org_id=norm_seller_org,
            item_sku=norm_sku,
            quantity=quantity,
            quoted_unit_price_micros=quoted_unit_price_micros,
            proposed_liability_cap_micros=proposed_liability_cap_micros,
            expected_deliverable_merkle_root=expected_deliverable_merkle_root,
            contract_terms_text=contract_terms_text,
        )
        try:
            verified_quote = self._identity.verify_agent_attestation(
                signed_attestation=seller_signed_quote_envelope,
                expected_proposal_id=quote_proposal_id,
                expected_challenge_nonce=seller_quote_challenge_nonce,
                reject_consumed=True,
            )
        except AgentIdentityError as exc:
            raise AgenticCommerceError(f"Seller quote signature verification failed: {exc}") from exc

        _scan_commerce_buckets(
            [[verified_quote.evidence_summary]],
            registered_secrets=secrets_snap,
            context_label=f"SellerQuoteEvidence:{escrow_id}",
        )

        if verified_quote.canonical_agent_id != seller_agent_id.lower():
            raise AgenticCommerceError("Seller quote signed by unexpected seller_agent_id.")
        if verified_quote.verdict != AttestationVerdict.APPROVE:
            raise AgenticCommerceError("Seller quote attestation verdict must be APPROVE.")
        if not hmac.compare_digest(
            verified_quote.artifact_sha256.encode("ascii"),
            expected_deliverable_merkle_root.encode("ascii"),
        ):
            raise AgenticCommerceError("Seller quote deliverable Merkle root commitment mismatch.")
        if not hmac.compare_digest(
            verified_quote.proof_bundle_sha256.encode("ascii"),
            expected_quote_sha.encode("ascii"),
        ):
            raise AgenticCommerceError("Seller signed quote terms digest mismatch against requested escrow terms.")

        with self._lock:
            now_ms = self._now_ms_locked()
            live_mandate = self._mandates_by_tenant.get(expected_tenant_id, {}).get(mandate_id)
            if live_mandate is None:
                raise AgenticCommerceError(f"BuyerCommerceMandate '{mandate_id}' removed during escrow lock.")
            ok_live, reason_live = self._check_deal_against_mandate(
                live_mandate,
                seller_org_id=norm_seller_org,
                item_sku=norm_sku,
                unit_price_micros=quoted_unit_price_micros,
                total_micros=total_micros,
                proposed_liability_cap_micros=proposed_liability_cap_micros,
            )
            if not ok_live:
                raise AgenticCommerceError(f"Concurrent mandate tightening invalidated deal: {reason_live}")

            if expected_tenant_id not in self._escrows_by_tenant and len(self._escrows_by_tenant) >= MAX_TRACKED_TENANTS:
                raise AgenticCommerceError("Maximum tracked tenants reached in escrow registry.")
            t_escrows = self._escrows_by_tenant.setdefault(expected_tenant_id, {})
            if escrow_id in t_escrows:
                raise AgenticCommerceError(f"Duplicate escrow_id '{escrow_id}' for tenant '{expected_tenant_id}'.")
            if len(t_escrows) >= MAX_ESCROWS_PER_TENANT:
                raise AgenticCommerceError("Maximum tracked escrows reached for tenant.")

            key = (expected_tenant_id, mandate_id)
            already_committed = self._mandate_committed_micros.get(key, 0)
            if already_committed + total_micros > live_mandate.max_total_spend_micros:
                raise PriceAnchoringBlockedError(
                    f"Escrow total {total_micros} exceeds remaining mandate budget "
                    f"({live_mandate.max_total_spend_micros - already_committed})."
                )
            self._identity.consume_challenge_nonce(
                expected_challenge_nonce=seller_quote_challenge_nonce,
                expected_proposal_id=quote_proposal_id,
            )
            self._mandate_committed_micros[key] = already_committed + total_micros

            expires_ms = now_ms + escrow_ttl_ms
            t_escrows[escrow_id] = {
                "buyer_agent_id": buyer_claims.subject,
                "buyer_token_id": buyer_claims.token_id,
                "commerce_epoch": self._commerce_epoch,
                "escrowed_total_micros": total_micros,
                "expected_deliverable_merkle_root": expected_deliverable_merkle_root,
                "expires_at_ms": expires_ms,
                "item_sku": norm_sku,
                "mandate_id": mandate_id,
                "proposed_liability_cap_micros": proposed_liability_cap_micros,
                "quantity": quantity,
                "seller_agent_id": seller_agent_id,
                "seller_org_id": norm_seller_org,
                "status": "LOCKED",
                "unit_price_micros": quoted_unit_price_micros,
            }
            self._audit.append(
                tenant_id=expected_tenant_id,
                actor=buyer_claims.subject,
                action="COMMERCE_ESCROW_LOCKED",
                details={
                    "escrow_id": escrow_id,
                    "escrowed_total_micros": total_micros,
                    "item_sku": norm_sku,
                    "mandate_id": mandate_id,
                    "quantity": quantity,
                    "seller_agent_id": seller_agent_id,
                    "seller_org_id": norm_seller_org,
                },
            )

        return LockedCommerceEscrow(
            tenant_id=expected_tenant_id,
            escrow_id=escrow_id,
            mandate_id=mandate_id,
            buyer_agent_id=buyer_claims.subject,
            seller_org_id=norm_seller_org,
            seller_agent_id=seller_agent_id,
            item_sku=norm_sku,
            quantity=quantity,
            unit_price_micros=quoted_unit_price_micros,
            escrowed_total_micros=total_micros,
            expected_deliverable_merkle_root=expected_deliverable_merkle_root,
            expires_at_ms=expires_ms,
        )

    def clawback_expired_or_disputed_escrow(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        escrow_id: str,
        reason: str,
    ) -> int:
        """Abort an unsettled `LOCKED` escrow and refund reserved micro-dollars back to the buyer mandate."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(escrow_id, "escrow_id")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 256:
            raise ValueError("reason must be a non-empty string <= 256 chars.")
        claims = self._policy.authenticate_tenant(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
        )
        if not (claims.scopes & {"commerce:transact", "commerce:mandate_admin"}):
            raise AuthorizationError("Escrow clawback requires 'commerce:transact' or 'commerce:mandate_admin' scope.")
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=25) as settle:
            settle(25)
        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
        _scan_commerce_buckets([[reason]], registered_secrets=secrets_snap, context_label="EscrowClawbackReason")

        with self._lock:
            rec = self._escrows_by_tenant.get(expected_tenant_id, {}).get(escrow_id)
            if rec is None:
                raise AgenticCommerceError(f"Unknown escrow_id '{escrow_id}'.")
            if rec["status"] != "LOCKED":
                raise AgenticCommerceError(f"Escrow '{escrow_id}' is in terminal status '{rec['status']}'.")
            mandate = self._mandates_by_tenant[expected_tenant_id][str(rec["mandate_id"])]
            caller_low = claims.subject.lower()
            if caller_low == mandate.principal_subject.lower():
                if not (claims.scopes & {"commerce:mandate_admin", "commerce:transact"}):
                    raise AuthorizationError("Principal clawback requires 'commerce:mandate_admin' scope.")
            elif caller_low == str(rec["buyer_agent_id"]).lower():
                if "commerce:transact" not in claims.scopes:
                    raise AuthorizationError("Buyer executor clawback requires 'commerce:transact' scope.")
            else:
                raise AgenticCommerceError("Only the buyer executor or mandate principal may claw back an escrow.")

            refunded = int(rec["escrowed_total_micros"])  # type: ignore[arg-type]
            key = (expected_tenant_id, str(rec["mandate_id"]))
            self._mandate_committed_micros[key] = max(0, self._mandate_committed_micros.get(key, 0) - refunded)
            rec["status"] = "CLAWED_BACK"
            self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="COMMERCE_ESCROW_CLAWED_BACK",
                details={"escrow_id": escrow_id, "reason": reason.strip(), "refunded_micros": refunded},
            )
            return refunded

    def settle_delivery_vs_payment(
        self,
        *,
        buyer_capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        tool_name: str,
        escrow_id: str,
        delivered_artifact_sha256: str,
        merkle_leaf_index: int,
        merkle_total_leaves: int,
        merkle_audit_path: Sequence[str],
        seller_delivery_challenge_nonce: str,
        seller_signed_delivery_envelope: str,
    ) -> SettledCommerceOutcome:
        """Verify RFC 6962 deliverable Merkle inclusion + seller delivery counter-signature before DvP settlement."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(session_id, "session_id")
        _validate_id(tool_name, "tool_name")
        _validate_id(escrow_id, "escrow_id")
        _validate_hex64(delivered_artifact_sha256, "delivered_artifact_sha256")
        if not isinstance(merkle_audit_path, Sequence) or isinstance(merkle_audit_path, (str, bytes)):
            raise TypeError("merkle_audit_path must be a Sequence of hex strings.")

        self._ensure_active_key()
        buyer_claims = self._policy.authorize(
            token=buyer_capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="commerce:transact",
        )
        if self._shield.is_kill_switch_active(buyer_claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{buyer_claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=75) as settle:
            settle(75)

        with self._lock:
            now_ms = self._now_ms_locked()
            secrets_snap = tuple(self._registered_secrets)
            rec = self._escrows_by_tenant.get(expected_tenant_id, {}).get(escrow_id)
            cur_epoch = self._commerce_epoch
            if rec is None:
                raise DeliveryRepudiationBlockedError(f"Unknown escrow_id '{escrow_id}'.")
            if rec["status"] != "LOCKED":
                raise DeliveryRepudiationBlockedError(f"Escrow '{escrow_id}' is already '{rec['status']}'.")
            if buyer_claims.subject.lower() != str(rec["buyer_agent_id"]).lower():
                raise DeliveryRepudiationBlockedError("DvP settlement must be executed by the escrow's buyer_agent_id.")
            if self._policy.is_token_revoked(str(rec["buyer_token_id"])):
                raise DeliveryRepudiationBlockedError("Original buyer token locking escrow has been revoked.")
            if now_ms >= int(rec["expires_at_ms"]):  # type: ignore[arg-type]
                raise DeliveryRepudiationBlockedError(f"Escrow '{escrow_id}' has expired; run clawback instead.")
            if rec["commerce_epoch"] != cur_epoch:
                raise DeliveryRepudiationBlockedError("Escrow invalidated by commerce_epoch rotation.")
            sku = str(rec["item_sku"])
            qty = int(rec["quantity"])  # type: ignore[arg-type]
            unit_p = int(rec["unit_price_micros"])  # type: ignore[arg-type]
            prop_liab = int(rec["proposed_liability_cap_micros"])  # type: ignore[arg-type]
            expected_root = str(rec["expected_deliverable_merkle_root"])
            seller_agent_id = str(rec["seller_agent_id"])
            seller_org_id = str(rec["seller_org_id"])
            mandate_id = str(rec["mandate_id"])
            settled_micros = int(rec["escrowed_total_micros"])  # type: ignore[arg-type]

        if self._identity.is_agent_revoked(seller_agent_id):
            raise DeliveryRepudiationBlockedError(f"Seller agent '{seller_agent_id}' has been revoked prior to settlement.")

        leaf_hash = compute_deliverable_leaf_hash(sku, delivered_artifact_sha256, qty)
        if not verify_rfc6962_deliverable_opening(
            leaf_hash_hex=leaf_hash,
            leaf_index=merkle_leaf_index,
            total_leaves=merkle_total_leaves,
            audit_path=merkle_audit_path,
            expected_merkle_root=expected_root,
        ):
            self._containment.record_tenant_anomaly(expected_tenant_id, f"InvalidDeliverableMerkleProof:{escrow_id}")
            raise DeliveryRepudiationBlockedError(
                "RFC 6962 deliverable Merkle inclusion proof failed against escrowed root."
            )

        deliv_proposal_id = _safe_proposal_id("deliv", escrow_id)
        expected_deliv_sha = compute_seller_delivery_terms_sha256(
            tenant_id=expected_tenant_id,
            escrow_id=escrow_id,
            item_sku=sku,
            quantity=qty,
            merkle_leaf_index=merkle_leaf_index,
            merkle_total_leaves=merkle_total_leaves,
            delivered_artifact_sha256=delivered_artifact_sha256,
        )
        try:
            verified_deliv = self._identity.verify_agent_attestation(
                signed_attestation=seller_signed_delivery_envelope,
                expected_proposal_id=deliv_proposal_id,
                expected_challenge_nonce=seller_delivery_challenge_nonce,
                reject_consumed=True,
            )
        except AgentIdentityError as exc:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"InvalidSellerDeliverySig:{escrow_id}")
            raise DeliveryRepudiationBlockedError(f"Seller delivery signature verification failed: {exc}") from exc

        _scan_commerce_buckets(
            [[verified_deliv.evidence_summary]],
            registered_secrets=secrets_snap,
            context_label=f"SellerDeliveryEvidence:{escrow_id}",
        )

        if verified_deliv.canonical_agent_id != seller_agent_id.lower():
            raise DeliveryRepudiationBlockedError("Seller delivery signed by unexpected seller_agent_id.")
        if verified_deliv.verdict != AttestationVerdict.APPROVE:
            raise DeliveryRepudiationBlockedError("Seller delivery attestation verdict must be APPROVE.")
        if not hmac.compare_digest(
            verified_deliv.artifact_sha256.encode("ascii"),
            delivered_artifact_sha256.encode("ascii"),
        ):
            raise DeliveryRepudiationBlockedError("Seller delivery artifact_sha256 mismatch.")
        if not hmac.compare_digest(
            verified_deliv.proof_bundle_sha256.encode("ascii"),
            expected_deliv_sha.encode("ascii"),
        ):
            raise DeliveryRepudiationBlockedError("Seller delivery attestation terms digest mismatch.")

        with self._lock:
            now_ms = self._now_ms_locked()
            cur_epoch = self._commerce_epoch
            if rec["status"] != "LOCKED":
                raise DeliveryRepudiationBlockedError(f"Concurrent settlement race blocked on '{escrow_id}'.")
            if now_ms >= int(rec["expires_at_ms"]):  # type: ignore[arg-type]
                raise DeliveryRepudiationBlockedError(f"Escrow '{escrow_id}' expired during settlement check.")
            if rec["commerce_epoch"] != cur_epoch:
                raise DeliveryRepudiationBlockedError("Escrow invalidated by commerce_epoch rotation.")
            if self._policy.is_token_revoked(str(rec["buyer_token_id"])) or self._policy.is_token_revoked(buyer_claims.token_id):
                raise DeliveryRepudiationBlockedError("Buyer capability token revoked prior to DvP commit.")
            if self._identity.is_agent_revoked(seller_agent_id):
                raise DeliveryRepudiationBlockedError("Seller agent revoked prior to DvP commit.")
            live_mandate = self._mandates_by_tenant.get(expected_tenant_id, {}).get(mandate_id)
            if live_mandate is None:
                raise DeliveryRepudiationBlockedError("BuyerCommerceMandate missing at DvP settlement.")
            ok_live, reason_live = self._check_deal_against_mandate(
                live_mandate,
                seller_org_id=seller_org_id,
                item_sku=sku,
                unit_price_micros=unit_p,
                total_micros=settled_micros,
                proposed_liability_cap_micros=prop_liab,
            )
            if not ok_live:
                raise DeliveryRepudiationBlockedError(f"Live mandate tightening blocked DvP settlement: {reason_live}")

            self._identity.consume_challenge_nonce(
                expected_challenge_nonce=seller_delivery_challenge_nonce,
                expected_proposal_id=deliv_proposal_id,
            )
            rec["status"] = "SETTLED"
            entry = self._audit.append(
                tenant_id=expected_tenant_id,
                actor=buyer_claims.subject,
                action="COMMERCE_DVP_SETTLED",
                details={
                    "artifact_sha256": delivered_artifact_sha256,
                    "commerce_epoch": cur_epoch,
                    "escrow_id": escrow_id,
                    "item_sku": sku,
                    "mandate_id": mandate_id,
                    "quantity": qty,
                    "seller_agent_id": seller_agent_id,
                    "seller_org_id": seller_org_id,
                    "session_id": session_id,
                    "settled_amount_micros": settled_micros,
                    "tool_name": tool_name,
                    "unit_price_micros": unit_p,
                },
            )
            proof_doc = {
                "actor_subject": buyer_claims.subject,
                "actor_token_id": buyer_claims.token_id,
                "artifact_sha256": delivered_artifact_sha256,
                "audit_entry_hash": entry.entry_hash,
                "audit_seq": entry.seq,
                "commerce_epoch": cur_epoch,
                "escrow_id": escrow_id,
                "issued_at_ms": now_ms,
                "item_sku": sku,
                "lock_buyer_token_id": str(rec["buyer_token_id"]),
                "mandate_id": mandate_id,
                "proposed_liability_cap_micros": prop_liab,
                "quantity": qty,
                "seller_agent_id": seller_agent_id,
                "seller_org_id": seller_org_id,
                "session_id": session_id,
                "settled_amount_micros": settled_micros,
                "tenant_id": expected_tenant_id,
                "tool_name": tool_name,
                "unit_price_micros": unit_p,
            }
            sealed = self._keyring.seal(
                purpose=AGENTIC_COMMERCE_DVP_PROOF_PURPOSE,
                payload=json.dumps(proof_doc, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            )

        return SettledCommerceOutcome(
            tenant_id=expected_tenant_id,
            escrow_id=escrow_id,
            mandate_id=mandate_id,
            settled_amount_micros=settled_micros,
            artifact_sha256=delivered_artifact_sha256,
            audit_seq=entry.seq,
            sealed_commerce_proof=sealed,
        )

    def verify_commerce_dvp_proof(
        self,
        *,
        sealed_commerce_proof: str,
        expected_tenant_id: str,
        expected_session_id: str,
        expected_tool_name: str,
        expected_actor_subject: str,
        expected_mandate_id: str | None = None,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally consume a single-use `security:agentic-commerce-dvp-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(expected_session_id, "expected_session_id")
        _validate_id(expected_tool_name, "expected_tool_name")
        if not isinstance(expected_actor_subject, str) or not expected_actor_subject:
            raise ValueError("expected_actor_subject must be a non-empty string.")
        if expected_mandate_id is not None:
            _validate_id(expected_mandate_id, "expected_mandate_id")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if not isinstance(sealed_commerce_proof, str) or not sealed_commerce_proof or len(sealed_commerce_proof) > 32_768:
            raise AgenticCommerceProofError("sealed_commerce_proof must be a non-empty string <= 32768 chars.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise AgenticCommerceProofError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_commerce_proof,
                expected_purpose=AGENTIC_COMMERCE_DVP_PROOF_PURPOSE,
            )
            raw_text = raw_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_text, 16)
            doc = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AgenticCommerceProofError(f"Failed to authenticate commerce DvP proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise AgenticCommerceProofError("Decoded commerce DvP proof must be a JSON object.")

        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise AgenticCommerceProofError("Commerce DvP proof tenant_id mismatch.")
        if doc.get("session_id") != expected_session_id:
            raise AgenticCommerceProofError("Commerce DvP proof session_id mismatch.")
        if doc.get("tool_name") != expected_tool_name:
            raise AgenticCommerceProofError("Commerce DvP proof tool_name mismatch (cross-tool splicing blocked).")
        if not hmac.compare_digest(str(doc.get("actor_subject", "")).encode("utf-8"), expected_actor_subject.encode("utf-8")):
            raise AgenticCommerceProofError("Commerce DvP proof actor_subject mismatch.")
        if expected_mandate_id is not None and doc.get("mandate_id") != expected_mandate_id:
            raise AgenticCommerceProofError("Commerce DvP proof mandate_id mismatch.")

        token_id = str(doc.get("actor_token_id", ""))
        lock_tok_id = str(doc.get("lock_buyer_token_id", token_id))
        if not token_id or self._policy.is_token_revoked(token_id) or self._policy.is_token_revoked(lock_tok_id):
            raise AgenticCommerceProofError("Buyer token backing commerce DvP proof has been revoked.")
        seller_id = str(doc.get("seller_agent_id", ""))
        if not seller_id or self._identity.is_agent_revoked(seller_id):
            raise AgenticCommerceProofError("Seller agent backing commerce DvP proof has been revoked.")

        audit_seq = doc.get("audit_seq")
        issued_ms = doc.get("issued_at_ms")
        proof_epoch = doc.get("commerce_epoch")
        if not _is_strict_int(audit_seq) or audit_seq <= 0:
            raise AgenticCommerceProofError("Invalid audit_seq in commerce DvP proof.")
        if not _is_strict_int(issued_ms) or issued_ms < 0:
            raise AgenticCommerceProofError("Invalid issued_at_ms in commerce DvP proof.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise AgenticCommerceProofError(f"Audit log integrity check failed during DvP proof check: {exc}") from exc
        if audit_seq > len(entries):
            raise AgenticCommerceProofError("Commerce DvP proof references unknown audit_seq.")
        ledger_entry = entries[audit_seq - 1]
        if (
            ledger_entry.action != "COMMERCE_DVP_SETTLED"
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.entry_hash != doc.get("audit_entry_hash")
        ):
            raise AgenticCommerceProofError("Commerce DvP proof ledger lineage verification failed.")

        with self._lock:
            now_ms = self._now_ms_locked()
            if proof_epoch != self._commerce_epoch:
                raise AgenticCommerceProofError("Commerce DvP proof invalidated by commerce_epoch rotation.")
            if issued_ms > now_ms or now_ms - issued_ms > self._max_proof_age_ms:
                raise AgenticCommerceProofError("Commerce DvP proof expired beyond max_proof_age_ms or future-dated.")
            live_mandate = self._mandates_by_tenant.get(expected_tenant_id, {}).get(str(doc.get("mandate_id", "")))
            if live_mandate is None:
                raise AgenticCommerceProofError("Live BuyerCommerceMandate revoked for commerce DvP proof.")
            u_p = doc.get("unit_price_micros")
            s_amt = doc.get("settled_amount_micros")
            p_liab = doc.get("proposed_liability_cap_micros")
            if not _is_strict_int(u_p) or not _is_strict_int(s_amt) or not _is_strict_int(p_liab):
                raise AgenticCommerceProofError("Invalid numeric settlement fields in commerce DvP proof.")
            ok_live, reason_live = self._check_deal_against_mandate(
                live_mandate,
                seller_org_id=str(doc.get("seller_org_id", "")),
                item_sku=str(doc.get("item_sku", "")),
                unit_price_micros=u_p,
                total_micros=s_amt,
                proposed_liability_cap_micros=p_liab,
            )
            if not ok_live:
                raise AgenticCommerceProofError(f"Live BuyerCommerceMandate tightening invalidated DvP proof: {reason_live}")

            watermark = self._evicted_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            t_consumed = self._consumed_seqs_by_tenant.get(expected_tenant_id)
            if audit_seq <= watermark or (t_consumed is not None and audit_seq in t_consumed):
                raise AgenticCommerceProofError(f"Single-use commerce DvP proof replay detected (seq={audit_seq}).")

            if consume_once:
                if t_consumed is None:
                    if len(self._consumed_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise AgenticCommerceProofError("Maximum tracked tenants reached in proof replay cache.")
                    t_consumed = {}
                    self._consumed_seqs_by_tenant[expected_tenant_id] = t_consumed
                if len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    min_seq = min(t_consumed)
                    if audit_seq <= min_seq:
                        raise AgenticCommerceProofError("Out-of-order proof below bounded eviction watermark rejected.")
                    del t_consumed[min_seq]
                    if min_seq > watermark:
                        self._evicted_seq_watermark_by_tenant[expected_tenant_id] = min_seq
                t_consumed[audit_seq] = None

        return MappingProxyType(dict(doc))
