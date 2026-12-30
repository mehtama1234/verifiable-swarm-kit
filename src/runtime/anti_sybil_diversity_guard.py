"""Phase 22 (North Star 13.0): Zero-Float Cost-Bonded Anti-Sybil Stake, Provenance-Domain Diversity & Slashing Guard.

Defeats Sybil committee eclipse, monoculture failure-domain collusion, shared-delegation-lineage puppet voting,
stake-weighted whale dominance, and zero-key MITM honest-agent slashing framing:
1. Immutable Provenance-Fingerprint & Cost-Bonded Registration (`register_bonded_agent`):
   - Binds each unrevoked `AgentIdentityBroker` identity (`canonical_agent_id`) to an immutable provenance tuple
     `(operator_org_id, cloud_provider_id, region_zone_id, model_family_id, lineage_root_hash)` and locks a
     positive integer micro-stake bond (`bonded_stake_micros`) in a 100% zero-float escrow ledger.
   - Prevents attribute morphing across quorums: once an agent registers its provenance fingerprint, any attempt
     to re-register under a different org, cloud, model family, or lineage root fails closed!
2. Algebraic Multi-Axis Diversity & Concentration Cap Quorum Verification (`verify_diverse_quorum`):
   - Enforces minimum participant count, minimum per-agent & total quorum stake, pairwise unique
     `lineage_root_hash` roots (zero shared delegation lineage puppets), minimum distinct `operator_org_id`,
     `cloud_provider_id`, and `model_family_id` cardinalities, AND exact zero-float basis-point (`10_000` bps)
     max-cluster concentration caps across BOTH headcount AND bonded stake weight!
   - Optionally verifies HKDF `AgentSigningCredential` (`asig1`) votes BEFORE consuming single-use challenges.
3. Anti-Framing Byzantine Slashing & Operator Collusion-Ring Quarantine (`slash_byzantine_agent`):
   - Verifies signed misbehavior evidence (when supplied) BEFORE slashing so MITM mutation can never frame
     honest agents; burns ceiling integer `slash_bps` stake; auto-revokes slashed/under-bonded identities;
     auto-quarantines an entire `operator_org_id` Sybil cluster once `>= org_collusion_quarantine_strikes`
     distinct agents from that org are slashed; and gates org rehabilitation behind two-phase `(k, n)` Shamir
     break-glass quorum (`ANTI_SYBIL_ORG_REHABILITATION_ACTION`).
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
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
from src.runtime.swarm_consensus import AttestationVerdict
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


ANTI_SYBIL_PROOF_PURPOSE = "runtime:anti-sybil-quorum-v1"
ANTI_SYBIL_POLICY_RELAX_ACTION = "anti_sybil:policy_relaxation_v1"
ANTI_SYBIL_ORG_REHABILITATION_ACTION = "anti_sybil:org_rehabilitation_v1"

BPS_DENOMINATOR = 10_000
MAX_TRACKED_TENANTS = 256
MAX_AGENTS_PER_TENANT = 1_024
MAX_QUORUM_SIZE = 128
DEFAULT_MAX_PROOF_AGE_MS = 120_000

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_DOMAIN_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,63}$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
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


class AntiSybilError(PermissionError):
    """Base fail-closed exception for cost-bonded anti-Sybil stake, diversity & collusion slashing."""


class SybilCollusionBlockedError(AntiSybilError):
    """Raised when a candidate quorum violates lineage uniqueness, domain diversity, or concentration caps."""


class InsufficientStakeBondError(AntiSybilError):
    """Raised when an agent or committee lacks sufficient unslashed bonded micro-stake."""


class QuarantinedOperatorOrgError(AntiSybilError):
    """Raised when an agent belongs to an operator organization quarantined for repeated Byzantine slashes."""


class AntiSybilProofError(AntiSybilError):
    """Raised when a `runtime:anti-sybil-quorum-v1` proof is forged, slashed, revoked, or replayed."""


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


def _canonicalize_tag(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string.")
    stripped = value.strip()
    canon = unicodedata.normalize("NFKC", stripped).casefold()
    if stripped != value or not _DOMAIN_TAG_RE.match(canon):
        raise ValueError(f"{label} must match ^[A-Za-z0-9][A-Za-z0-9._:-]{{1,63}}$ without padding whitespace.")
    return canon


def _ceil_bps_amount(amount: int, bps: int) -> int:
    if bps <= 0 or amount <= 0:
        return 0
    return ((amount * bps) + (BPS_DENOMINATOR - 1)) // BPS_DENOMINATOR


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise AntiSybilError(f"Duplicate JSON key '{k}' rejected.")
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
            raise AntiSybilError(f"Registered runtime secret blocked in {context_label}.")
    for raw_b in raw_blobs:
        for _, _, sec_b in sec_variants:
            if sec_b in raw_b:
                raise AntiSybilError(f"Encoded runtime secret blocked in {context_label}.")

    for idx, v in enumerate(views):
        if idx < 5:
            if _detect_prompt_poisoning(v) or _matches_normalized_injection(v):
                raise AntiSybilError(f"Prompt-injection worm blocked in {context_label}.")
        else:
            if len(v) >= 12 and _matches_normalized_injection(v):
                raise AntiSybilError(f"Encoded prompt-injection worm blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v):
                raise AntiSybilError(f"High-confidence credential exfiltration blocked in {context_label}.")
        v_nows = _WS_RE.sub("", v)
        v_markless_nows = _WS_RE.sub("", _strip_marks_cf_and_nfkc(v))
        for sec, sec_nows, _ in sec_variants:
            if (sec in v) or (
                len(sec_nows) >= 6 and (sec_nows in v_nows or sec_nows in v_markless_nows)
            ):
                raise AntiSybilError(f"Registered runtime secret blocked in {context_label}.")


def _scan_sybil_buckets(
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
class QuorumDiversityPolicy:
    """Zero-float integer stake & multi-axis independence requirements for BFT agent committees."""

    tenant_id: str
    min_participants: int = 3
    min_stake_micros: int = 10_000
    min_total_quorum_stake_micros: int = 30_000
    min_distinct_operator_orgs: int = 2
    min_distinct_cloud_providers: int = 2
    min_distinct_model_families: int = 2
    max_domain_concentration_bps: int = 5_000
    org_collusion_quarantine_strikes: int = 2

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id, "tenant_id")
        for label, val, lo, hi in (
            ("min_participants", self.min_participants, 2, MAX_QUORUM_SIZE),
            ("min_stake_micros", self.min_stake_micros, 100, 1_000_000_000_000),
            ("min_total_quorum_stake_micros", self.min_total_quorum_stake_micros, 200, 10_000_000_000_000),
            ("min_distinct_operator_orgs", self.min_distinct_operator_orgs, 2, MAX_QUORUM_SIZE),
            ("min_distinct_cloud_providers", self.min_distinct_cloud_providers, 2, MAX_QUORUM_SIZE),
            ("min_distinct_model_families", self.min_distinct_model_families, 2, MAX_QUORUM_SIZE),
            ("max_domain_concentration_bps", self.max_domain_concentration_bps, 500, 8_000),
            ("org_collusion_quarantine_strikes", self.org_collusion_quarantine_strikes, 1, 64),
        ):
            if not _is_strict_int(val) or not (lo <= int(val) <= hi):
                raise ValueError(f"{label} must be a strict integer in {lo}..{hi}.")
        if (
            self.min_distinct_operator_orgs > self.min_participants
            or self.min_distinct_cloud_providers > self.min_participants
            or self.min_distinct_model_families > self.min_participants
        ):
            raise ValueError("min_distinct_* cardinalities cannot exceed min_participants.")


@dataclass(frozen=True)
class AgentDiversityProfile:
    """Immutable provenance & escrowed stake snapshot for a bonded swarm agent."""

    tenant_id: str
    canonical_agent_id: str
    operator_org_id: str
    cloud_provider_id: str
    region_zone_id: str
    model_family_id: str
    lineage_root_hash: str
    bonded_stake_micros: int
    slashed_total_micros: int = 0


@dataclass(frozen=True)
class VerifiedDiverseQuorumOutcome:
    """Verified Sybil-resistant multi-domain quorum proof (`runtime:anti-sybil-quorum-v1`)."""

    tenant_id: str
    ceremony_id: str
    artifact_sha256: str
    participant_agents: tuple[str, ...]
    total_bonded_stake_micros: int
    distinct_operator_orgs: int
    distinct_cloud_providers: int
    distinct_model_families: int
    max_observed_concentration_bps: int
    audit_seq: int
    sealed_anti_sybil_proof: str


@dataclass(frozen=True)
class ByzantineSlashOutcome:
    """Cryptographically audited stake-slashing & optional org-cluster quarantine outcome."""

    tenant_id: str
    slashed_agent_id: str
    operator_org_id: str
    slashed_amount_micros: int
    remaining_stake_micros: int
    agent_identity_revoked: bool
    operator_org_quarantined: bool
    audit_seq: int


@dataclass
class _MutableBondedAgentSlot:
    canonical_agent_id: str
    raw_agent_id: str
    operator_org_id: str
    cloud_provider_id: str
    region_zone_id: str
    model_family_id: str
    lineage_root_hash: str
    bonded_stake_micros: int
    slashed_total_micros: int = 0


class ByzantineAntiSybilDiversityGuard:
    """Enforces 100% zero-float cost-bonded agent stake, multi-domain independence & collusion-cluster slashing."""

    OP_COST_MICROS = 35

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        identity_broker: AgentIdentityBroker,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator | None = None,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        clock: Callable[[], int | float] | None = None,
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
        if containment is not None and not isinstance(containment, SelfHealingCoordinator):
            raise TypeError("containment must be a SelfHealingCoordinator or None.")
        if threshold_custody is not None and not isinstance(threshold_custody, ThresholdCustodyCeremonyBroker):
            raise TypeError("threshold_custody must be a ThresholdCustodyCeremonyBroker or None.")
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None.")
        if not _is_strict_int(max_proof_age_ms) or not (1_000 <= max_proof_age_ms <= 3_600_000):
            raise ValueError("max_proof_age_ms must be a strict int in 1_000..3_600_000.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._identity = identity_broker
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold = threshold_custody
        self._clock = clock
        self._max_proof_age_ms = int(max_proof_age_ms)

        self._lock = threading.Lock()
        self._last_ms = 0
        self._sybil_epoch = 1
        self._min_valid_sybil_epoch = 1
        self._registered_secrets: set[str] = set()
        self._tenant_policies: dict[str, QuorumDiversityPolicy] = {}
        self._agents: dict[str, dict[str, _MutableBondedAgentSlot]] = {}
        self._slashed_agents_by_org: dict[str, dict[str, set[str]]] = {}
        self._quarantined_orgs: dict[str, set[str]] = {}
        self._org_rehab_epoch: dict[str, dict[str, int]] = {}
        self._consumed_misbehavior_evidence: set[str] = set()
        self._consumed_proof_seqs_by_tenant: dict[str, dict[int, int]] = {}
        self._evicted_proof_seq_watermark_by_tenant: dict[str, int] = {}

    def register_sensitive_value(self, secret_value: str) -> None:
        if not isinstance(secret_value, str) or len(secret_value.strip()) < 6 or "\x00" in secret_value:
            raise ValueError("Registered sensitive secret must be a non-empty string >= 6 chars.")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def rotate_sybil_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        """Advance the anti-Sybil committee epoch and optionally invalidate all prior quorum proofs (`<=30s` rollback)."""
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        with self._lock:
            self._sybil_epoch += 1
            if invalidate_previous_epochs:
                self._min_valid_sybil_epoch = self._sybil_epoch
            return self._sybil_epoch

    def _ensure_active_key(self) -> None:
        active_kid = self._keyring.active_kid
        if active_kid is None or self._keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("ByzantineAntiSybilDiversityGuard requires an ACTIVE key in CryptoAgileKeyRing.")

    def _monotonic_now_ms_locked(self) -> int:
        if self._clock is None or self._clock is time.time:
            now_ms = time.time_ns() // 1_000_000
        else:
            raw = self._clock()
            if isinstance(raw, bool):
                raise AntiSybilError("Clock returned boolean instead of timestamp.")
            if _is_strict_int(raw):
                if int(raw) < 0:
                    raise AntiSybilError("Clock returned negative integer timestamp.")
                now_ms = int(raw) * 1_000
            elif isinstance(raw, float) and math.isfinite(raw) and raw >= 0:
                now_ms = int(raw * 1_000)
            else:
                raise AntiSybilError("Clock returned invalid timestamp.")
        if now_ms < self._last_ms:
            now_ms = self._last_ms
        else:
            self._last_ms = now_ms
        return now_ms

    def _record_anomaly(self, tenant_id: str, reason: str) -> None:
        if self._containment is not None:
            self._containment.record_tenant_anomaly(tenant_id=tenant_id, reason=reason)

    def configure_diversity_policy(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy: QuorumDiversityPolicy,
        sealed_break_glass_receipt: str | None = None,
        min_threshold_k: int = 2,
    ) -> QuorumDiversityPolicy:
        """Configure or monotonically tighten `QuorumDiversityPolicy` (`stake:admin`)."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(policy, QuorumDiversityPolicy):
            raise TypeError("policy must be a QuorumDiversityPolicy.")
        if policy.tenant_id != expected_tenant_id:
            raise AntiSybilError("policy.tenant_id must match expected_tenant_id.")
        if not _is_strict_int(min_threshold_k) or min_threshold_k < 2:
            raise ValueError("min_threshold_k must be a strict int >= 2.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="stake:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                existing = self._tenant_policies.get(claims.tenant_id)
            _scan_sybil_buckets(
                ([claims.subject, policy.tenant_id],),
                registered_secrets=secrets_snap,
                context_label="quorum diversity policy",
            )

            is_relaxation = False
            if existing is not None:
                if (
                    policy.min_participants < existing.min_participants
                    or policy.min_stake_micros < existing.min_stake_micros
                    or policy.min_total_quorum_stake_micros < existing.min_total_quorum_stake_micros
                    or policy.min_distinct_operator_orgs < existing.min_distinct_operator_orgs
                    or policy.min_distinct_cloud_providers < existing.min_distinct_cloud_providers
                    or policy.min_distinct_model_families < existing.min_distinct_model_families
                    or policy.max_domain_concentration_bps > existing.max_domain_concentration_bps
                    or policy.org_collusion_quarantine_strikes > existing.org_collusion_quarantine_strikes
                ):
                    is_relaxation = True

            bg_payload = {
                "max_domain_concentration_bps": policy.max_domain_concentration_bps,
                "min_distinct_cloud_providers": policy.min_distinct_cloud_providers,
                "min_distinct_model_families": policy.min_distinct_model_families,
                "min_distinct_operator_orgs": policy.min_distinct_operator_orgs,
                "min_participants": policy.min_participants,
                "min_stake_micros": policy.min_stake_micros,
                "min_total_quorum_stake_micros": policy.min_total_quorum_stake_micros,
                "org_collusion_quarantine_strikes": policy.org_collusion_quarantine_strikes,
                "tenant_id": claims.tenant_id,
            }
            if is_relaxation:
                if not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                    raise SybilCollusionBlockedError(
                        "Monotonic anti-Sybil diversity ratchet blocks relaxing stake or diversity floors "
                        "without Shamir break-glass quorum!"
                    )
                if self._threshold is None:
                    raise SybilCollusionBlockedError("No ThresholdCustodyCeremonyBroker configured.")
                try:
                    self._threshold.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=claims.tenant_id,
                        expected_action_name=ANTI_SYBIL_POLICY_RELAX_ACTION,
                        expected_action_payload=bg_payload,
                        min_threshold_k=min_threshold_k,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise SybilCollusionBlockedError(f"Invalid Shamir break-glass receipt: {exc}") from exc

            with self._lock:
                if self._tenant_policies.get(claims.tenant_id) is not existing:
                    raise AntiSybilError("Concurrent diversity policy update; retry sequentially.")
                if claims.tenant_id not in self._tenant_policies and len(self._tenant_policies) >= MAX_TRACKED_TENANTS:
                    raise AntiSybilError("Maximum tracked tenants reached.")
                if is_relaxation:
                    assert sealed_break_glass_receipt is not None and self._threshold is not None
                    try:
                        self._threshold.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_tenant_id=claims.tenant_id,
                            expected_action_name=ANTI_SYBIL_POLICY_RELAX_ACTION,
                            expected_action_payload=bg_payload,
                            min_threshold_k=min_threshold_k,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise SybilCollusionBlockedError(f"Shamir break-glass replay blocked: {exc}") from exc
                self._tenant_policies[claims.tenant_id] = policy
                # Retroactively quarantine & revoke org siblings if strike threshold was tightened below prior strikes!
                for org_id, strikes in self._slashed_agents_by_org.get(claims.tenant_id, {}).items():
                    if len(strikes) >= policy.org_collusion_quarantine_strikes:
                        self._quarantined_orgs.setdefault(claims.tenant_id, set()).add(org_id)
                        for sib in self._agents.get(claims.tenant_id, {}).values():
                            if sib.operator_org_id == org_id:
                                self._identity.revoke_agent(sib.raw_agent_id)
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="ANTI_SYBIL_POLICY_CONFIGURED",
                    details=bg_payload,
                )
            settle(self.OP_COST_MICROS)
            return policy

    def register_bonded_agent(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        agent_id: str,
        operator_org_id: str,
        cloud_provider_id: str,
        region_zone_id: str,
        model_family_id: str,
        lineage_root_hash: str,
        stake_deposit_micros: int,
    ) -> AgentDiversityProfile:
        """Bind an unrevoked `AgentIdentityBroker` identity to immutable provenance & escrowed integer stake."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(agent_id, "agent_id")
        canon_agent = _canonicalize_tag(agent_id, "agent_id")
        canon_org = _canonicalize_tag(operator_org_id, "operator_org_id")
        canon_cloud = _canonicalize_tag(cloud_provider_id, "cloud_provider_id")
        canon_zone = _canonicalize_tag(region_zone_id, "region_zone_id")
        canon_model = _canonicalize_tag(model_family_id, "model_family_id")
        _validate_hex64(lineage_root_hash, "lineage_root_hash")
        if not _is_strict_int(stake_deposit_micros) or stake_deposit_micros <= 0:
            raise ValueError("stake_deposit_micros must be a positive strict integer.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="stake:bond",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_sybil_buckets(
                ([claims.subject, agent_id, operator_org_id, cloud_provider_id, region_zone_id, model_family_id],),
                registered_secrets=secrets_snap,
                context_label="bonded agent registration",
            )
            if not self._identity.is_agent_registered(agent_id) or self._identity.is_agent_revoked(agent_id):
                raise AntiSybilError(f"Agent '{agent_id}' is unregistered or revoked in AgentIdentityBroker.")

            with self._lock:
                if not self._identity.is_agent_registered(agent_id) or self._identity.is_agent_revoked(agent_id):
                    raise AntiSybilError(f"Agent '{agent_id}' is unregistered or revoked in AgentIdentityBroker.")
                if canon_org in self._quarantined_orgs.get(claims.tenant_id, set()):
                    raise QuarantinedOperatorOrgError(
                        f"Operator org '{canon_org}' is quarantined for repeated Byzantine collusion slashes!"
                    )
                pol = self._tenant_policies.get(claims.tenant_id)
                min_req = 10_000 if pol is None else pol.min_stake_micros

                a_map = self._agents.get(claims.tenant_id)
                if a_map is None:
                    if len(self._agents) >= MAX_TRACKED_TENANTS:
                        raise AntiSybilError("Maximum tracked tenants reached.")
                    a_map = {}
                    self._agents[claims.tenant_id] = a_map

                existing = a_map.get(canon_agent)
                if existing is not None:
                    if existing.slashed_total_micros > 0:
                        self._record_anomaly(claims.tenant_id, f"sybil_slashed_topup_blocked:{canon_agent}")
                        raise SybilCollusionBlockedError(
                            f"Agent '{canon_agent}' has prior Byzantine slash history; stake top-up blocked!"
                        )
                    if (
                        existing.operator_org_id != canon_org
                        or existing.cloud_provider_id != canon_cloud
                        or existing.region_zone_id != canon_zone
                        or existing.model_family_id != canon_model
                        or not hmac.compare_digest(existing.lineage_root_hash, lineage_root_hash)
                    ):
                        self._record_anomaly(claims.tenant_id, f"sybil_provenance_morph_blocked:{canon_agent}")
                        raise SybilCollusionBlockedError(
                            f"Agent '{canon_agent}' provenance fingerprint is permanently bound; attribute morphing blocked!"
                        )
                    new_total = existing.bonded_stake_micros + int(stake_deposit_micros)
                    if new_total < min_req:
                        raise InsufficientStakeBondError(
                            f"Agent '{canon_agent}' total stake {new_total} < required min_stake_micros={min_req}."
                        )
                    existing.bonded_stake_micros = new_total
                    slot = existing
                else:
                    if len(a_map) >= MAX_AGENTS_PER_TENANT:
                        raise AntiSybilError(f"Per-tenant bonded agent quota ({MAX_AGENTS_PER_TENANT}) reached.")
                    if int(stake_deposit_micros) < min_req:
                        raise InsufficientStakeBondError(
                            f"Initial stake_deposit_micros={stake_deposit_micros} < min_stake_micros={min_req}."
                        )
                    slot = _MutableBondedAgentSlot(
                        canonical_agent_id=canon_agent,
                        raw_agent_id=agent_id,
                        operator_org_id=canon_org,
                        cloud_provider_id=canon_cloud,
                        region_zone_id=canon_zone,
                        model_family_id=canon_model,
                        lineage_root_hash=lineage_root_hash,
                        bonded_stake_micros=int(stake_deposit_micros),
                        slashed_total_micros=0,
                    )
                    a_map[canon_agent] = slot

                profile = AgentDiversityProfile(
                    tenant_id=claims.tenant_id,
                    canonical_agent_id=slot.canonical_agent_id,
                    operator_org_id=slot.operator_org_id,
                    cloud_provider_id=slot.cloud_provider_id,
                    region_zone_id=slot.region_zone_id,
                    model_family_id=slot.model_family_id,
                    lineage_root_hash=slot.lineage_root_hash,
                    bonded_stake_micros=slot.bonded_stake_micros,
                    slashed_total_micros=slot.slashed_total_micros,
                )
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="ANTI_SYBIL_AGENT_BONDED",
                    details={
                        "bonded_stake_micros": profile.bonded_stake_micros,
                        "canonical_agent_id": profile.canonical_agent_id,
                        "cloud_provider_id": profile.cloud_provider_id,
                        "lineage_root_hash": profile.lineage_root_hash,
                        "model_family_id": profile.model_family_id,
                        "operator_org_id": profile.operator_org_id,
                        "region_zone_id": profile.region_zone_id,
                    },
                )
            settle(self.OP_COST_MICROS)
            return profile

    def verify_diverse_quorum(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        ceremony_id: str,
        artifact_sha256: str,
        participant_agent_ids: Sequence[str],
        signed_votes: Mapping[str, str] | None = None,
        expected_challenge_nonce: str | None = None,
    ) -> VerifiedDiverseQuorumOutcome:
        """Prove multi-domain independence, zero lineage overlap, stake sufficiency & concentration caps."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(ceremony_id, "ceremony_id")
        _validate_hex64(artifact_sha256, "artifact_sha256")
        if (
            not isinstance(participant_agent_ids, Sequence)
            or isinstance(participant_agent_ids, (str, bytes))
            or len(participant_agent_ids) == 0
            or len(participant_agent_ids) > MAX_QUORUM_SIZE
        ):
            raise ValueError(f"participant_agent_ids must be 1..{MAX_QUORUM_SIZE} agent IDs.")
        if signed_votes is not None and not isinstance(signed_votes, Mapping):
            raise TypeError("signed_votes must be a Mapping or None.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="stake:verify",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                pol = self._tenant_policies.get(claims.tenant_id)
            if pol is None:
                pol = QuorumDiversityPolicy(tenant_id=claims.tenant_id)

            extra_vote_keys = [str(k) for k in signed_votes.keys()] if signed_votes is not None else []
            _scan_sybil_buckets(
                ([claims.subject, ceremony_id, *list(participant_agent_ids), *extra_vote_keys],),
                registered_secrets=secrets_snap,
                context_label="diverse quorum verification",
            )

            canon_participants: list[str] = []
            seen_canon: set[str] = set()
            for raw_aid in participant_agent_ids:
                _validate_id(raw_aid, "participant_agent_id")
                c_aid = _canonicalize_tag(raw_aid, "participant_agent_id")
                if c_aid in seen_canon:
                    raise SybilCollusionBlockedError(
                        f"Duplicate canonical agent '{c_aid}' in quorum '{ceremony_id}'!"
                    )
                seen_canon.add(c_aid)
                canon_participants.append(c_aid)

            if len(canon_participants) < pol.min_participants:
                raise SybilCollusionBlockedError(
                    f"Quorum participant count {len(canon_participants)} < min_participants={pol.min_participants}."
                )

            if signed_votes is not None:
                if not isinstance(expected_challenge_nonce, str) or not expected_challenge_nonce:
                    raise AntiSybilError("expected_challenge_nonce required when signed_votes are supplied.")
                if len(signed_votes) != len(canon_participants):
                    raise AntiSybilError(
                        f"signed_votes key count ({len(signed_votes)}) must exactly match "
                        f"participant count ({len(canon_participants)})."
                    )
                for raw_aid, c_aid in zip(participant_agent_ids, canon_participants):
                    vote_tok = signed_votes.get(raw_aid) or signed_votes.get(c_aid)
                    if not isinstance(vote_tok, str) or not vote_tok:
                        raise AntiSybilError(f"Missing signed vote for participant '{c_aid}'.")
                    try:
                        att = self._identity.verify_agent_attestation(
                            signed_attestation=vote_tok,
                            expected_proposal_id=ceremony_id,
                            expected_challenge_nonce=expected_challenge_nonce,
                            reject_consumed=True,
                        )
                    except AgentIdentityError as exc:
                        self._record_anomaly(claims.tenant_id, f"forged_quorum_vote:{ceremony_id}:{c_aid}")
                        raise AntiSybilError(f"Invalid signed vote for '{c_aid}': {exc}") from exc
                    if (
                        att.canonical_agent_id != c_aid
                        or att.verdict != AttestationVerdict.APPROVE
                        or not hmac.compare_digest(att.artifact_sha256, artifact_sha256)
                    ):
                        raise AntiSybilError(f"Signed vote digest, signer, or verdict mismatch for '{c_aid}'.")

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                s_epoch = self._sybil_epoch
                live_pol = self._tenant_policies.get(claims.tenant_id) or pol
                if len(canon_participants) < live_pol.min_participants:
                    raise SybilCollusionBlockedError(
                        f"Quorum participant count {len(canon_participants)} < min_participants={live_pol.min_participants}."
                    )
                a_map = self._agents.get(claims.tenant_id, {})
                q_orgs = self._quarantined_orgs.get(claims.tenant_id, set())

                slots: list[_MutableBondedAgentSlot] = []
                for c_aid in canon_participants:
                    slot = a_map.get(c_aid)
                    if slot is None:
                        raise InsufficientStakeBondError(f"Agent '{c_aid}' has no active stake bond.")
                    if self._identity.is_agent_revoked(slot.raw_agent_id):
                        raise AntiSybilError(f"Bonded agent '{c_aid}' is revoked in AgentIdentityBroker.")
                    if slot.operator_org_id in q_orgs:
                        raise QuarantinedOperatorOrgError(
                            f"Agent '{c_aid}' belongs to quarantined Sybil org '{slot.operator_org_id}'!"
                        )
                    if slot.bonded_stake_micros < live_pol.min_stake_micros:
                        raise InsufficientStakeBondError(
                            f"Agent '{c_aid}' unslashed stake {slot.bonded_stake_micros} < min_stake_micros={live_pol.min_stake_micros}!"
                        )
                    slots.append(slot)

                total_count = len(slots)
                total_stake = sum(s.bonded_stake_micros for s in slots)
                if total_stake < live_pol.min_total_quorum_stake_micros:
                    raise InsufficientStakeBondError(
                        f"Total quorum stake {total_stake} < min_total_quorum_stake_micros={live_pol.min_total_quorum_stake_micros}!"
                    )

                # 1. Pairwise unique delegation/spawn lineage roots (blocks sub-agent puppet cloning!)
                seen_lineages: set[str] = set()
                for s in slots:
                    if s.lineage_root_hash in seen_lineages:
                        self._record_anomaly(claims.tenant_id, f"sybil_shared_lineage_blocked:{ceremony_id}")
                        raise SybilCollusionBlockedError(
                            f"Shared delegation lineage_root_hash collision detected across agents in '{ceremony_id}'!"
                        )
                    seen_lineages.add(s.lineage_root_hash)

                # 2. Multi-axis cardinality & zero-float integer concentration caps (BOTH headcount AND stake!)
                org_counts: dict[str, int] = {}
                org_stakes: dict[str, int] = {}
                cloud_counts: dict[str, int] = {}
                cloud_stakes: dict[str, int] = {}
                model_counts: dict[str, int] = {}
                model_stakes: dict[str, int] = {}

                for s in slots:
                    org_counts[s.operator_org_id] = org_counts.get(s.operator_org_id, 0) + 1
                    org_stakes[s.operator_org_id] = org_stakes.get(s.operator_org_id, 0) + s.bonded_stake_micros
                    cloud_counts[s.cloud_provider_id] = cloud_counts.get(s.cloud_provider_id, 0) + 1
                    cloud_stakes[s.cloud_provider_id] = cloud_stakes.get(s.cloud_provider_id, 0) + s.bonded_stake_micros
                    model_counts[s.model_family_id] = model_counts.get(s.model_family_id, 0) + 1
                    model_stakes[s.model_family_id] = model_stakes.get(s.model_family_id, 0) + s.bonded_stake_micros

                if len(org_counts) < live_pol.min_distinct_operator_orgs:
                    raise SybilCollusionBlockedError(
                        f"Distinct operator orgs {len(org_counts)} < required {live_pol.min_distinct_operator_orgs}!"
                    )
                if len(cloud_counts) < live_pol.min_distinct_cloud_providers:
                    raise SybilCollusionBlockedError(
                        f"Distinct cloud providers {len(cloud_counts)} < required {live_pol.min_distinct_cloud_providers}!"
                    )
                if len(model_counts) < live_pol.min_distinct_model_families:
                    raise SybilCollusionBlockedError(
                        f"Distinct model families {len(model_counts)} < required {live_pol.min_distinct_model_families}!"
                    )

                max_obs_bps = 0
                for axis_label, cnt_map, stk_map in (
                    ("operator_org", org_counts, org_stakes),
                    ("cloud_provider", cloud_counts, cloud_stakes),
                    ("model_family", model_counts, model_stakes),
                ):
                    for dom_key, cnt in cnt_map.items():
                        # Exact integer check: cnt / total_count <= cap_bps / 10_000  <=>  cnt * 10_000 <= total_count * cap_bps
                        cnt_bps = ((cnt * BPS_DENOMINATOR) + (total_count - 1)) // total_count
                        if cnt_bps > max_obs_bps:
                            max_obs_bps = cnt_bps
                        if (cnt * BPS_DENOMINATOR) > (total_count * live_pol.max_domain_concentration_bps):
                            self._record_anomaly(claims.tenant_id, f"sybil_headcount_concentration:{axis_label}:{dom_key}")
                            raise SybilCollusionBlockedError(
                                f"{axis_label} '{dom_key}' exceeds max headcount concentration cap "
                                f"({live_pol.max_domain_concentration_bps} bps)!"
                            )
                        stk = stk_map[dom_key]
                        stk_bps = ((stk * BPS_DENOMINATOR) + (total_stake - 1)) // total_stake
                        if stk_bps > max_obs_bps:
                            max_obs_bps = stk_bps
                        if (stk * BPS_DENOMINATOR) > (total_stake * live_pol.max_domain_concentration_bps):
                            self._record_anomaly(claims.tenant_id, f"sybil_stake_concentration:{axis_label}:{dom_key}")
                            raise SybilCollusionBlockedError(
                                f"{axis_label} '{dom_key}' exceeds max stake-weight concentration cap "
                                f"({live_pol.max_domain_concentration_bps} bps)!"
                            )

                if signed_votes is not None and expected_challenge_nonce is not None:
                    try:
                        self._identity.consume_challenge_nonce(
                            expected_proposal_id=ceremony_id,
                            expected_challenge_nonce=expected_challenge_nonce,
                        )
                    except AgentIdentityError as exc:
                        raise AntiSybilError(f"Challenge nonce replay or expiry blocked: {exc}") from exc

                votes_signed = signed_votes is not None
                sorted_agents = tuple(sorted(canon_participants))
                proof_nonce = secrets.token_hex(16)
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="ANTI_SYBIL_QUORUM_VERIFIED",
                    details={
                        "artifact_sha256": artifact_sha256,
                        "ceremony_id": ceremony_id,
                        "distinct_cloud_providers": len(cloud_counts),
                        "distinct_model_families": len(model_counts),
                        "distinct_operator_orgs": len(org_counts),
                        "issued_at_ms": now_ms,
                        "max_observed_concentration_bps": max_obs_bps,
                        "participant_agents": list(sorted_agents),
                        "proof_nonce": proof_nonce,
                        "sybil_epoch": s_epoch,
                        "total_bonded_stake_micros": total_stake,
                        "votes_signed": votes_signed,
                    },
                )
                proof_doc = {
                    "actor_subject": claims.subject,
                    "artifact_sha256": artifact_sha256,
                    "audit_entry_hash": entry.entry_hash,
                    "audit_seq": entry.seq,
                    "ceremony_id": ceremony_id,
                    "distinct_cloud_providers": len(cloud_counts),
                    "distinct_model_families": len(model_counts),
                    "distinct_operator_orgs": len(org_counts),
                    "issued_at_ms": now_ms,
                    "max_observed_concentration_bps": max_obs_bps,
                    "participant_agents": list(sorted_agents),
                    "proof_nonce": proof_nonce,
                    "sybil_epoch": s_epoch,
                    "tenant_id": claims.tenant_id,
                    "total_bonded_stake_micros": total_stake,
                    "votes_signed": votes_signed,
                }
                sealed_proof = self._keyring.seal(
                    purpose=ANTI_SYBIL_PROOF_PURPOSE,
                    payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
                        "utf-8"
                    ),
                )

            settle(self.OP_COST_MICROS)
            return VerifiedDiverseQuorumOutcome(
                tenant_id=claims.tenant_id,
                ceremony_id=ceremony_id,
                artifact_sha256=artifact_sha256,
                participant_agents=sorted_agents,
                total_bonded_stake_micros=total_stake,
                distinct_operator_orgs=len(org_counts),
                distinct_cloud_providers=len(cloud_counts),
                distinct_model_families=len(model_counts),
                max_observed_concentration_bps=max_obs_bps,
                audit_seq=entry.seq,
                sealed_anti_sybil_proof=sealed_proof,
            )

    def slash_byzantine_agent(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        agent_id: str,
        slash_bps: int,
        fault_reason: str,
        revoke_identity: bool = True,
        signed_misbehavior_attestation: str | None = None,
        conflicting_misbehavior_attestation: str | None = None,
        expected_proposal_id: str | None = None,
        expected_challenge_nonce: str | None = None,
    ) -> ByzantineSlashOutcome:
        """Burn integer stake from a Byzantine agent, verifying conflicting equivocation evidence pre-slash & quarantining Sybil orgs."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(agent_id, "agent_id")
        canon_agent = _canonicalize_tag(agent_id, "agent_id")
        if not _is_strict_int(slash_bps) or not (1 <= slash_bps <= BPS_DENOMINATOR):
            raise ValueError(f"slash_bps must be a strict integer in 1..{BPS_DENOMINATOR}.")
        _validate_id(fault_reason, "fault_reason")
        if not isinstance(revoke_identity, bool):
            raise TypeError("revoke_identity must be a bool.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="stake:slash",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_sybil_buckets(
                ([claims.subject, agent_id, fault_reason],),
                registered_secrets=secrets_snap,
                context_label="byzantine stake slashing",
            )

            ev_pair_hash: str | None = None
            if signed_misbehavior_attestation is not None or conflicting_misbehavior_attestation is not None:
                if (
                    not isinstance(signed_misbehavior_attestation, str)
                    or not signed_misbehavior_attestation
                    or not isinstance(conflicting_misbehavior_attestation, str)
                    or not conflicting_misbehavior_attestation
                    or not isinstance(expected_proposal_id, str)
                    or not expected_proposal_id
                    or not isinstance(expected_challenge_nonce, str)
                    or not expected_challenge_nonce
                ):
                    raise AntiSybilError(
                        "Honest-agent framing blocked: BOTH signed_misbehavior_attestation and "
                        "conflicting_misbehavior_attestation (plus expected_proposal_id and expected_challenge_nonce) "
                        "are required to prove Byzantine equivocation!"
                    )
                try:
                    att1 = self._identity.verify_agent_attestation(
                        signed_attestation=signed_misbehavior_attestation,
                        expected_proposal_id=expected_proposal_id,
                        expected_challenge_nonce=expected_challenge_nonce,
                        reject_consumed=False,
                    )
                    att2 = self._identity.verify_agent_attestation(
                        signed_attestation=conflicting_misbehavior_attestation,
                        expected_proposal_id=expected_proposal_id,
                        expected_challenge_nonce=expected_challenge_nonce,
                        reject_consumed=False,
                    )
                except AgentIdentityError as exc:
                    raise AntiSybilError(
                        f"Honest-agent framing blocked: forged misbehavior attestation ({exc})!"
                    ) from exc
                if att1.canonical_agent_id != canon_agent or att2.canonical_agent_id != canon_agent:
                    raise AntiSybilError("Misbehavior attestation signer does not match target agent_id!")
                if hmac.compare_digest(att1.artifact_sha256, att2.artifact_sha256) and att1.verdict == att2.verdict:
                    raise AntiSybilError(
                        "Honest-agent framing blocked: supplied attestations do not conflict in artifact_sha256 or verdict!"
                    )
                pair_sorted = sorted([signed_misbehavior_attestation, conflicting_misbehavior_attestation])
                ev_pair_hash = hashlib.sha256(
                    f"{claims.tenant_id}|{canon_agent}|{pair_sorted[0]}|{pair_sorted[1]}".encode("utf-8")
                ).hexdigest()

            with self._lock:
                if ev_pair_hash is not None:
                    if ev_pair_hash in self._consumed_misbehavior_evidence:
                        raise AntiSybilError("Replay blocked: misbehavior equivocation evidence pair already consumed!")
                    self._consumed_misbehavior_evidence.add(ev_pair_hash)

                slot = self._agents.get(claims.tenant_id, {}).get(canon_agent)
                if slot is None:
                    raise AntiSybilError(f"Bonded agent '{canon_agent}' not found in tenant '{claims.tenant_id}'.")
                pol = self._tenant_policies.get(claims.tenant_id)
                min_req = 10_000 if pol is None else pol.min_stake_micros
                strike_cap = 2 if pol is None else pol.org_collusion_quarantine_strikes

                slashed_amt = min(slot.bonded_stake_micros, _ceil_bps_amount(slot.bonded_stake_micros, slash_bps))
                slot.bonded_stake_micros -= slashed_amt
                slot.slashed_total_micros += slashed_amt

                did_revoke = False
                if revoke_identity or slot.bonded_stake_micros < min_req:
                    self._identity.revoke_agent(slot.raw_agent_id)
                    did_revoke = True

                org_strikes = self._slashed_agents_by_org.setdefault(claims.tenant_id, {}).setdefault(
                    slot.operator_org_id, set()
                )
                org_strikes.add(canon_agent)
                org_quarantined = False
                if len(org_strikes) >= strike_cap:
                    self._quarantined_orgs.setdefault(claims.tenant_id, set()).add(slot.operator_org_id)
                    org_quarantined = True
                    # Revoke all remaining sibling agents registered under the quarantined Sybil org!
                    for sib in self._agents.get(claims.tenant_id, {}).values():
                        if sib.operator_org_id == slot.operator_org_id:
                            self._identity.revoke_agent(sib.raw_agent_id)

                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="ANTI_SYBIL_AGENT_SLASHED",
                    details={
                        "agent_identity_revoked": did_revoke,
                        "canonical_agent_id": canon_agent,
                        "fault_reason": fault_reason,
                        "operator_org_id": slot.operator_org_id,
                        "operator_org_quarantined": org_quarantined,
                        "remaining_stake_micros": slot.bonded_stake_micros,
                        "slash_bps": slash_bps,
                        "slashed_amount_micros": slashed_amt,
                    },
                )
                rem_stake = slot.bonded_stake_micros
                org_id = slot.operator_org_id

            self._record_anomaly(claims.tenant_id, f"byzantine_agent_slashed:{canon_agent}:{fault_reason}")
            settle(self.OP_COST_MICROS)
            return ByzantineSlashOutcome(
                tenant_id=claims.tenant_id,
                slashed_agent_id=canon_agent,
                operator_org_id=org_id,
                slashed_amount_micros=slashed_amt,
                remaining_stake_micros=rem_stake,
                agent_identity_revoked=did_revoke,
                operator_org_quarantined=org_quarantined,
                audit_seq=entry.seq,
            )

    def rehabilitate_quarantined_operator_org(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        operator_org_id: str,
        sealed_break_glass_receipt: str,
        min_threshold_k: int = 2,
    ) -> int:
        """Lift an `operator_org_id` collusion quarantine via two-phase Shamir break-glass without reviving revoked agents."""
        _validate_tenant_id(expected_tenant_id)
        canon_org = _canonicalize_tag(operator_org_id, "operator_org_id")
        if not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
            raise AntiSybilError("sealed_break_glass_receipt must be a non-empty string.")
        if not _is_strict_int(min_threshold_k) or min_threshold_k < 2:
            raise ValueError("min_threshold_k must be a strict int >= 2.")
        if self._threshold is None:
            raise AntiSybilError("No ThresholdCustodyCeremonyBroker configured.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="stake:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                if canon_org not in self._quarantined_orgs.get(claims.tenant_id, set()):
                    raise AntiSybilError(f"Operator org '{canon_org}' is not quarantined.")
                next_ep = self._org_rehab_epoch.get(claims.tenant_id, {}).get(canon_org, 0) + 1
            _scan_sybil_buckets(
                ([claims.subject, operator_org_id],),
                registered_secrets=secrets_snap,
                context_label="operator org rehabilitation",
            )

            bg_payload = {
                "operator_org_id": canon_org,
                "rehabilitation_epoch": next_ep,
                "tenant_id": claims.tenant_id,
            }
            try:
                self._threshold.verify_break_glass_receipt(
                    sealed_break_glass_receipt=sealed_break_glass_receipt,
                    expected_tenant_id=claims.tenant_id,
                    expected_action_name=ANTI_SYBIL_ORG_REHABILITATION_ACTION,
                    expected_action_payload=bg_payload,
                    min_threshold_k=min_threshold_k,
                    consume_once=False,
                )
            except BreakGlassReceiptError as exc:
                raise QuarantinedOperatorOrgError(f"Invalid Shamir break-glass receipt: {exc}") from exc

            with self._lock:
                cur_ep = self._org_rehab_epoch.get(claims.tenant_id, {}).get(canon_org, 0)
                if canon_org not in self._quarantined_orgs.get(claims.tenant_id, set()) or (cur_ep + 1) != next_ep:
                    raise AntiSybilError("Concurrent org rehabilitation drift; retry sequentially.")
                try:
                    self._threshold.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=claims.tenant_id,
                        expected_action_name=ANTI_SYBIL_ORG_REHABILITATION_ACTION,
                        expected_action_payload=bg_payload,
                        min_threshold_k=min_threshold_k,
                        consume_once=True,
                    )
                except BreakGlassReceiptError as exc:
                    raise QuarantinedOperatorOrgError(f"Shamir break-glass replay blocked: {exc}") from exc

                self._quarantined_orgs[claims.tenant_id].discard(canon_org)
                self._slashed_agents_by_org.setdefault(claims.tenant_id, {})[canon_org] = set()
                self._org_rehab_epoch.setdefault(claims.tenant_id, {})[canon_org] = next_ep
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="ANTI_SYBIL_ORG_REHABILITATED",
                    details=bg_payload,
                )
            settle(self.OP_COST_MICROS)
            return next_ep

    def verify_anti_sybil_quorum_proof(
        self,
        *,
        sealed_anti_sybil_proof: str,
        expected_tenant_id: str,
        expected_ceremony_id: str | None = None,
        expected_artifact_sha256: str | None = None,
        require_signed_votes: bool = False,
        enforce_live_bond_and_revocation: bool = True,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `runtime:anti-sybil-quorum-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        if expected_ceremony_id is not None:
            _validate_id(expected_ceremony_id, "expected_ceremony_id")
        if expected_artifact_sha256 is not None:
            _validate_hex64(expected_artifact_sha256, "expected_artifact_sha256")
        if (
            not isinstance(require_signed_votes, bool)
            or not isinstance(enforce_live_bond_and_revocation, bool)
            or not isinstance(consume_once, bool)
        ):
            raise TypeError("require_signed_votes, enforce_live_bond_and_revocation, and consume_once must be bools.")
        if (
            not isinstance(sealed_anti_sybil_proof, str)
            or not sealed_anti_sybil_proof
            or len(sealed_anti_sybil_proof) > 32_768
        ):
            raise AntiSybilProofError("sealed_anti_sybil_proof must be a non-empty bounded string.")

        self._ensure_active_key()
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_anti_sybil_proof,
                expected_purpose=ANTI_SYBIL_PROOF_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 16)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, AntiSybilError, UnicodeDecodeError, ValueError) as exc:
            raise AntiSybilProofError(f"Invalid or forged anti-Sybil quorum proof: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("tenant_id") != expected_tenant_id:
            raise AntiSybilProofError("Anti-Sybil quorum proof tenant_id mismatch.")
        if expected_ceremony_id is not None and doc.get("ceremony_id") != expected_ceremony_id:
            raise AntiSybilProofError("Anti-Sybil quorum proof ceremony_id mismatch.")
        if expected_artifact_sha256 is not None and not hmac.compare_digest(
            str(doc.get("artifact_sha256", "")), expected_artifact_sha256
        ):
            raise AntiSybilProofError("Anti-Sybil quorum proof artifact_sha256 mismatch.")

        audit_seq = doc.get("audit_seq")
        audit_hash = doc.get("audit_entry_hash")
        proof_nonce = doc.get("proof_nonce")
        participants = doc.get("participant_agents")
        issued_at_ms = doc.get("issued_at_ms")
        sybil_epoch = doc.get("sybil_epoch")
        votes_signed = doc.get("votes_signed")
        if (
            not _is_strict_int(audit_seq)
            or int(audit_seq) <= 0
            or not _is_hex64(audit_hash)
            or not isinstance(proof_nonce, str)
            or len(proof_nonce) < 16
            or not isinstance(participants, list)
            or not participants
            or not all(isinstance(p, str) for p in participants)
            or not _is_strict_int(issued_at_ms)
            or int(issued_at_ms) <= 0
            or not _is_strict_int(sybil_epoch)
            or int(sybil_epoch) <= 0
            or not isinstance(votes_signed, bool)
        ):
            raise AntiSybilProofError("Anti-Sybil quorum proof missing required anchor fields.")
        if require_signed_votes and not votes_signed:
            raise AntiSybilProofError("Anti-Sybil quorum proof lacks cryptographic signed_votes attestation!")

        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise AntiSybilProofError(f"Audit ledger tamper detected during anti-Sybil proof check: {exc}") from exc
        idx = int(audit_seq) - 1
        if idx < 0 or idx >= len(entries):
            raise AntiSybilProofError("Anti-Sybil quorum proof audit_seq not present in ledger.")
        ledger_entry = entries[idx]
        if (
            ledger_entry.seq != int(audit_seq)
            or not hmac.compare_digest(ledger_entry.entry_hash, str(audit_hash))
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.actor != doc.get("actor_subject")
            or ledger_entry.action != "ANTI_SYBIL_QUORUM_VERIFIED"
        ):
            raise AntiSybilProofError("Anti-Sybil quorum proof does not match ledger entry header.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, AntiSybilError, ValueError) as exc:
            raise AntiSybilProofError(f"Invalid anchored ledger details on anti-Sybil proof: {exc}") from exc

        if (
            ledger_details.get("proof_nonce") != proof_nonce
            or ledger_details.get("ceremony_id") != doc.get("ceremony_id")
            or ledger_details.get("artifact_sha256") != doc.get("artifact_sha256")
            or ledger_details.get("participant_agents") != participants
            or ledger_details.get("issued_at_ms") != issued_at_ms
            or ledger_details.get("sybil_epoch") != sybil_epoch
            or ledger_details.get("votes_signed") != votes_signed
            or ledger_details.get("total_bonded_stake_micros") != doc.get("total_bonded_stake_micros")
            or ledger_details.get("distinct_operator_orgs") != doc.get("distinct_operator_orgs")
            or ledger_details.get("distinct_cloud_providers") != doc.get("distinct_cloud_providers")
            or ledger_details.get("distinct_model_families") != doc.get("distinct_model_families")
            or ledger_details.get("max_observed_concentration_bps") != doc.get("max_observed_concentration_bps")
        ):
            raise AntiSybilProofError("Anti-Sybil quorum proof details do not match anchored ledger payload.")

        seq_int = int(audit_seq)
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if enforce_live_bond_and_revocation:
                if int(issued_at_ms) > now_ms or (now_ms - int(issued_at_ms)) > self._max_proof_age_ms:
                    raise AntiSybilProofError("Anti-Sybil quorum proof has expired or carries future timestamp.")
                if int(sybil_epoch) < self._min_valid_sybil_epoch:
                    raise AntiSybilProofError("Anti-Sybil quorum proof invalidated by sybil_epoch rotation.")

                pol = self._tenant_policies.get(expected_tenant_id) or QuorumDiversityPolicy(
                    tenant_id=expected_tenant_id
                )
                if len(participants) < pol.min_participants:
                    raise AntiSybilProofError(
                        "Anti-Sybil quorum proof invalidated by live min_participants tightening."
                    )
                a_map = self._agents.get(expected_tenant_id, {})
                q_orgs = self._quarantined_orgs.get(expected_tenant_id, set())
                live_slots: list[_MutableBondedAgentSlot] = []
                seen_lineages: set[str] = set()
                for c_aid in participants:
                    slot = a_map.get(c_aid)
                    if (
                        slot is None
                        or slot.operator_org_id in q_orgs
                        or slot.bonded_stake_micros < pol.min_stake_micros
                        or self._identity.is_agent_revoked(slot.raw_agent_id)
                        or slot.lineage_root_hash in seen_lineages
                    ):
                        raise AntiSybilProofError(
                            f"Committee member '{c_aid}' was slashed, quarantined, or revoked after quorum proof issuance!"
                        )
                    seen_lineages.add(slot.lineage_root_hash)
                    live_slots.append(slot)

                total_count = len(live_slots)
                total_stake = sum(s.bonded_stake_micros for s in live_slots)
                if total_stake < pol.min_total_quorum_stake_micros:
                    raise AntiSybilProofError(
                        "Anti-Sybil quorum proof invalidated by live total quorum stake floor."
                    )
                org_counts: dict[str, int] = {}
                org_stakes: dict[str, int] = {}
                cloud_counts: dict[str, int] = {}
                cloud_stakes: dict[str, int] = {}
                model_counts: dict[str, int] = {}
                model_stakes: dict[str, int] = {}
                for s in live_slots:
                    org_counts[s.operator_org_id] = org_counts.get(s.operator_org_id, 0) + 1
                    org_stakes[s.operator_org_id] = org_stakes.get(s.operator_org_id, 0) + s.bonded_stake_micros
                    cloud_counts[s.cloud_provider_id] = cloud_counts.get(s.cloud_provider_id, 0) + 1
                    cloud_stakes[s.cloud_provider_id] = cloud_stakes.get(s.cloud_provider_id, 0) + s.bonded_stake_micros
                    model_counts[s.model_family_id] = model_counts.get(s.model_family_id, 0) + 1
                    model_stakes[s.model_family_id] = model_stakes.get(s.model_family_id, 0) + s.bonded_stake_micros

                if (
                    len(org_counts) < pol.min_distinct_operator_orgs
                    or len(cloud_counts) < pol.min_distinct_cloud_providers
                    or len(model_counts) < pol.min_distinct_model_families
                ):
                    raise AntiSybilProofError(
                        "Anti-Sybil quorum proof invalidated by live multi-domain diversity floor."
                    )
                for cnt_map, stk_map in (
                    (org_counts, org_stakes),
                    (cloud_counts, cloud_stakes),
                    (model_counts, model_stakes),
                ):
                    for dom_key, cnt in cnt_map.items():
                        if (cnt * BPS_DENOMINATOR) > (total_count * pol.max_domain_concentration_bps):
                            raise AntiSybilProofError(
                                "Anti-Sybil quorum proof invalidated by live headcount concentration cap."
                            )
                        if (stk_map[dom_key] * BPS_DENOMINATOR) > (total_stake * pol.max_domain_concentration_bps):
                            raise AntiSybilProofError(
                                "Anti-Sybil quorum proof invalidated by live stake-weight concentration cap."
                            )

            t_consumed = self._consumed_proof_seqs_by_tenant.setdefault(expected_tenant_id, {})
            t_watermark = self._evicted_proof_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            if seq_int <= t_watermark or seq_int in t_consumed:
                raise AntiSybilProofError("Replay blocked: anti-Sybil quorum proof already consumed.")
            if consume_once:
                if len(t_consumed) >= 8_192:
                    evicted_seq = min(t_consumed)
                    del t_consumed[evicted_seq]
                    if evicted_seq > t_watermark:
                        self._evicted_proof_seq_watermark_by_tenant[expected_tenant_id] = evicted_seq
                t_consumed[seq_int] = now_ms

        return MappingProxyType(dict(doc))


__all__ = [
    "ANTI_SYBIL_ORG_REHABILITATION_ACTION",
    "ANTI_SYBIL_POLICY_RELAX_ACTION",
    "ANTI_SYBIL_PROOF_PURPOSE",
    "AgentDiversityProfile",
    "AntiSybilError",
    "AntiSybilProofError",
    "ByzantineAntiSybilDiversityGuard",
    "ByzantineSlashOutcome",
    "InsufficientStakeBondError",
    "QuarantinedOperatorOrgError",
    "QuorumDiversityPolicy",
    "SybilCollusionBlockedError",
    "VerifiedDiverseQuorumOutcome",
]
