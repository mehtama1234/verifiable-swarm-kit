"""Phase 18 (North Star 9.0): Zero-Float Differential Privacy Accountant & k-Anonymity Guard.

Prevents individual record singling-out, N-vs-(N-1) & 1-for-1 swap cohort differencing
attacks, unbounded composition budget exhaustion, Sybil case-variant k-anonymity padding,
IEEE-754 floating-point mantissa side-channels (Mironov 2012), and raw-count/noise-delta
audit leakage:
1. 100% Zero-Float CKS2020 Rational Discrete-Laplace Mechanism (`sample_exact_discrete_laplace`):
   - Implements Canonne, Kamath & Steinke (2020) Algorithm 1 using exact integer rational
     Von Neumann `Bernoulli(exp(-p/q))` rejection sampling over `secrets.randbelow` — zero
     IEEE-754 floats in sensitivity, clamping, budget accounting, or noise generation.
2. Subject-Deduplicated `k`-Anonymity & Anti-Differencing Guard (`release_dp_aggregate`):
   - Canonicalizes `subject_id` (case-folded, blinded via per-instance HMAC-SHA256 so raw
     subject IDs never persist in memory or audit logs), caps per-subject contributions to
     `max_per_subject_contributions`, clamps each integer value into `[clamp_min_units, clamp_max_units]`,
     and enforces `distinct_subjects >= min_k_anonymity` (`>= 5`).
   - Blocks near-identical subset differencing (`0 < |H_new ^ H_prev| < min_differencing_symmetric_delta`,
     default `3`, defeating both `S \\ {victim}` removal and `(S \\ {victim}) U {decoy}` swap attacks).
   - Never logs or returns exact `distinct_subject_count`, `true_aggregate`, or `noise_sample`.
3. Two-Phase Shamir `(k, n)` Break-Glass Budget Epoch Reset & Single-Use Proof
   (`reset_dataset_budget_with_break_glass`, `verify_privacy_release_proof` —
   `telemetry:dp-privacy-release-v1`).
"""

from __future__ import annotations

import base64
from collections import OrderedDict, deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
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
from src.security.ai_firewall import FirewallBlockedError, _precheck_json_nesting_depth
from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError, KeyLifecycleError, KeyState
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.security.threshold_custody import BreakGlassReceiptError, ThresholdCustodyCeremonyBroker
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


PRIVACY_RELEASE_PROOF_PURPOSE = "telemetry:dp-privacy-release-v1"
PRIVACY_BUDGET_EPOCH_RESET_ACTION = "privacy_budget_epoch_reset"

EPSILON_UNIT_MICROS = 1_000_000
MIN_QUERY_EPSILON_MICROS = 1_000
MAX_TOTAL_EPSILON_MICROS = 20_000_000
MIN_K_ANONYMITY_FLOOR = 5
MAX_PER_SUBJECT_CAP = 64
MAX_RECORDS_PER_QUERY = 10_000
MAX_TRACKED_TENANTS = 256
MAX_DATASETS_PER_TENANT = 128
MAX_QUERY_HISTORY_PER_EPOCH = 256
MAX_CLAMP_ABS_UNITS = 1_000_000_000_000

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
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


class PrivacyAccountantError(PermissionError):
    """Base fail-closed exception for differential privacy & k-anonymity enforcement."""


class PrivacyBudgetExhaustedError(PrivacyAccountantError):
    """Raised when a query's epsilon_cost_micros exceeds remaining dataset privacy budget."""


class KAnonymityFloorViolationError(PrivacyAccountantError):
    """Raised when distinct canonical subjects fall below the dataset's min_k_anonymity floor."""


class CohortDifferencingAttackError(PrivacyAccountantError):
    """Raised when two queries differ by fewer than min_differencing_symmetric_delta subjects."""


class PrivacyReleaseProofError(PrivacyAccountantError):
    """Raised when a `telemetry:dp-privacy-release-v1` proof is forged, stale, or replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise PrivacyReleaseProofError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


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
            raise PrivacyAccountantError(f"{label} contains forbidden Unicode format/BiDi character.")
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


def _scan_privacy_buckets(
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
                raise PrivacyAccountantError(f"Unicode format/BiDi character blocked in {context_label}.")
            unq = _unquote_fixed_point(candidate_blob)
            if any(unicodedata.category(ch) == "Cf" for ch in unq):
                raise PrivacyAccountantError(f"URL-encoded Unicode format/BiDi character blocked in {context_label}.")
            nfkc = unicodedata.normalize("NFKC", unq)
            if (
                _detect_prompt_poisoning(candidate_blob) is not None
                or _detect_prompt_poisoning(unq) is not None
                or _detect_prompt_poisoning(nfkc) is not None
            ):
                raise PrivacyAccountantError(f"Prompt-injection worm blocked in {context_label}.")

            no_ws = _WS_RE.sub("", nfkc)
            low_no_ws = no_ws.lower()
            hex_collapsed = _NON_HEX_RE.sub("", low_no_ws)
            b64_collapsed = _NON_B64_RE.sub("", no_ws)

            for spat in _HIGH_CONF_SECRET_PATTERNS:
                if spat.search(nfkc):
                    raise PrivacyAccountantError(f"Credential pattern blocked in {context_label}.")
            for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                if sec in candidate_blob or sec in unq or sec in nfkc or sec in no_ws:
                    raise PrivacyAccountantError(f"Registered runtime secret blocked in {context_label}.")
                sec_hex = sec_b.hex()
                if len(sec_hex) >= 10 and (
                    sec_hex in low_no_ws
                    or sec_hex[1:-1] in low_no_ws
                    or sec_hex in hex_collapsed
                    or sec_hex[1:-1] in hex_collapsed
                ):
                    raise PrivacyAccountantError(f"Hex-encoded runtime secret blocked in {context_label}.")
                for bm in _b64_invariants(sec_b):
                    if bm in no_ws or bm in b64_collapsed:
                        raise PrivacyAccountantError(f"Base64-encoded runtime secret blocked in {context_label}.")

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
                            raise PrivacyAccountantError(f"Decoded Base64 runtime secret blocked in {context_label}.")
                    dec_text = dec.decode("utf-8", errors="ignore")
                    if dec_text:
                        for spat in _HIGH_CONF_SECRET_PATTERNS:
                            if spat.search(dec_text):
                                raise PrivacyAccountantError(
                                    f"Decoded Base64 credential pattern blocked in {context_label}."
                                )
                        if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                            raise PrivacyAccountantError(f"Decoded Base64 prompt worm blocked in {context_label}.")


def _bernoulli_exp_neg_unit_rational(num: int, den: int) -> int:
    """Exact zero-float Von Neumann sampler for `Bernoulli(exp(-num / den))` with `0 <= num <= den`."""
    if num == 0:
        return 1
    k = 1
    while secrets.randbelow(k * den) < num:
        k += 1
    return 1 if (k & 1) == 1 else 0


def sample_exact_discrete_laplace(*, scale_num: int, scale_den: int) -> int:
    """Exact zero-float Canonne-Kamath-Steinke (2020) `DiscreteLaplace(t = scale_num / scale_den)`.

    Draws `Z in Z` with `P(Z = z) = ((exp(1/t) - 1) / (exp(1/t) + 1)) * exp(-|z| / t)` using
    strictly integer arithmetic and cryptographic `secrets.randbelow` (zero IEEE-754 floats).
    """
    if not _is_strict_int(scale_num) or not _is_strict_int(scale_den) or scale_num <= 0 or scale_den <= 0:
        raise ValueError("scale_num and scale_den must be positive strict integers.")
    g = math.gcd(scale_num, scale_den)
    t_num = scale_num // g
    t_den = scale_den // g

    while True:
        while True:
            u = secrets.randbelow(t_num)
            if _bernoulli_exp_neg_unit_rational(u, t_num) == 1:
                break
        v = 0
        while _bernoulli_exp_neg_unit_rational(1, 1) == 1:
            v += 1
        y = u + t_num * v
        x = y // t_den
        b = secrets.randbelow(2)
        if b == 1 and x == 0:
            continue
        return x if b == 0 else -x


class DpAggregationKind(Enum):
    DISTINCT_SUBJECT_COUNT = "DISTINCT_SUBJECT_COUNT"
    RECORD_COUNT = "RECORD_COUNT"
    CLAMPED_SUM = "CLAMPED_SUM"


@dataclass(frozen=True)
class SubjectContributionRecord:
    """Single integer telemetry/analytics contribution bound to an individual `subject_id`."""

    subject_id: str
    value_units: int = 1

    def __post_init__(self) -> None:
        _validate_id(self.subject_id, "subject_id")
        if not _is_strict_int(self.value_units):
            raise TypeError("value_units must be a strict integer (floats and bools forbidden).")
        if abs(self.value_units) > MAX_CLAMP_ABS_UNITS:
            raise ValueError(f"|value_units| cannot exceed {MAX_CLAMP_ABS_UNITS}.")


@dataclass(frozen=True)
class PrivacyDatasetPolicy:
    """Immutable zero-float differential-privacy & k-anonymity governance contract for a dataset."""

    dataset_id: str
    tenant_id: str
    total_epsilon_budget_micros: int
    min_k_anonymity: int = 5
    max_per_subject_contributions: int = 1
    clamp_min_units: int = 0
    clamp_max_units: int = 1_000
    min_differencing_symmetric_delta: int = 3

    def __post_init__(self) -> None:
        _validate_id(self.dataset_id, "dataset_id")
        _validate_tenant_id(self.tenant_id, "tenant_id")
        if not _is_strict_int(self.total_epsilon_budget_micros) or not (
            MIN_QUERY_EPSILON_MICROS <= self.total_epsilon_budget_micros <= MAX_TOTAL_EPSILON_MICROS
        ):
            raise ValueError(
                f"total_epsilon_budget_micros must be a strict integer in "
                f"{MIN_QUERY_EPSILON_MICROS}..{MAX_TOTAL_EPSILON_MICROS}."
            )
        if not _is_strict_int(self.min_k_anonymity) or self.min_k_anonymity < MIN_K_ANONYMITY_FLOOR:
            raise ValueError(f"min_k_anonymity must be a strict integer >= {MIN_K_ANONYMITY_FLOOR}.")
        if not _is_strict_int(self.max_per_subject_contributions) or not (
            1 <= self.max_per_subject_contributions <= MAX_PER_SUBJECT_CAP
        ):
            raise ValueError(f"max_per_subject_contributions must be in 1..{MAX_PER_SUBJECT_CAP}.")
        if not _is_strict_int(self.clamp_min_units) or not _is_strict_int(self.clamp_max_units):
            raise ValueError("clamp_min_units and clamp_max_units must be strict integers.")
        if self.clamp_min_units > self.clamp_max_units:
            raise ValueError("clamp_min_units cannot exceed clamp_max_units.")
        if abs(self.clamp_min_units) > MAX_CLAMP_ABS_UNITS or abs(self.clamp_max_units) > MAX_CLAMP_ABS_UNITS:
            raise ValueError(f"Clamp bounds cannot exceed +/-{MAX_CLAMP_ABS_UNITS}.")
        if not _is_strict_int(self.min_differencing_symmetric_delta) or not (
            2 <= self.min_differencing_symmetric_delta <= MAX_RECORDS_PER_QUERY
        ):
            raise ValueError(
                f"min_differencing_symmetric_delta must be a strict integer in 2..{MAX_RECORDS_PER_QUERY}."
            )

    def l1_sensitivity_units(self, kind: DpAggregationKind) -> int:
        if kind == DpAggregationKind.DISTINCT_SUBJECT_COUNT:
            return 1
        if kind == DpAggregationKind.RECORD_COUNT:
            return self.max_per_subject_contributions
        if kind == DpAggregationKind.CLAMPED_SUM:
            max_mag = max(
                abs(self.clamp_min_units),
                abs(self.clamp_max_units),
                self.clamp_max_units - self.clamp_min_units,
            )
            return max(1, self.max_per_subject_contributions * max_mag)
        raise ValueError(f"Unsupported DpAggregationKind: {kind!r}")


@dataclass(frozen=True)
class DpAggregateRelease:
    """Zero-float differentially private aggregate output (never exposes true sum, raw k, or noise delta)."""

    tenant_id: str
    dataset_id: str
    query_id: str
    aggregation_kind: DpAggregationKind
    privacy_epoch: int
    noisy_aggregate: int
    sensitivity_units: int
    charged_epsilon_micros: int
    remaining_epsilon_micros: int
    min_k_anonymity_enforced: int
    k_anonymity_satisfied: bool
    audit_seq: int
    sealed_privacy_proof: str


class _MutableDatasetState:
    def __init__(self, policy: PrivacyDatasetPolicy) -> None:
        self.policy = policy
        self.privacy_epoch: int = 1
        self.used_epsilon_micros: int = 0
        self.epoch_query_count: int = 0
        self.seen_query_ids: OrderedDict[str, int] = OrderedDict()
        self.epoch_cohort_history: list[frozenset[bytes]] = []
        self.cross_epoch_cohorts: deque[frozenset[bytes]] = deque(maxlen=64)


class ZeroFloatPrivacyBudgetAccountant:
    """Enforces zero-float CKS2020 Discrete-Laplace DP, k-anonymity floors, and anti-differencing."""

    OP_COST_MICROS = 35

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        subject_blinding_secret: bytes | None = None,
        clock: Callable[[], int | float] | None = None,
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
        if threshold_custody is not None and not isinstance(threshold_custody, ThresholdCustodyCeremonyBroker):
            raise TypeError("threshold_custody must be a ThresholdCustodyCeremonyBroker or None.")
        if subject_blinding_secret is not None and (
            not isinstance(subject_blinding_secret, bytes) or len(subject_blinding_secret) < 32
        ):
            raise ValueError("subject_blinding_secret must be >= 32 bytes when specified.")
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold = threshold_custody
        self._blinding_key = secrets.token_bytes(32) if subject_blinding_secret is None else bytes(subject_blinding_secret)
        self._clock = clock

        self._lock = threading.Lock()
        self._last_now_ms: int = 0
        self._registered_secrets: list[str] = []
        self._datasets: OrderedDict[str, OrderedDict[str, _MutableDatasetState]] = OrderedDict()
        self._consumed_proof_seqs: OrderedDict[int, int] = OrderedDict()
        self._evicted_proof_seq_watermark: int = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        if not isinstance(secret_value, str) or len(secret_value) < 6:
            raise ValueError("secret_value must be a string with at least 6 characters.")
        with self._lock:
            if secret_value not in self._registered_secrets:
                self._registered_secrets.append(secret_value)

    def _monotonic_now_ms_locked(self) -> int:
        if self._clock is None:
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
            raise KeyLifecycleError("ZeroFloatPrivacyBudgetAccountant requires an ACTIVE key in CryptoAgileKeyRing.")

    def _blind_subject_id(self, *, tenant_id: str, dataset_id: str, subject_id: str) -> bytes:
        canonical = subject_id.lower()
        msg = f"dp-subj-v1|{tenant_id}|{dataset_id}|{len(canonical)}:{canonical}".encode("utf-8")
        return hmac.new(self._blinding_key, msg, hashlib.sha256).digest()

    def register_governed_dataset(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        dataset_policy: PrivacyDatasetPolicy,
    ) -> PrivacyDatasetPolicy:
        """Register an immutable dataset privacy budget & k-anonymity policy (cannot overwrite to reset budget!)."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(dataset_policy, PrivacyDatasetPolicy):
            raise TypeError("dataset_policy must be a PrivacyDatasetPolicy.")
        if dataset_policy.tenant_id != expected_tenant_id:
            raise PrivacyAccountantError("dataset_policy.tenant_id must match expected_tenant_id.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="privacy:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_privacy_buckets(
                ([claims.subject, dataset_policy.dataset_id],),
                registered_secrets=secrets_snap,
                context_label="privacy dataset_id",
            )

            with self._lock:
                t_map = self._datasets.get(claims.tenant_id)
                if t_map is None:
                    if len(self._datasets) >= MAX_TRACKED_TENANTS:
                        raise PrivacyAccountantError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                    t_map = OrderedDict()
                    self._datasets[claims.tenant_id] = t_map
                if dataset_policy.dataset_id in t_map:
                    raise PrivacyAccountantError(
                        f"Dataset '{dataset_policy.dataset_id}' is already registered; re-registration to reset "
                        f"privacy budget is forbidden without Shamir break-glass quorum!"
                    )
                if len(t_map) >= MAX_DATASETS_PER_TENANT:
                    raise PrivacyAccountantError(f"Per-tenant dataset limit ({MAX_DATASETS_PER_TENANT}) reached.")

                t_map[dataset_policy.dataset_id] = _MutableDatasetState(dataset_policy)
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="PRIVACY_DATASET_REGISTERED",
                    details={
                        "clamp_max_units": dataset_policy.clamp_max_units,
                        "clamp_min_units": dataset_policy.clamp_min_units,
                        "dataset_id": dataset_policy.dataset_id,
                        "max_per_subject_contributions": dataset_policy.max_per_subject_contributions,
                        "min_differencing_symmetric_delta": dataset_policy.min_differencing_symmetric_delta,
                        "min_k_anonymity": dataset_policy.min_k_anonymity,
                        "privacy_epoch": 1,
                        "total_epsilon_budget_micros": dataset_policy.total_epsilon_budget_micros,
                    },
                )
            settle(self.OP_COST_MICROS)
            return dataset_policy

    def remaining_budget_micros(self, *, tenant_id: str, dataset_id: str) -> int:
        _validate_tenant_id(tenant_id, "tenant_id")
        _validate_id(dataset_id, "dataset_id")
        with self._lock:
            t_map = self._datasets.get(tenant_id)
            st = None if t_map is None else t_map.get(dataset_id)
            if st is None:
                raise PrivacyAccountantError(f"Unknown dataset '{dataset_id}' for tenant '{tenant_id}'.")
            return st.policy.total_epsilon_budget_micros - st.used_epsilon_micros

    def release_dp_aggregate(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        dataset_id: str,
        query_id: str,
        aggregation_kind: DpAggregationKind,
        records: Sequence[SubjectContributionRecord],
        epsilon_cost_micros: int,
    ) -> DpAggregateRelease:
        """Validate k-anonymity, anti-differencing & budget, then release CKS2020 Discrete-Laplace aggregate."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(dataset_id, "dataset_id")
        _validate_id(query_id, "query_id")
        if not isinstance(aggregation_kind, DpAggregationKind):
            raise TypeError("aggregation_kind must be a DpAggregationKind.")
        if not isinstance(records, Sequence) or isinstance(records, (str, bytes)):
            raise TypeError("records must be a sequence of SubjectContributionRecord.")
        if len(records) > MAX_RECORDS_PER_QUERY:
            raise ValueError(f"records cannot exceed {MAX_RECORDS_PER_QUERY} items per query.")
        if not _is_strict_int(epsilon_cost_micros) or epsilon_cost_micros < MIN_QUERY_EPSILON_MICROS:
            raise ValueError(
                f"epsilon_cost_micros must be a strict integer >= {MIN_QUERY_EPSILON_MICROS}."
            )

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="privacy:query",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)

            subj_strings: list[str] = [claims.subject, dataset_id, query_id]
            for r in records:
                if not isinstance(r, SubjectContributionRecord):
                    raise TypeError("Every record must be a SubjectContributionRecord.")
                subj_strings.append(r.subject_id)
            _scan_privacy_buckets(
                (subj_strings,),
                registered_secrets=secrets_snap,
                context_label="privacy query records",
            )

            anomaly_reason: str | None = None
            anomaly_exc: PrivacyAccountantError | None = None

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                t_map = self._datasets.get(claims.tenant_id)
                st = None if t_map is None else t_map.get(dataset_id)
                if st is None:
                    raise PrivacyAccountantError(f"Dataset '{dataset_id}' is not registered for tenant '{claims.tenant_id}'.")
                if query_id in st.seen_query_ids:
                    raise PrivacyAccountantError(f"Duplicate query_id '{query_id}' rejected on dataset '{dataset_id}'.")
                if st.epoch_query_count >= MAX_QUERY_HISTORY_PER_EPOCH:
                    raise PrivacyBudgetExhaustedError(
                        f"Epoch query history cap ({MAX_QUERY_HISTORY_PER_EPOCH}) reached; Shamir epoch reset required."
                    )

                pol = st.policy
                # 1. Canonicalize & blind subjects, clamp values, and select per-subject contributions order-independently!
                per_subject_values: dict[bytes, list[int]] = {}
                for r in records:
                    b_subj = self._blind_subject_id(
                        tenant_id=claims.tenant_id,
                        dataset_id=dataset_id,
                        subject_id=r.subject_id,
                    )
                    clamped_v = min(max(r.value_units, pol.clamp_min_units), pol.clamp_max_units)
                    per_subject_values.setdefault(b_subj, []).append(clamped_v)

                capped_record_count = 0
                clamped_sum = 0
                for b_subj in sorted(per_subject_values.keys()):
                    selected_vals = sorted(per_subject_values[b_subj])[: pol.max_per_subject_contributions]
                    capped_record_count += len(selected_vals)
                    clamped_sum += sum(selected_vals)

                cohort_set = frozenset(per_subject_values.keys())
                distinct_k = len(cohort_set)

                # 2. Enforce k-anonymity floor BEFORE touching budget or sampling noise!
                if distinct_k < pol.min_k_anonymity:
                    anomaly_reason = f"KAnonymityViolation:{dataset_id}"
                    anomaly_exc = KAnonymityFloorViolationError(
                        f"Query '{query_id}' on dataset '{dataset_id}' failed k-anonymity floor "
                        f"(min_k_anonymity={pol.min_k_anonymity})."
                    )
                else:
                    # 3. Enforce Intra-Epoch & Cross-Epoch Anti-Differencing Guard!
                    #    Any overlapping non-identical cohort MUST also satisfy symmetric difference >= min_k_anonymity
                    #    so zero-value decoy padding (`C` vs `C U {target, decoy1(0), decoy2(0)}`) and cross-epoch
                    #    `S` vs `S \ {victim}` differencing cannot isolate < k individuals!
                    for prev_cohort in itertools.chain(st.epoch_cohort_history, st.cross_epoch_cohorts):
                        sym_diff = len(cohort_set ^ prev_cohort)
                        if sym_diff == 0:
                            continue
                        overlap_count = len(cohort_set & prev_cohort)
                        effective_min_delta = (
                            max(pol.min_differencing_symmetric_delta, pol.min_k_anonymity)
                            if overlap_count > 0
                            else pol.min_differencing_symmetric_delta
                        )
                        if sym_diff < effective_min_delta:
                            anomaly_reason = f"CohortDifferencingAttack:{dataset_id}:delta={sym_diff}"
                            anomaly_exc = CohortDifferencingAttackError(
                                f"Differencing attack blocked on '{dataset_id}': symmetric subject delta ({sym_diff}) "
                                f"is below required floor ({effective_min_delta})!"
                            )
                            break

                if anomaly_exc is None:
                    # 4. Enforce atomic zero-float cumulative epsilon budget!
                    if (st.used_epsilon_micros + epsilon_cost_micros) > pol.total_epsilon_budget_micros:
                        rem_before = pol.total_epsilon_budget_micros - st.used_epsilon_micros
                        raise PrivacyBudgetExhaustedError(
                            f"Privacy budget exhausted for '{dataset_id}': requested {epsilon_cost_micros} "
                            f"micro-epsilon, only {rem_before} remaining."
                        )

                    sensitivity = pol.l1_sensitivity_units(aggregation_kind)
                    if aggregation_kind == DpAggregationKind.DISTINCT_SUBJECT_COUNT:
                        true_agg = distinct_k
                    elif aggregation_kind == DpAggregationKind.RECORD_COUNT:
                        true_agg = capped_record_count
                    else:
                        true_agg = clamped_sum

                    # Scale t = (sensitivity * 1_000_000) / epsilon_cost_micros (100% zero-float!)
                    noise_z = sample_exact_discrete_laplace(
                        scale_num=sensitivity * EPSILON_UNIT_MICROS,
                        scale_den=epsilon_cost_micros,
                    )
                    noisy_agg = true_agg + noise_z
                    if aggregation_kind in (
                        DpAggregationKind.DISTINCT_SUBJECT_COUNT,
                        DpAggregationKind.RECORD_COUNT,
                    ):
                        # Post-processing immunity of DP: clamping noisy count >= 0 preserves exact epsilon-DP!
                        noisy_agg = max(0, noisy_agg)

                    st.used_epsilon_micros += epsilon_cost_micros
                    st.epoch_query_count += 1
                    rem_after = pol.total_epsilon_budget_micros - st.used_epsilon_micros
                    if len(st.seen_query_ids) >= 4_096:
                        st.seen_query_ids.popitem(last=False)
                    st.seen_query_ids[query_id] = now_ms
                    st.epoch_cohort_history.append(cohort_set)
                    st.cross_epoch_cohorts.append(cohort_set)
                    cur_epoch = st.privacy_epoch

                    proof_nonce = secrets.token_hex(16)
                    # NEVER log true_agg, distinct_k, or noise_z in audit details or proof payload!
                    entry = self._audit.append(
                        tenant_id=claims.tenant_id,
                        actor=claims.subject,
                        action="PRIVACY_DP_AGGREGATE_RELEASED",
                        details={
                            "aggregation_kind": aggregation_kind.value,
                            "charged_epsilon_micros": epsilon_cost_micros,
                            "dataset_id": dataset_id,
                            "k_anonymity_satisfied": True,
                            "min_k_anonymity_enforced": pol.min_k_anonymity,
                            "noisy_aggregate": noisy_agg,
                            "privacy_epoch": cur_epoch,
                            "proof_nonce": proof_nonce,
                            "query_id": query_id,
                            "remaining_epsilon_micros": rem_after,
                            "sensitivity_units": sensitivity,
                        },
                    )
                    proof_doc = {
                        "actor_subject": claims.subject,
                        "aggregation_kind": aggregation_kind.value,
                        "audit_entry_hash": entry.entry_hash,
                        "audit_seq": entry.seq,
                        "charged_epsilon_micros": epsilon_cost_micros,
                        "dataset_id": dataset_id,
                        "issued_at_ms": now_ms,
                        "k_anonymity_satisfied": True,
                        "min_k_anonymity_enforced": pol.min_k_anonymity,
                        "noisy_aggregate": noisy_agg,
                        "privacy_epoch": cur_epoch,
                        "proof_nonce": proof_nonce,
                        "query_id": query_id,
                        "remaining_epsilon_micros": rem_after,
                        "sensitivity_units": sensitivity,
                        "tenant_id": claims.tenant_id,
                    }
                    sealed_proof = self._keyring.seal(
                        purpose=PRIVACY_RELEASE_PROOF_PURPOSE,
                        payload=json.dumps(
                            proof_doc,
                            separators=(",", ":"),
                            sort_keys=True,
                            allow_nan=False,
                        ).encode("utf-8"),
                    )
                    settle(self.OP_COST_MICROS)
                    return DpAggregateRelease(
                        tenant_id=claims.tenant_id,
                        dataset_id=dataset_id,
                        query_id=query_id,
                        aggregation_kind=aggregation_kind,
                        privacy_epoch=cur_epoch,
                        noisy_aggregate=noisy_agg,
                        sensitivity_units=sensitivity,
                        charged_epsilon_micros=epsilon_cost_micros,
                        remaining_epsilon_micros=rem_after,
                        min_k_anonymity_enforced=pol.min_k_anonymity,
                        k_anonymity_satisfied=True,
                        audit_seq=entry.seq,
                        sealed_privacy_proof=sealed_proof,
                    )

            assert anomaly_reason is not None and anomaly_exc is not None
            self._containment.record_tenant_anomaly(claims.tenant_id, anomaly_reason)
            raise anomaly_exc

    def reset_dataset_budget_with_break_glass(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        dataset_id: str,
        sealed_break_glass_receipt: str,
        min_threshold_k: int = 2,
    ) -> int:
        """Advance `privacy_epoch` and replenish dataset budget ONLY under `(k, n)` Shamir quorum."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(dataset_id, "dataset_id")
        if not _is_strict_int(min_threshold_k) or min_threshold_k < 2:
            raise ValueError("min_threshold_k must be a strict integer >= 2.")
        if not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
            raise PrivacyAccountantError("sealed_break_glass_receipt is required for privacy budget reset.")
        if self._threshold is None:
            raise PrivacyAccountantError("No ThresholdCustodyCeremonyBroker configured for break-glass budget reset.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="privacy:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_privacy_buckets(
                ([claims.subject, dataset_id],),
                registered_secrets=secrets_snap,
                context_label="privacy epoch reset",
            )

            with self._lock:
                t_map = self._datasets.get(claims.tenant_id)
                st = None if t_map is None else t_map.get(dataset_id)
                if st is None:
                    raise PrivacyAccountantError(f"Dataset '{dataset_id}' not found for tenant '{claims.tenant_id}'.")
                snap_epoch = st.privacy_epoch
                target_epoch = snap_epoch + 1
                total_budget = st.policy.total_epsilon_budget_micros

            expected_bg_payload: dict[str, object] = {
                "dataset_id": dataset_id,
                "new_privacy_epoch": target_epoch,
                "previous_privacy_epoch": snap_epoch,
                "replenished_epsilon_micros": total_budget,
                "tenant_id": claims.tenant_id,
            }
            # Phase 1: Non-destructive pre-check (`consume_once=False`) outside `self._lock`
            try:
                self._threshold.verify_break_glass_receipt(
                    sealed_break_glass_receipt=sealed_break_glass_receipt,
                    expected_tenant_id=claims.tenant_id,
                    expected_action_name=PRIVACY_BUDGET_EPOCH_RESET_ACTION,
                    expected_action_payload=expected_bg_payload,
                    min_threshold_k=min_threshold_k,
                    consume_once=False,
                )
            except BreakGlassReceiptError as exc:
                raise PrivacyAccountantError(f"Invalid Shamir break-glass privacy reset receipt: {exc}") from exc

            with self._lock:
                t_map2 = self._datasets.get(claims.tenant_id)
                st2 = None if t_map2 is None else t_map2.get(dataset_id)
                if st2 is None or st2.privacy_epoch != snap_epoch:
                    raise PrivacyAccountantError("Concurrent privacy epoch transition conflict; retry sequentially.")
                # Phase 2: Atomic single-use receipt consumption ONLY once state transition is guaranteed!
                try:
                    self._threshold.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=claims.tenant_id,
                        expected_action_name=PRIVACY_BUDGET_EPOCH_RESET_ACTION,
                        expected_action_payload=expected_bg_payload,
                        min_threshold_k=min_threshold_k,
                        consume_once=True,
                    )
                except BreakGlassReceiptError as exc:
                    raise PrivacyAccountantError(f"Shamir break-glass privacy reset receipt replay/invalid: {exc}") from exc

                st2.privacy_epoch = target_epoch
                st2.used_epsilon_micros = 0
                st2.epoch_query_count = 0
                st2.epoch_cohort_history.clear()
                # Retain st2.cross_epoch_cohorts sliding window across epoch boundary to block S vs S\{victim}!
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="PRIVACY_BUDGET_EPOCH_RESET_BREAK_GLASS",
                    details={
                        "dataset_id": dataset_id,
                        "new_privacy_epoch": target_epoch,
                        "previous_privacy_epoch": snap_epoch,
                        "replenished_epsilon_micros": total_budget,
                    },
                )
            settle(self.OP_COST_MICROS)
            return target_epoch

    def verify_privacy_release_proof(
        self,
        *,
        sealed_privacy_proof: str,
        expected_tenant_id: str,
        expected_dataset_id: str,
        expected_query_id: str,
        expected_aggregation_kind: DpAggregationKind,
        expected_noisy_aggregate: int,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `telemetry:dp-privacy-release-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(expected_dataset_id, "expected_dataset_id")
        _validate_id(expected_query_id, "expected_query_id")
        if not isinstance(expected_aggregation_kind, DpAggregationKind):
            raise TypeError("expected_aggregation_kind must be a DpAggregationKind.")
        if not _is_strict_int(expected_noisy_aggregate):
            raise TypeError("expected_noisy_aggregate must be a strict integer.")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if not isinstance(sealed_privacy_proof, str) or not sealed_privacy_proof or len(sealed_privacy_proof) > 16_384:
            raise PrivacyReleaseProofError("sealed_privacy_proof must be a non-empty bounded string.")

        self._ensure_active_key()
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_privacy_proof,
                expected_purpose=PRIVACY_RELEASE_PROOF_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 32)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, ValueError, UnicodeDecodeError) as exc:
            raise PrivacyReleaseProofError(f"Invalid or forged privacy release proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise PrivacyReleaseProofError("Privacy release proof payload must be a JSON object.")

        if (
            doc.get("tenant_id") != expected_tenant_id
            or doc.get("dataset_id") != expected_dataset_id
            or doc.get("query_id") != expected_query_id
            or doc.get("aggregation_kind") != expected_aggregation_kind.value
            or not _is_strict_int(doc.get("noisy_aggregate"))
            or int(doc["noisy_aggregate"]) != expected_noisy_aggregate
            or not _is_strict_int(doc.get("privacy_epoch"))
            or not _is_strict_int(doc.get("charged_epsilon_micros"))
            or not _is_strict_int(doc.get("remaining_epsilon_micros"))
            or not _is_strict_int(doc.get("sensitivity_units"))
            or not _is_strict_int(doc.get("min_k_anonymity_enforced"))
            or doc.get("k_anonymity_satisfied") is not True
        ):
            raise PrivacyReleaseProofError("Privacy release proof claim mismatch.")

        audit_seq = doc.get("audit_seq")
        audit_hash = doc.get("audit_entry_hash")
        proof_nonce = doc.get("proof_nonce")
        if not _is_strict_int(audit_seq) or int(audit_seq) <= 0 or not _is_hex64(audit_hash):
            raise PrivacyReleaseProofError("Privacy release proof missing valid audit anchor.")
        if not isinstance(proof_nonce, str) or len(proof_nonce) < 16:
            raise PrivacyReleaseProofError("Privacy release proof missing valid proof_nonce.")

        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise PrivacyReleaseProofError(f"Audit ledger tamper detected during privacy proof check: {exc}") from exc
        idx = int(audit_seq) - 1
        if idx < 0 or idx >= len(entries):
            raise PrivacyReleaseProofError("Privacy release proof audit_seq not present in ledger.")
        ledger_entry = entries[idx]
        if (
            ledger_entry.seq != int(audit_seq)
            or not hmac.compare_digest(ledger_entry.entry_hash, str(audit_hash))
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.actor != doc.get("actor_subject")
            or ledger_entry.action != "PRIVACY_DP_AGGREGATE_RELEASED"
        ):
            raise PrivacyReleaseProofError("Privacy release proof does not match ledger entry header.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 32)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ValueError) as exc:
            raise PrivacyReleaseProofError(f"Invalid anchored ledger details on privacy proof: {exc}") from exc

        if (
            ledger_details.get("proof_nonce") != proof_nonce
            or ledger_details.get("query_id") != expected_query_id
            or ledger_details.get("dataset_id") != expected_dataset_id
            or ledger_details.get("aggregation_kind") != expected_aggregation_kind.value
            or ledger_details.get("privacy_epoch") != doc.get("privacy_epoch")
            or ledger_details.get("noisy_aggregate") != expected_noisy_aggregate
            or ledger_details.get("charged_epsilon_micros") != doc.get("charged_epsilon_micros")
            or ledger_details.get("remaining_epsilon_micros") != doc.get("remaining_epsilon_micros")
            or ledger_details.get("sensitivity_units") != doc.get("sensitivity_units")
            or ledger_details.get("min_k_anonymity_enforced") != doc.get("min_k_anonymity_enforced")
            or ledger_details.get("k_anonymity_satisfied") is not True
        ):
            raise PrivacyReleaseProofError("Privacy release proof details do not match anchored ledger payload.")

        seq_int = int(audit_seq)
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if seq_int <= self._evicted_proof_seq_watermark or seq_int in self._consumed_proof_seqs:
                raise PrivacyReleaseProofError("Replay blocked: privacy release proof already consumed.")
            if consume_once:
                if len(self._consumed_proof_seqs) >= 8_192:
                    evicted_seq, _ = self._consumed_proof_seqs.popitem(last=False)
                    if evicted_seq > self._evicted_proof_seq_watermark:
                        self._evicted_proof_seq_watermark = evicted_seq
                self._consumed_proof_seqs[seq_int] = now_ms

        return MappingProxyType(dict(doc))
