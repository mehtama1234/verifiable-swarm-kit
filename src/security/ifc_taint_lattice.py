"""Lattice-Based Dynamic Information-Flow Control (IFC) & Bell-LaPadula/Biba Dual Taint Guard.

Mathematically defeats the "Lethal Trifecta" (Untrusted External Input + Private
Compartmented Data + External Egress / Privileged Mutation) via a Denning (1976)
dual product lattice `L = <(ConfidentialityLevel, CompartmentSet), IntegrityLevel>`:
1. Exact Dual-Lattice Join Algebra (`IfcSecurityLabel.join`):
   - Confidentiality escalates monotonically: `C_out = max(C_1, ..., C_k)` and
     `S_out = S_1 U ... U S_k` (subset lattice over up to 16 named compartments
     such as `FIN`, `PII`, `PHI`, `SEC`).
   - Integrity degrades conservatively to the weakest ancestor:
     `I_out = min(I_1, ..., I_k)`.
   - Thus combining an `UNTRUSTED` external scrape (`C=PUBLIC, I=UNTRUSTED`) with
     `RESTRICTED` `{"FIN"}` vault records (`C=RESTRICTED, S={"FIN"}, I=KERNEL_ATTESTED`)
     yields `(C=RESTRICTED, S={"FIN"}, I=UNTRUSTED)` — simultaneously blocked from
     external egress (Bell-LaPadula No-Write-Down) AND blocked from driving
     privileged mutations (Biba No-Write-Up)!
2. Cryptographically Bound Lineage & Break-Glass Declassification / Endorsement:
   - Tracks tenant-isolated labeled artifacts (`TrackedIfcArtifact`) bound to
     canonical payload SHA-256 digests, parent lineage IDs, and hard read-time TTLs.
   - Agents can NEVER unilaterally lower confidentiality, drop compartments, or
     raise integrity: `declassify_or_endorse_artifact(...)` enforces non-trivial
     relabeling (`not src.can_flow_to(target)`), forbids raw/encoded runtime secrets
     unconditionally in `sanitized_payload`, pre-validates storage/quotas *before*
     consuming single-use `(k, n)` Shamir `BreakGlassAuthorizationReceipt`s, and
     binds `(artifact_id, from_label, to_label, payload_sha256)`.
3. Sink Flow Clearance, Post-Ingest Secret Re-Scan & Single-Use Ledger-Anchored Proofs:
   - `authorize_sink_flow(...)` meters `WalletShield` micro-credits, enforces read-time
     TTL expiry, re-scans payloads against newly registered runtime secrets unless the
     `RESTRICTED` sink explicitly sets `allow_raw_runtime_secrets=True`, enforces
     `IfcSinkClearancePolicy` (`max_confidentiality`, `allowed_compartments`,
     `min_integrity`), and seals single-use `ifc:flow-clearance-v1` proofs verified
     against live `TamperEvidentAuditLog` `details_json`.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import IntEnum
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
from src.security.threshold_custody import BreakGlassReceiptError, ThresholdCustodyCeremonyBroker
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


IFC_FLOW_CLEARANCE_PURPOSE = "ifc:flow-clearance-v1"
IFC_DECLASSIFY_BREAK_GLASS_ACTION = "IFC_LATTICE_DECLASSIFY_OR_ENDORSE"

MAX_PAYLOAD_STRING_CHARS = 8_192
MAX_MAPPING_KEYS = 256
MAX_PAYLOAD_NODES = 1_024

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_COMPARTMENT_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,31}$")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_FORBIDDEN_KEYS = frozenset({"__proto__", "constructor", "prototype"})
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


class IfcFlowError(PermissionError):
    """Base fail-closed error for dynamic Information-Flow Control (IFC) lattice checks."""


class IfcConfidentialityLeakError(IfcFlowError):
    """Raised when a flow violates Bell-LaPadula No-Write-Down or compartment clearance."""


class IfcIntegrityContaminationError(IfcFlowError):
    """Raised when tainted low-integrity data attempts to flow into a high-integrity sink (Biba)."""


class IfcDeclassificationError(IfcFlowError):
    """Raised when an unapproved or mismatched break-glass declassification/endorsement is attempted."""


class IfcQuotaExceededError(IfcFlowError):
    """Raised when tracked IFC tenant, artifact, or sink policy quotas are exceeded."""


class IfcProofVerificationError(IfcFlowError):
    """Raised when a sealed `ifc:flow-clearance-v1` proof fails verification or is replayed."""


class IfcConfidentialityLevel(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3


class IfcIntegrityLevel(IntEnum):
    UNTRUSTED = 0
    PARTNER_ATTESTED = 1
    VERIFIED_AGENT = 2
    KERNEL_ATTESTED = 3


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key '{k}' in IFC envelope.")
        out[k] = v
    return out


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _validate_clean_str(value: object, label: str, *, max_len: int = 128) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise ValueError(f"{label} must be a non-empty string <= {max_len} chars.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{label} cannot contain ASCII control characters.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{label} contains invalid UTF-8 surrogates.") from exc
    return value


def _b64_invariants(secret_bytes: bytes) -> tuple[str, ...]:
    results: set[str] = set()
    full_b64 = base64.b64encode(secret_bytes).decode("ascii").rstrip("=")
    if len(full_b64) >= 6:
        results.add(full_b64)
        results.add(base64.urlsafe_b64encode(secret_bytes).decode("ascii").rstrip("="))
    starts = (0, 2, 3)
    sec_len = len(secret_bytes)
    for offset in (0, 1, 2):
        padded = (b"\x00" * offset) + secret_bytes
        enc = base64.b64encode(padded).decode("ascii")
        url_enc = base64.urlsafe_b64encode(padded).decode("ascii")
        s_idx = starts[offset]
        e_idx = (4 * (offset + sec_len)) // 3
        if e_idx - s_idx >= 6:
            results.add(enc[s_idx:e_idx])
            results.add(url_enc[s_idx:e_idx])
    return tuple(results)


def _unquote_fixed_point(text: str, *, max_passes: int = 6) -> str:
    cur = text
    for _ in range(max_passes):
        if "%" not in cur:
            break
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _decode_and_check_b64_candidate(
    candidate: str,
    *,
    secret_bytes_list: Sequence[bytes],
    check_secrets: bool,
) -> None:
    tok = candidate.replace("-", "+").replace("_", "/")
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
        if check_secrets:
            for sb in secret_bytes_list:
                if sb in dec:
                    raise IfcConfidentialityLeakError("Decoded Base64 runtime secret blocked in IFC payload.")
        dec_text = dec.decode("utf-8", errors="ignore")
        if dec_text:
            if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                raise IfcFlowError("Decoded Base64 prompt worm blocked in IFC payload.")
            if check_secrets:
                for spat in _HIGH_CONF_SECRET_PATTERNS:
                    if spat.search(dec_text):
                        raise IfcConfidentialityLeakError(
                            "Decoded Base64 credential pattern blocked in IFC payload."
                        )


def _bucket_orderings(bucket: Sequence[str]) -> tuple[Sequence[str], ...]:
    if len(bucket) <= 1:
        return (bucket,)
    rev = tuple(reversed(bucket))
    if len(bucket) <= 64:
        srt = tuple(sorted(bucket))
        if srt != tuple(bucket) and srt != rev:
            return (bucket, rev, srt)
    return (bucket, rev)


def _scan_ifc_string_buckets(
    buckets: Sequence[Sequence[str]],
    *,
    registered_secrets: Sequence[str],
    allow_registered_secrets_in_classified_payload: bool,
) -> None:
    secret_bytes_list = tuple(s.encode("utf-8") for s in registered_secrets)
    check_secrets = not allow_registered_secrets_in_classified_payload
    for raw_bucket in buckets:
        if not raw_bucket:
            continue
        for ordered in _bucket_orderings(raw_bucket):
            for probe in (" ".join(ordered), "".join(ordered)):
                unq = _unquote_fixed_point(probe)
                if any(unicodedata.category(ch) == "Cf" for ch in unq):
                    raise IfcFlowError("Encoded Unicode format/BiDi character blocked in IFC payload.")
                nfkc = unicodedata.normalize("NFKC", unq)
                poison = _detect_prompt_poisoning(unq) or _detect_prompt_poisoning(nfkc)
                if poison is not None:
                    raise IfcFlowError(f"Prompt poisoning blocked in IFC payload ({poison}).")

                no_ws = _WS_RE.sub("", nfkc)
                b64_collapsed = _NON_B64_RE.sub("", nfkc)[:16_384]

                if check_secrets:
                    low_no_ws = no_ws.lower()
                    hex_collapsed = _NON_HEX_RE.sub("", low_no_ws)
                    for spat in _HIGH_CONF_SECRET_PATTERNS:
                        if spat.search(nfkc):
                            raise IfcConfidentialityLeakError(
                                "Credential pattern blocked in non-secret IFC payload."
                            )
                    for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                        if sec in unq or sec in nfkc or sec in no_ws:
                            raise IfcConfidentialityLeakError(
                                "Registered runtime secret blocked in non-secret IFC payload."
                            )
                        sec_hex = sec_b.hex()
                        if len(sec_hex) >= 10 and (
                            sec_hex in low_no_ws
                            or sec_hex[1:-1] in low_no_ws
                            or sec_hex in hex_collapsed
                            or sec_hex[1:-1] in hex_collapsed
                        ):
                            raise IfcConfidentialityLeakError(
                                "Hex-encoded runtime secret blocked in non-secret IFC payload."
                            )
                        for bm in _b64_invariants(sec_b):
                            if bm in no_ws or bm in b64_collapsed:
                                raise IfcConfidentialityLeakError(
                                    "Base64-encoded runtime secret blocked in non-secret IFC payload."
                                )

                for b64_m in _B64_TOKEN_RE.finditer(no_ws):
                    _decode_and_check_b64_candidate(
                        b64_m.group(0),
                        secret_bytes_list=secret_bytes_list,
                        check_secrets=check_secrets,
                    )
                if len(b64_collapsed) >= 12:
                    _decode_and_check_b64_candidate(
                        b64_collapsed,
                        secret_bytes_list=secret_bytes_list,
                        check_secrets=check_secrets,
                    )


def _deep_freeze_ifc_payload(
    value: object,
    *,
    expected_tenant_id: str,
    registered_secrets: Sequence[str],
    allow_registered_secrets: bool,
    key_strings: list[str],
    value_strings: list[str],
    depth: int = 0,
    max_depth: int = 16,
    node_budget: list[int] | None = None,
) -> object:
    budget = [0] if node_budget is None else node_budget
    budget[0] += 1
    if budget[0] > MAX_PAYLOAD_NODES:
        raise IfcQuotaExceededError(f"IFC payload exceeds MAX_PAYLOAD_NODES={MAX_PAYLOAD_NODES}.")
    if depth > max_depth:
        raise IfcQuotaExceededError(f"IFC payload exceeds max_depth={max_depth}.")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float (NaN/Infinity) forbidden in IFC payload.")
        return value
    if isinstance(value, str):
        if "\x00" in value:
            raise ValueError("NUL byte forbidden in IFC payload string.")
        if len(value) > MAX_PAYLOAD_STRING_CHARS:
            raise IfcQuotaExceededError(
                f"IFC payload string exceeds MAX_PAYLOAD_STRING_CHARS={MAX_PAYLOAD_STRING_CHARS}."
            )
        value.encode("utf-8")
        if any(unicodedata.category(ch) == "Cf" for ch in value):
            raise IfcFlowError("Unicode format/BiDi control characters forbidden in IFC payload.")
        poison = _detect_prompt_poisoning(value)
        if poison is not None:
            raise IfcFlowError(f"Prompt poisoning blocked in IFC payload ({poison}).")
        value_strings.append(value)
        return value
    if isinstance(value, Mapping):
        if len(value) > MAX_MAPPING_KEYS:
            raise IfcQuotaExceededError(f"IFC payload mapping exceeds MAX_MAPPING_KEYS={MAX_MAPPING_KEYS}.")
        raw_keys = list(value.keys())
        for rk in raw_keys:
            if not isinstance(rk, str) or not rk or len(rk) > 128:
                raise ValueError("IFC payload keys must be non-empty strings <= 128 chars.")
        out: dict[str, object] = {}
        for k in sorted(raw_keys):
            v = value[k]
            if k in _FORBIDDEN_KEYS or (k.startswith("__") and k.endswith("__")):
                raise ValueError(f"Forbidden prototype/dunder key in IFC payload: {k!r}")
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch) == "Cf" for ch in k):
                raise IfcFlowError("Control or BiDi format characters forbidden in IFC payload keys.")
            k.encode("utf-8")
            key_strings.append(k)
            norm_k = _NON_ALNUM_RE.sub("", k.lower())
            if norm_k in _TENANT_KEY_ALIASES:
                if not isinstance(v, str) or not hmac.compare_digest(
                    v.encode("utf-8"),
                    expected_tenant_id.encode("utf-8"),
                ):
                    raise IfcConfidentialityLeakError(
                        f"Cross-tenant or non-string tenant alias bleed in IFC payload field '{k}'."
                    )
            out[k] = _deep_freeze_ifc_payload(
                v,
                expected_tenant_id=expected_tenant_id,
                registered_secrets=registered_secrets,
                allow_registered_secrets=allow_registered_secrets,
                key_strings=key_strings,
                value_strings=value_strings,
                depth=depth + 1,
                max_depth=max_depth,
                node_budget=budget,
            )
        if depth == 0:
            _scan_ifc_string_buckets(
                (value_strings, key_strings, key_strings + value_strings),
                registered_secrets=registered_secrets,
                allow_registered_secrets_in_classified_payload=allow_registered_secrets,
            )
        return MappingProxyType(out)
    if isinstance(value, (list, tuple)):
        if len(value) > 512:
            raise IfcQuotaExceededError("IFC payload list exceeds 512 items.")
        return tuple(
            _deep_freeze_ifc_payload(
                item,
                expected_tenant_id=expected_tenant_id,
                registered_secrets=registered_secrets,
                allow_registered_secrets=allow_registered_secrets,
                key_strings=key_strings,
                value_strings=value_strings,
                depth=depth + 1,
                max_depth=max_depth,
                node_budget=budget,
            )
            for item in value
        )
    raise TypeError(f"Unsupported value type in IFC payload: {type(value).__name__}")


def _thaw_for_json(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(k): _thaw_for_json(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_thaw_for_json(v) for v in value]
    return value


@dataclass(frozen=True)
class IfcSecurityLabel:
    """Denning dual-lattice security label `(confidentiality, compartments, integrity)`."""

    confidentiality: IfcConfidentialityLevel
    compartments: frozenset[str] = frozenset()
    integrity: IfcIntegrityLevel = IfcIntegrityLevel.VERIFIED_AGENT

    def __post_init__(self) -> None:
        if not isinstance(self.confidentiality, IfcConfidentialityLevel):
            raise TypeError("confidentiality must be an IfcConfidentialityLevel.")
        if not isinstance(self.integrity, IfcIntegrityLevel):
            raise TypeError("integrity must be an IfcIntegrityLevel.")
        if isinstance(self.compartments, (str, bytes)) or not isinstance(self.compartments, Iterable):
            raise TypeError("compartments must be a set/frozenset/sequence of compartment names.")
        clean_comps = frozenset(self.compartments)
        if len(clean_comps) > 16:
            raise ValueError("compartments cannot exceed 16 distinct compartment tags.")
        for comp in clean_comps:
            if not isinstance(comp, str) or not _COMPARTMENT_RE.match(comp):
                raise ValueError(f"Compartment tag {comp!r} must match ^[A-Z][A-Z0-9_]{{1,31}}$.")
        if clean_comps and self.confidentiality == IfcConfidentialityLevel.PUBLIC:
            raise ValueError("PUBLIC confidentiality label cannot carry restricted compartments.")
        object.__setattr__(self, "compartments", clean_comps)

    def to_canonical_dict(self) -> dict[str, object]:
        return {
            "compartments": sorted(self.compartments),
            "confidentiality": self.confidentiality.name,
            "integrity": self.integrity.name,
        }

    def can_flow_to(self, target: "IfcSecurityLabel") -> bool:
        """Dual Bell-LaPadula + Biba flow partial order `self <=_flow target`."""
        if not isinstance(target, IfcSecurityLabel):
            raise TypeError("target must be an IfcSecurityLabel.")
        return (
            int(self.confidentiality) <= int(target.confidentiality)
            and self.compartments.issubset(target.compartments)
            and int(self.integrity) >= int(target.integrity)
        )

    @staticmethod
    def join(labels: Sequence["IfcSecurityLabel"]) -> "IfcSecurityLabel":
        """Least upper bound (`LUB` / taint join) over `>= 1` input security labels."""
        if not labels:
            raise ValueError("IfcSecurityLabel.join requires at least 1 input label.")
        max_c = IfcConfidentialityLevel.PUBLIC
        union_s: set[str] = set()
        min_i = IfcIntegrityLevel.KERNEL_ATTESTED
        for lbl in labels:
            if not isinstance(lbl, IfcSecurityLabel):
                raise TypeError("All join inputs must be IfcSecurityLabel instances.")
            if int(lbl.confidentiality) > int(max_c):
                max_c = lbl.confidentiality
            union_s.update(lbl.compartments)
            if int(lbl.integrity) < int(min_i):
                min_i = lbl.integrity
        if union_s and max_c == IfcConfidentialityLevel.PUBLIC:
            max_c = IfcConfidentialityLevel.INTERNAL
        return IfcSecurityLabel(
            confidentiality=max_c,
            compartments=frozenset(union_s),
            integrity=min_i,
        )


@dataclass(frozen=True)
class IfcSinkClearancePolicy:
    """Clearance boundary for an egress, audit, bus, or privileged-mutation sink."""

    sink_id: str
    max_confidentiality: IfcConfidentialityLevel
    allowed_compartments: frozenset[str] = frozenset()
    min_integrity: IfcIntegrityLevel = IfcIntegrityLevel.VERIFIED_AGENT
    allow_raw_runtime_secrets: bool = False

    def __post_init__(self) -> None:
        _validate_id(self.sink_id, "sink_id")
        if not isinstance(self.max_confidentiality, IfcConfidentialityLevel):
            raise TypeError("max_confidentiality must be an IfcConfidentialityLevel.")
        if not isinstance(self.min_integrity, IfcIntegrityLevel):
            raise TypeError("min_integrity must be an IfcIntegrityLevel.")
        if not isinstance(self.allow_raw_runtime_secrets, bool):
            raise TypeError("allow_raw_runtime_secrets must be a bool.")
        if isinstance(self.allowed_compartments, (str, bytes)) or not isinstance(self.allowed_compartments, Iterable):
            raise TypeError("allowed_compartments must be a collection of compartment strings.")
        clean_comps = frozenset(self.allowed_compartments)
        for comp in clean_comps:
            if not isinstance(comp, str) or not _COMPARTMENT_RE.match(comp):
                raise ValueError(f"Invalid compartment tag: {comp!r}")
        if clean_comps and self.max_confidentiality == IfcConfidentialityLevel.PUBLIC:
            raise ValueError("PUBLIC sink cannot allow restricted compartments.")
        if self.allow_raw_runtime_secrets and (
            self.max_confidentiality != IfcConfidentialityLevel.RESTRICTED or not clean_comps
        ):
            raise ValueError(
                "allow_raw_runtime_secrets=True requires max_confidentiality=RESTRICTED and non-empty allowed_compartments."
            )
        object.__setattr__(self, "allowed_compartments", clean_comps)


@dataclass(frozen=True)
class TrackedIfcArtifact:
    """Immutable tenant-isolated artifact carrying an IFC security label and parent lineage."""

    artifact_id: str
    tenant_id: str
    label: IfcSecurityLabel
    payload_sha256: str
    frozen_payload: Mapping[str, object]
    parent_artifact_ids: tuple[str, ...]
    created_at_ms: int
    declassified_via_break_glass_seq: int | None = None


@dataclass(frozen=True)
class IfcFlowClearanceReceipt:
    """Sealed single-use proof that an artifact satisfied all Bell-LaPadula & Biba sink constraints."""

    tenant_id: str
    artifact_id: str
    sink_id: str
    payload_sha256: str
    label: IfcSecurityLabel
    audit_seq: int
    sealed_clearance_proof: str


class DynamicIfcFlowGuard:
    """Tenant-isolated dynamic Information-Flow Control (IFC) taint tracker and sink enforcement engine."""

    MAX_SINKS = 128
    MAX_TRACKED_TENANTS = 256
    MAX_ARTIFACTS_PER_TENANT = 512
    ARTIFACT_IDLE_TTL_MS = 1_800_000
    MAX_CONSUMED_PROOFS = 8_192
    OP_COST_MICROS = 2

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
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
        if threshold_custody is not None and not isinstance(threshold_custody, ThresholdCustodyCeremonyBroker):
            raise TypeError("threshold_custody must be a ThresholdCustodyCeremonyBroker or None.")
        if not callable(clock):
            raise TypeError("clock must be callable.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold = threshold_custody
        self._clock = clock

        self._lock = threading.Lock()
        self._last_now_ms: int = 0
        self._sinks: dict[str, IfcSinkClearancePolicy] = {}
        self._artifacts: OrderedDict[str, OrderedDict[str, TrackedIfcArtifact]] = OrderedDict()
        self._registered_secrets: set[str] = set()
        self._consumed_proof_seqs: set[int] = set()
        self._evicted_proof_seq_watermark: int = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        """Register a runtime secret so it cannot enter PUBLIC/INTERNAL/CONFIDENTIAL artifacts or non-secret sinks."""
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
            raise KeyLifecycleError("DynamicIfcFlowGuard requires an ACTIVE key in CryptoAgileKeyRing.")

    def register_sink_policy(self, policy: IfcSinkClearancePolicy) -> None:
        if not isinstance(policy, IfcSinkClearancePolicy):
            raise TypeError("policy must be an IfcSinkClearancePolicy.")
        with self._lock:
            existing = self._sinks.get(policy.sink_id)
            if existing is not None:
                if existing != policy:
                    raise ValueError(f"Conflicting IfcSinkClearancePolicy already registered for '{policy.sink_id}'.")
                return
            if len(self._sinks) >= self.MAX_SINKS:
                raise IfcQuotaExceededError(f"Maximum IFC sink policies ({self.MAX_SINKS}) exceeded.")
            self._sinks[policy.sink_id] = policy

    def _get_live_artifact_locked(
        self,
        tenant_id: str,
        artifact_id: str,
        now_ms: int,
    ) -> TrackedIfcArtifact | None:
        bucket = self._artifacts.get(tenant_id)
        if bucket is None:
            return None
        art = bucket.get(artifact_id)
        if art is None:
            return None
        if (now_ms - art.created_at_ms) >= self.ARTIFACT_IDLE_TTL_MS:
            del bucket[artifact_id]
            return None
        return art

    def _allocate_tenant_bucket_locked(self, tenant_id: str, now_ms: int) -> OrderedDict[str, TrackedIfcArtifact]:
        bucket = self._artifacts.get(tenant_id)
        if bucket is not None:
            return bucket
        if len(self._artifacts) >= self.MAX_TRACKED_TENANTS:
            evicted_tid: str | None = None
            for cand_tid, cand_map in list(self._artifacts.items()):
                for a_id, art in list(cand_map.items()):
                    if (now_ms - art.created_at_ms) >= self.ARTIFACT_IDLE_TTL_MS:
                        del cand_map[a_id]
                if not cand_map:
                    evicted_tid = cand_tid
                    break
            if evicted_tid is None:
                raise IfcQuotaExceededError(
                    f"Maximum active IFC tenants ({self.MAX_TRACKED_TENANTS}) reached."
                )
            del self._artifacts[evicted_tid]
        bucket = OrderedDict()
        self._artifacts[tenant_id] = bucket
        return bucket

    def _prepare_bucket_for_new_id_locked(
        self,
        tenant_id: str,
        new_artifact_id: str,
        now_ms: int,
    ) -> OrderedDict[str, TrackedIfcArtifact]:
        bucket = self._allocate_tenant_bucket_locked(tenant_id, now_ms)
        if new_artifact_id in bucket:
            raise ValueError(
                f"IFC artifact '{new_artifact_id}' already exists for tenant '{tenant_id}'; artifact IDs are immutable."
            )
        if len(bucket) >= self.MAX_ARTIFACTS_PER_TENANT:
            for a_id, old_art in list(bucket.items()):
                if (now_ms - old_art.created_at_ms) >= self.ARTIFACT_IDLE_TTL_MS:
                    del bucket[a_id]
            if len(bucket) >= self.MAX_ARTIFACTS_PER_TENANT:
                raise IfcQuotaExceededError(
                    f"Per-tenant IFC artifact quota ({self.MAX_ARTIFACTS_PER_TENANT}) reached."
                )
        return bucket

    def _store_artifact_locked(
        self,
        tenant_id: str,
        artifact: TrackedIfcArtifact,
        now_ms: int,
    ) -> None:
        bucket = self._prepare_bucket_for_new_id_locked(tenant_id, artifact.artifact_id, now_ms)
        bucket[artifact.artifact_id] = artifact

    def ingest_labeled_artifact(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        artifact_id: str,
        label: IfcSecurityLabel,
        payload: Mapping[str, object],
        required_scope: str = "ifc:label",
    ) -> TrackedIfcArtifact:
        """Authorize caller, meter WalletShield, and bind `payload` to an immutable initial `IfcSecurityLabel`."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(artifact_id, "artifact_id")
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(label, IfcSecurityLabel):
            raise TypeError("label must be an IfcSecurityLabel.")
        if not isinstance(payload, Mapping):
            raise TypeError("payload must be a Mapping.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)

            allow_secrets = (
                label.confidentiality == IfcConfidentialityLevel.RESTRICTED and len(label.compartments) > 0
            )
            frozen = _deep_freeze_ifc_payload(
                payload,
                expected_tenant_id=claims.tenant_id,
                registered_secrets=secrets_snap,
                allow_registered_secrets=allow_secrets,
                key_strings=[],
                value_strings=[],
            )
            assert isinstance(frozen, Mapping)
            payload_sha256 = hashlib.sha256(
                json.dumps(_thaw_for_json(frozen), separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
            ).hexdigest()

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                art = TrackedIfcArtifact(
                    artifact_id=artifact_id,
                    tenant_id=claims.tenant_id,
                    label=label,
                    payload_sha256=payload_sha256,
                    frozen_payload=frozen,
                    parent_artifact_ids=(),
                    created_at_ms=now_ms,
                )
                self._store_artifact_locked(claims.tenant_id, art, now_ms)
            settle(self.OP_COST_MICROS)
            return art

    def propagate_derived_artifact(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        derived_artifact_id: str,
        parent_artifact_ids: Sequence[str],
        derived_payload: Mapping[str, object],
        explicit_floor_label: IfcSecurityLabel | None = None,
        required_scope: str = "ifc:label",
    ) -> TrackedIfcArtifact:
        """Compute exact Denning lattice join over all unexpired `parent_artifact_ids` and label output."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(derived_artifact_id, "derived_artifact_id")
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(parent_artifact_ids, Sequence) or isinstance(parent_artifact_ids, (str, bytes)):
            raise TypeError("parent_artifact_ids must be a non-empty Sequence of artifact_id strings.")
        if len(parent_artifact_ids) == 0 or len(parent_artifact_ids) > 32:
            raise ValueError("parent_artifact_ids length must be in [1, 32].")
        if explicit_floor_label is not None and not isinstance(explicit_floor_label, IfcSecurityLabel):
            raise TypeError("explicit_floor_label must be an IfcSecurityLabel or None.")
        if not isinstance(derived_payload, Mapping):
            raise TypeError("derived_payload must be a Mapping.")

        for pid in parent_artifact_ids:
            _validate_id(pid, "parent_artifact_ids item")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                secrets_snap = tuple(self._registered_secrets)
                parent_labels: list[IfcSecurityLabel] = []
                dedup_parents: list[str] = []
                seen_p: set[str] = set()
                for pid in parent_artifact_ids:
                    p_art = self._get_live_artifact_locked(claims.tenant_id, pid, now_ms)
                    if p_art is None:
                        raise IfcFlowError(f"Unknown, expired, or cross-tenant parent IFC artifact '{pid}'.")
                    parent_labels.append(p_art.label)
                    if pid not in seen_p:
                        seen_p.add(pid)
                        dedup_parents.append(pid)

            if explicit_floor_label is not None:
                parent_labels.append(explicit_floor_label)
            try:
                joined_label = IfcSecurityLabel.join(parent_labels)
            except ValueError as exc:
                raise IfcQuotaExceededError(f"IFC compartment lattice union exceeded limit: {exc}") from exc

            allow_secrets = (
                joined_label.confidentiality == IfcConfidentialityLevel.RESTRICTED
                and len(joined_label.compartments) > 0
            )
            frozen = _deep_freeze_ifc_payload(
                derived_payload,
                expected_tenant_id=claims.tenant_id,
                registered_secrets=secrets_snap,
                allow_registered_secrets=allow_secrets,
                key_strings=[],
                value_strings=[],
            )
            assert isinstance(frozen, Mapping)
            payload_sha256 = hashlib.sha256(
                json.dumps(_thaw_for_json(frozen), separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
            ).hexdigest()

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                for pid in dedup_parents:
                    if self._get_live_artifact_locked(claims.tenant_id, pid, now_ms) is None:
                        raise IfcFlowError(f"Parent IFC artifact '{pid}' expired before derived commit.")
                art = TrackedIfcArtifact(
                    artifact_id=derived_artifact_id,
                    tenant_id=claims.tenant_id,
                    label=joined_label,
                    payload_sha256=payload_sha256,
                    frozen_payload=frozen,
                    parent_artifact_ids=tuple(dedup_parents),
                    created_at_ms=now_ms,
                )
                self._store_artifact_locked(claims.tenant_id, art, now_ms)
            settle(self.OP_COST_MICROS)
            return art

    def declassify_or_endorse_artifact(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        source_artifact_id: str,
        new_artifact_id: str,
        target_label: IfcSecurityLabel,
        sanitized_payload: Mapping[str, object],
        sealed_break_glass_receipt: str,
        min_threshold_k: int = 2,
        required_scope: str = "ifc:declassify",
    ) -> TrackedIfcArtifact:
        """Relabel an artifact down in confidentiality or up in integrity ONLY with a verified Shamir break-glass proof."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(source_artifact_id, "source_artifact_id")
        _validate_id(new_artifact_id, "new_artifact_id")
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if new_artifact_id == source_artifact_id:
            raise ValueError("new_artifact_id must differ from source_artifact_id.")
        if not isinstance(target_label, IfcSecurityLabel):
            raise TypeError("target_label must be an IfcSecurityLabel.")
        if not isinstance(sanitized_payload, Mapping):
            raise TypeError("sanitized_payload must be a Mapping.")
        if self._threshold is None:
            raise IfcDeclassificationError("DynamicIfcFlowGuard has no ThresholdCustodyCeremonyBroker configured.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                secrets_snap = tuple(self._registered_secrets)
                src_art = self._get_live_artifact_locked(claims.tenant_id, source_artifact_id, now_ms)
            if src_art is None:
                raise IfcDeclassificationError(
                    f"Source IFC artifact '{source_artifact_id}' not found or expired for tenant."
                )
            if src_art.label.can_flow_to(target_label):
                raise IfcDeclassificationError(
                    "target_label is already reachable via normal lattice flow (use propagate_derived_artifact)."
                )

            # Declassified or endorsed payloads MUST NEVER contain raw or encoded registered runtime secrets!
            frozen = _deep_freeze_ifc_payload(
                sanitized_payload,
                expected_tenant_id=claims.tenant_id,
                registered_secrets=secrets_snap,
                allow_registered_secrets=False,
                key_strings=[],
                value_strings=[],
            )
            assert isinstance(frozen, Mapping)
            sanitized_sha256 = hashlib.sha256(
                json.dumps(_thaw_for_json(frozen), separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
            ).hexdigest()

            expected_bg_payload = {
                "from_label": src_art.label.to_canonical_dict(),
                "new_artifact_id": new_artifact_id,
                "sanitized_payload_sha256": sanitized_sha256,
                "source_artifact_id": source_artifact_id,
                "source_payload_sha256": src_art.payload_sha256,
                "tenant_id": claims.tenant_id,
                "to_label": target_label.to_canonical_dict(),
            }
            # Non-destructive pre-check BEFORE acquiring lock, validating storage/quotas, and consuming!
            try:
                self._threshold.verify_break_glass_receipt(
                    sealed_break_glass_receipt=sealed_break_glass_receipt,
                    expected_tenant_id=claims.tenant_id,
                    expected_action_name=IFC_DECLASSIFY_BREAK_GLASS_ACTION,
                    expected_action_payload=expected_bg_payload,
                    min_threshold_k=min_threshold_k,
                    consume_once=False,
                )
            except BreakGlassReceiptError as exc:
                raise IfcDeclassificationError(f"Break-glass IFC declassification/endorsement rejected: {exc}") from exc

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                live_src = self._get_live_artifact_locked(claims.tenant_id, source_artifact_id, now_ms)
                if live_src is None or live_src.payload_sha256 != src_art.payload_sha256:
                    raise IfcDeclassificationError(
                        f"Source IFC artifact '{source_artifact_id}' expired or changed prior to declassification."
                    )
                # Validate duplicate ID & quota capacity BEFORE burning single-use Shamir break-glass receipt!
                bucket = self._prepare_bucket_for_new_id_locked(claims.tenant_id, new_artifact_id, now_ms)
                try:
                    bg_doc = self._threshold.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=claims.tenant_id,
                        expected_action_name=IFC_DECLASSIFY_BREAK_GLASS_ACTION,
                        expected_action_payload=expected_bg_payload,
                        min_threshold_k=min_threshold_k,
                        consume_once=True,
                    )
                except BreakGlassReceiptError as exc:
                    raise IfcDeclassificationError(
                        f"Break-glass IFC declassification/endorsement rejected: {exc}"
                    ) from exc

                bg_seq = int(bg_doc["audit_seq"])  # type: ignore[arg-type]
                new_art = TrackedIfcArtifact(
                    artifact_id=new_artifact_id,
                    tenant_id=claims.tenant_id,
                    label=target_label,
                    payload_sha256=sanitized_sha256,
                    frozen_payload=frozen,
                    parent_artifact_ids=(source_artifact_id,),
                    created_at_ms=now_ms,
                    declassified_via_break_glass_seq=bg_seq,
                )
                bucket[new_artifact_id] = new_art

            self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="IFC_LATTICE_DECLASSIFIED_OR_ENDORSED",
                details={
                    "break_glass_audit_seq": bg_seq,
                    "from_label": src_art.label.to_canonical_dict(),
                    "new_artifact_id": new_artifact_id,
                    "sanitized_payload_sha256": sanitized_sha256,
                    "source_artifact_id": source_artifact_id,
                    "to_label": target_label.to_canonical_dict(),
                },
            )
            settle(self.OP_COST_MICROS)
            return new_art

    def authorize_sink_flow(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        artifact_id: str,
        sink_id: str,
        required_scope: str = "ifc:flow",
    ) -> IfcFlowClearanceReceipt:
        """Enforce TTL, post-ingest secret re-scan, Bell-LaPadula ceiling & Biba floor at `sink_id`."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(artifact_id, "artifact_id")
        _validate_id(sink_id, "sink_id")
        _validate_clean_str(required_scope, "required_scope", max_len=64)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                sink_pol = self._sinks.get(sink_id)
                secrets_snap = tuple(self._registered_secrets)
                art = self._get_live_artifact_locked(claims.tenant_id, artifact_id, now_ms)

            if sink_pol is None:
                raise IfcFlowError(f"IFC sink '{sink_id}' has no registered IfcSinkClearancePolicy (fail-closed).")
            if art is None:
                raise IfcFlowError(
                    f"IFC artifact '{artifact_id}' is not registered or has expired for tenant '{claims.tenant_id}'."
                )

            # 1. Bell-LaPadula No-Write-Down & Compartment Subset Check
            missing_comps = sorted(art.label.compartments - sink_pol.allowed_compartments)
            if int(art.label.confidentiality) > int(sink_pol.max_confidentiality) or missing_comps:
                reason = (
                    f"Bell-LaPadula violation at sink '{sink_id}': artifact '{artifact_id}' "
                    f"({art.label.confidentiality.name}, comps={sorted(art.label.compartments)}) exceeds "
                    f"sink max ({sink_pol.max_confidentiality.name}, allowed={sorted(sink_pol.allowed_compartments)})."
                )
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="IFC_SINK_FLOW_VIOLATION_BLOCKED",
                    details={
                        "artifact_id": artifact_id,
                        "law": "BELL_LAPADULA_NO_WRITE_DOWN",
                        "reason": reason[:220],
                        "sink_id": sink_id,
                    },
                )
                self._containment.record_tenant_anomaly(
                    tenant_id=claims.tenant_id,
                    reason=f"IfcBellLaPadulaLeak:{sink_id}",
                )
                raise IfcConfidentialityLeakError(reason)

            # 2. Biba No-Write-Up Integrity Floor Check
            if int(art.label.integrity) < int(sink_pol.min_integrity):
                reason = (
                    f"Biba integrity violation at sink '{sink_id}': artifact '{artifact_id}' "
                    f"integrity={art.label.integrity.name} < sink min_integrity={sink_pol.min_integrity.name}."
                )
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="IFC_SINK_FLOW_VIOLATION_BLOCKED",
                    details={
                        "artifact_id": artifact_id,
                        "law": "BIBA_NO_WRITE_UP",
                        "reason": reason[:220],
                        "sink_id": sink_id,
                    },
                )
                self._containment.record_tenant_anomaly(
                    tenant_id=claims.tenant_id,
                    reason=f"IfcBibaContamination:{sink_id}",
                )
                raise IfcIntegrityContaminationError(reason)

            # 3. Live Post-Ingest Secret Re-Scan unless RESTRICTED sink explicitly opted into raw secrets!
            if not sink_pol.allow_raw_runtime_secrets:
                try:
                    _deep_freeze_ifc_payload(
                        art.frozen_payload,
                        expected_tenant_id=claims.tenant_id,
                        registered_secrets=secrets_snap,
                        allow_registered_secrets=False,
                        key_strings=[],
                        value_strings=[],
                    )
                except IfcConfidentialityLeakError as exc:
                    self._audit.append(
                        tenant_id=claims.tenant_id,
                        actor=claims.subject,
                        action="IFC_SINK_FLOW_VIOLATION_BLOCKED",
                        details={
                            "artifact_id": artifact_id,
                            "law": "POST_INGEST_SECRET_EXFILTRATION_GUARD",
                            "reason": str(exc)[:220],
                            "sink_id": sink_id,
                        },
                    )
                    self._containment.record_tenant_anomaly(
                        tenant_id=claims.tenant_id,
                        reason=f"IfcPostIngestSecretLeak:{sink_id}",
                    )
                    raise

            entry = self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="IFC_SINK_FLOW_AUTHORIZED",
                details={
                    "artifact_id": artifact_id,
                    "label": art.label.to_canonical_dict(),
                    "payload_sha256": art.payload_sha256,
                    "sink_id": sink_id,
                },
            )
            proof_doc = {
                "actor_subject": claims.subject,
                "artifact_id": artifact_id,
                "audit_entry_hash": entry.entry_hash,
                "audit_seq": entry.seq,
                "label": art.label.to_canonical_dict(),
                "payload_sha256": art.payload_sha256,
                "sink_id": sink_id,
                "tenant_id": claims.tenant_id,
            }
            sealed = self._keyring.seal(
                payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
                purpose=IFC_FLOW_CLEARANCE_PURPOSE,
            )
            settle(self.OP_COST_MICROS)
            return IfcFlowClearanceReceipt(
                tenant_id=claims.tenant_id,
                artifact_id=artifact_id,
                sink_id=sink_id,
                payload_sha256=art.payload_sha256,
                label=art.label,
                audit_seq=entry.seq,
                sealed_clearance_proof=sealed,
            )

    def verify_flow_clearance_proof(
        self,
        *,
        sealed_clearance_proof: str,
        expected_tenant_id: str,
        expected_artifact_id: str,
        expected_sink_id: str,
        expected_payload_sha256: str | None = None,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify ledger anchoring, details_json claims, and single-use consumption of an IFC clearance proof."""
        if not isinstance(sealed_clearance_proof, str) or not sealed_clearance_proof:
            raise IfcProofVerificationError("sealed_clearance_proof must be a non-empty string.")
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(expected_artifact_id, "expected_artifact_id")
        _validate_id(expected_sink_id, "expected_sink_id")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise IfcProofVerificationError(f"Kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw = self._keyring.open(
                envelope=sealed_clearance_proof,
                expected_purpose=IFC_FLOW_CLEARANCE_PURPOSE,
            )
            text = raw.decode("utf-8")
            _precheck_json_nesting_depth(text, 10)
            doc = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise IfcProofVerificationError(f"IFC clearance proof envelope check failed: {exc}") from exc

        if not isinstance(doc, dict):
            raise IfcProofVerificationError("Malformed IFC clearance proof JSON.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise IfcProofVerificationError("IFC clearance proof tenant_id mismatch.")
        if not hmac.compare_digest(
            str(doc.get("artifact_id", "")).encode("utf-8"),
            expected_artifact_id.encode("utf-8"),
        ):
            raise IfcProofVerificationError("IFC clearance proof artifact_id mismatch.")
        if not hmac.compare_digest(str(doc.get("sink_id", "")).encode("utf-8"), expected_sink_id.encode("utf-8")):
            raise IfcProofVerificationError("IFC clearance proof sink_id mismatch.")
        if expected_payload_sha256 is not None and not hmac.compare_digest(
            str(doc.get("payload_sha256", "")).encode("ascii"),
            expected_payload_sha256.encode("ascii"),
        ):
            raise IfcProofVerificationError("IFC clearance proof payload_sha256 mismatch.")

        seq = doc.get("audit_seq")
        entry_hash = doc.get("audit_entry_hash")
        if not _is_strict_int(seq) or int(seq) <= 0 or not isinstance(entry_hash, str) or len(entry_hash) != 64:
            raise IfcProofVerificationError("IFC clearance proof missing valid audit_seq or audit_entry_hash.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise IfcProofVerificationError(f"Audit chain integrity failed: {exc}") from exc
        if int(seq) > len(entries):
            raise IfcProofVerificationError("IFC clearance proof audit_seq exceeds audit ledger length.")
        ledger_entry = entries[int(seq) - 1]
        if (
            ledger_entry.action != "IFC_SINK_FLOW_AUTHORIZED"
            or not hmac.compare_digest(ledger_entry.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            or not hmac.compare_digest(
                ledger_entry.actor.encode("utf-8"),
                str(doc.get("actor_subject", "")).encode("utf-8"),
            )
            or not hmac.compare_digest(ledger_entry.entry_hash.encode("ascii"), entry_hash.encode("ascii"))
        ):
            raise IfcProofVerificationError("IFC clearance proof audit_entry_hash/tenant/actor mismatch against ledger.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 10)
            details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ValueError, json.JSONDecodeError) as exc:
            raise IfcProofVerificationError(f"Corrupted IFC audit details_json: {exc}") from exc

        if (
            not isinstance(details, dict)
            or details.get("artifact_id") != expected_artifact_id
            or details.get("sink_id") != expected_sink_id
            or details.get("payload_sha256") != doc.get("payload_sha256")
            or details.get("label") != doc.get("label")
        ):
            raise IfcProofVerificationError("IFC clearance proof claims diverge from live audit details_json!")

        with self._lock:
            if int(seq) <= self._evicted_proof_seq_watermark or int(seq) in self._consumed_proof_seqs:
                raise IfcProofVerificationError(f"Replay detected for IFC clearance proof at seq={seq}.")
            if consume_once:
                self._consumed_proof_seqs.add(int(seq))
                if len(self._consumed_proof_seqs) > self.MAX_CONSUMED_PROOFS:
                    lowest = min(self._consumed_proof_seqs)
                    self._consumed_proof_seqs.remove(lowest)
                    self._evicted_proof_seq_watermark = max(self._evicted_proof_seq_watermark, lowest)

        return MappingProxyType(doc)
