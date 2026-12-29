"""Phase 19 (North Star 10.0): Cryptographic Remote Enclave Quote Attestation & Channel Binding.

Defeats unmeasured/backdoored remote TEE workers, production debug-enclave leaks, microcode/TCB
downgrade rollbacks, quote replay, and TLS-terminating MITM quote-relay splicing:
1. Isolated Hardware-Root Endorsement (`EnclavePlatformEndorsementHandle`):
   - Derives per-`(tenant_id, canonical_platform_id, vendor_family, endorsement_epoch, tcb_svn)`
     64-byte signing subkeys via RFC 5869 `HKDF-SHA512` so a handle issued at `tcb_svn=4`
     cryptographically CANNOT forge a quote claiming `tcb_svn=5`, and a platform permanently
     bound to `"NITRO_ENCLAVE"` can never re-bind to `"SEV_SNP"` or `"TDX"`.
2. Fail-Closed PCR Measurement, Debug-Ban & Monotonic TCB Anti-Rollback Policy
   (`EnclaveMeasurementPolicy`, `verify_remote_enclave_quote`):
   - Enforces constant-time allowlist verification across `PCR0` (image), `PCR1` (kernel),
     `PCR2` (application), and `MRSIGNER` (authorizer), unconditionally blocks `debug_mode=True`
     unless explicitly permitted by policy (`allow_debug_mode=False` default), and enforces
     monotonic `tcb_svn >= effective_min_tcb_svn`.
   - `advance_min_tcb_svn_floor` ratchets `min_tcb_svn` strictly upward on security advisories;
     lowering a TCB floor requires two-phase `(k, n)` Shamir break-glass quorum
     (`override_tcb_floor_with_break_glass`, action `"enclave_tcb_floor_override"`).
3. MITM-Proof Ephemeral Channel & Workload Binding + Single-Use Proof
   (`security:enclave-attestation-v1`):
   - Binds `challenge_nonce`, `ephemeral_channel_pubkey_sha256`, and `workload_manifest_sha256`
     directly inside the `eq1` hardware-authenticated quote MAC; unauthenticated/forged quotes
     never burn pending challenges, and `verify_enclave_attestation_proof` enforces live
     platform revocation, live TCB floor checks, full `ledger_details` cross-checks, and a
     monotonic `_evicted_proof_seq_watermark`.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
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
from src.security.ai_firewall import FirewallBlockedError, _precheck_json_nesting_depth
from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError, KeyLifecycleError, KeyState
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.security.threshold_custody import BreakGlassReceiptError, ThresholdCustodyCeremonyBroker
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


ENCLAVE_ATTESTATION_PROOF_PURPOSE = "security:enclave-attestation-v1"
ENCLAVE_TCB_FLOOR_OVERRIDE_ACTION = "enclave_tcb_floor_override"

ALLOWED_VENDOR_FAMILIES = frozenset({"NITRO_ENCLAVE", "SEV_SNP", "TDX"})
MAX_TRACKED_TENANTS = 256
MAX_POLICIES_PER_TENANT = 128
MAX_PLATFORMS_PER_TENANT = 512
MAX_ACTIVE_CHALLENGES_PER_TENANT = 256
MAX_ALLOWED_HASHES_PER_REGISTER = 64
MAX_TCB_SVN = 1_000_000
CLOCK_SKEW_TOLERANCE_MS = 5_000

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_QUOTE_HEADER_KEYS = frozenset(
    {
        "challenge_nonce",
        "debug_mode",
        "endorsement_epoch",
        "ephemeral_channel_pubkey_sha256",
        "mrsigner_sha256",
        "pcr0_sha256",
        "pcr1_sha256",
        "pcr2_sha256",
        "platform_id",
        "quote_timestamp_ms",
        "tcb_svn",
        "tenant_id",
        "vendor_family",
        "workload_manifest_sha256",
    }
)
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class RemoteEnclaveAttestationError(PermissionError):
    """Base fail-closed exception for remote enclave quote verification."""


class EnclaveMeasurementMismatchError(RemoteEnclaveAttestationError):
    """Raised when PCR0, PCR1, PCR2, or MRSIGNER digests are not in the allowlisted policy."""


class EnclaveDebugModeForbiddenError(RemoteEnclaveAttestationError):
    """Raised when an enclave quote reports debug_mode=True under a production non-debug policy."""


class EnclaveTcbRollbackError(RemoteEnclaveAttestationError):
    """Raised when an enclave's tcb_svn falls below the active monotonic min_tcb_svn floor."""


class EnclaveChannelBindingError(RemoteEnclaveAttestationError):
    """Raised when ephemeral channel key or workload digest does not match the attestation challenge."""


class EnclaveAttestationProofError(RemoteEnclaveAttestationError):
    """Raised when a `security:enclave-attestation-v1` proof is forged, stale, revoked, or replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _validate_hex64(value: object, label: str) -> str:
    if not _is_hex64(value):
        raise ValueError(f"{label} must be a canonical 64-character lowercase SHA-256 hex digest.")
    assert isinstance(value, str)
    return value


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
            raise RemoteEnclaveAttestationError(f"{label} contains forbidden Unicode format/BiDi character.")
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
            raise EnclaveAttestationProofError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _urlsafe_b64_decode_canonical(token: str, *, label: str) -> bytes:
    if not token or not token.isascii() or "=" in token:
        raise EnclaveAttestationProofError(f"Non-canonical base64url encoding in {label}.")
    rem = len(token) % 4
    if rem == 1:
        raise EnclaveAttestationProofError(f"Invalid base64url length in {label}.")
    padded = token + ("=" * ((4 - rem) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise EnclaveAttestationProofError(f"Malformed base64url in {label}: {exc}") from exc
    reencoded = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    if not hmac.compare_digest(reencoded, token):
        raise EnclaveAttestationProofError(f"Trailing-bit base64url malleability rejected in {label}.")
    return raw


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


def _scan_enclave_buckets(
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
                raise RemoteEnclaveAttestationError(f"Unicode format/BiDi character blocked in {context_label}.")
            unq = _unquote_fixed_point(candidate_blob)
            if any(unicodedata.category(ch) == "Cf" for ch in unq):
                raise RemoteEnclaveAttestationError(
                    f"URL-encoded Unicode format/BiDi character blocked in {context_label}."
                )
            nfkc = unicodedata.normalize("NFKC", unq)
            if (
                _detect_prompt_poisoning(candidate_blob) is not None
                or _detect_prompt_poisoning(unq) is not None
                or _detect_prompt_poisoning(nfkc) is not None
            ):
                raise RemoteEnclaveAttestationError(f"Prompt-injection worm blocked in {context_label}.")

            no_ws = _WS_RE.sub("", nfkc)
            low_no_ws = no_ws.lower()
            hex_collapsed = _NON_HEX_RE.sub("", low_no_ws)
            b64_collapsed = _NON_B64_RE.sub("", no_ws)

            for spat in _HIGH_CONF_SECRET_PATTERNS:
                if spat.search(nfkc):
                    raise RemoteEnclaveAttestationError(f"Credential pattern blocked in {context_label}.")
            for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                if sec in candidate_blob or sec in unq or sec in nfkc or sec in no_ws:
                    raise RemoteEnclaveAttestationError(f"Registered runtime secret blocked in {context_label}.")
                sec_hex = sec_b.hex()
                if len(sec_hex) >= 10 and (
                    sec_hex in low_no_ws
                    or sec_hex[1:-1] in low_no_ws
                    or sec_hex in hex_collapsed
                    or sec_hex[1:-1] in hex_collapsed
                ):
                    raise RemoteEnclaveAttestationError(f"Hex-encoded runtime secret blocked in {context_label}.")
                for bm in _b64_invariants(sec_b):
                    if bm in no_ws or bm in b64_collapsed:
                        raise RemoteEnclaveAttestationError(
                            f"Base64-encoded runtime secret blocked in {context_label}."
                        )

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
                            raise RemoteEnclaveAttestationError(
                                f"Decoded Base64 runtime secret blocked in {context_label}."
                            )
                    dec_text = dec.decode("utf-8", errors="ignore")
                    if dec_text:
                        for spat in _HIGH_CONF_SECRET_PATTERNS:
                            if spat.search(dec_text):
                                raise RemoteEnclaveAttestationError(
                                    f"Decoded Base64 credential pattern blocked in {context_label}."
                                )
                        if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                            raise RemoteEnclaveAttestationError(
                                f"Decoded Base64 prompt worm blocked in {context_label}."
                            )


def _derive_platform_endorsement_subkey(
    *,
    hardware_root_secret: bytes,
    tenant_id: str,
    canonical_platform_id: str,
    vendor_family: str,
    endorsement_epoch: int,
    tcb_svn: int,
) -> bytes:
    """RFC 5869 HKDF-SHA512 deriving an isolated 64-byte hardware platform quote-signing subkey."""
    salt = b"verifiable-swarm-kit-enclave-hw-root-hkdf-v1"
    prk = hmac.new(salt, hardware_root_secret, hashlib.sha512).digest()
    parts = (tenant_id, canonical_platform_id, vendor_family, str(endorsement_epoch), str(tcb_svn))
    info = "|".join(f"{len(p)}:{p}" for p in parts).encode("utf-8") + b"\x01"
    return hmac.new(prk, info, hashlib.sha512).digest()


def _canonical_quote_signing_input(*, b64_header: str, header_doc: Mapping[str, object]) -> bytes:
    parts = (
        "enclave-quote-v1",
        b64_header,
        str(header_doc["tenant_id"]),
        str(header_doc["platform_id"]).lower(),
        str(header_doc["vendor_family"]),
        str(header_doc["endorsement_epoch"]),
        str(header_doc["tcb_svn"]),
        "1" if bool(header_doc["debug_mode"]) else "0",
        str(header_doc["pcr0_sha256"]),
        str(header_doc["pcr1_sha256"]),
        str(header_doc["pcr2_sha256"]),
        str(header_doc["mrsigner_sha256"]),
        str(header_doc["challenge_nonce"]),
        str(header_doc["ephemeral_channel_pubkey_sha256"]),
        str(header_doc["workload_manifest_sha256"]),
        str(header_doc["quote_timestamp_ms"]),
    )
    return "|".join(f"{len(p)}:{p}" for p in parts).encode("utf-8")


def _constant_time_hash_in_set(candidate_hex: str, allowed_set: frozenset[str]) -> bool:
    matched = False
    for allowed in sorted(allowed_set):
        if hmac.compare_digest(candidate_hex, allowed):
            matched = True
    return matched


def _tag_workload_value(value: object, *, depth: int = 0) -> object:
    if depth > 24:
        raise ValueError("Governed workload arguments exceed maximum nesting depth (24).")
    if value is None:
        return ["null", None]
    if isinstance(value, bool):
        return ["bool", value]
    if _is_strict_int(value):
        return ["int", str(int(value))]
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float forbidden in governed workload arguments.")
        norm_f = 0.0 if value == 0.0 else value
        return ["float", repr(norm_f)]
    if isinstance(value, str):
        value.encode("utf-8")
        return ["str", value]
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return ["list", [_tag_workload_value(item, depth=depth + 1) for item in value]]
    if isinstance(value, Mapping):
        pairs: list[list[object]] = []
        for k in sorted(value.keys(), key=lambda x: str(x)):
            if not isinstance(k, str):
                raise ValueError("Governed workload argument mapping keys must be strings.")
            pairs.append([k, _tag_workload_value(value[k], depth=depth + 1)])
        return ["dict", pairs]
    raise TypeError(f"Unsupported value type '{type(value).__name__}' in governed workload arguments.")


def compute_governed_workload_manifest_sha256(
    *,
    tenant_id: str,
    tool_name: str,
    arguments: Mapping[str, object],
) -> str:
    """Compute canonical type-tagged SHA-256 workload manifest digest bound to `(tenant_id, tool_name, arguments)`."""
    _validate_tenant_id(tenant_id, "tenant_id")
    if not isinstance(tool_name, str) or not tool_name:
        raise ValueError("tool_name must be a non-empty string.")
    if not isinstance(arguments, Mapping):
        raise TypeError("arguments must be a Mapping.")
    manifest_doc = {
        "arguments_typed": _tag_workload_value(arguments),
        "tenant_id": tenant_id,
        "tool_name": tool_name,
        "version": "vsk-enclave-workload-v1",
    }
    raw = json.dumps(manifest_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class EnclaveMeasurementPolicy:
    """Immutable TEE measurement, debug-mode, and TCB SVN governance contract."""

    policy_id: str
    tenant_id: str
    vendor_family: str
    allowed_pcr0_sha256: frozenset[str]
    allowed_pcr1_sha256: frozenset[str]
    allowed_pcr2_sha256: frozenset[str]
    allowed_mrsigner_sha256: frozenset[str]
    min_tcb_svn: int = 1
    allow_debug_mode: bool = False
    max_quote_age_ms: int = 60_000

    def __post_init__(self) -> None:
        _validate_id(self.policy_id, "policy_id")
        _validate_tenant_id(self.tenant_id, "tenant_id")
        if not isinstance(self.vendor_family, str) or self.vendor_family not in ALLOWED_VENDOR_FAMILIES:
            raise ValueError(f"vendor_family must be one of {sorted(ALLOWED_VENDOR_FAMILIES)}.")
        if not isinstance(self.allow_debug_mode, bool):
            raise TypeError("allow_debug_mode must be a bool.")
        if not _is_strict_int(self.min_tcb_svn) or not (1 <= self.min_tcb_svn <= MAX_TCB_SVN):
            raise ValueError(f"min_tcb_svn must be a strict integer in 1..{MAX_TCB_SVN}.")
        if not _is_strict_int(self.max_quote_age_ms) or not (1_000 <= self.max_quote_age_ms <= 600_000):
            raise ValueError("max_quote_age_ms must be a strict integer in 1_000..600_000.")

        for attr_name in (
            "allowed_pcr0_sha256",
            "allowed_pcr1_sha256",
            "allowed_pcr2_sha256",
            "allowed_mrsigner_sha256",
        ):
            raw_set = getattr(self, attr_name)
            if isinstance(raw_set, (str, bytes)) or not isinstance(raw_set, (frozenset, set, tuple, list)):
                raise TypeError(f"{attr_name} must be a non-empty collection of 64-char SHA-256 hex digests.")
            frozen = frozenset(_validate_hex64(h, attr_name) for h in raw_set)
            if not frozen or len(frozen) > MAX_ALLOWED_HASHES_PER_REGISTER:
                raise ValueError(f"{attr_name} must contain 1..{MAX_ALLOWED_HASHES_PER_REGISTER} digests.")
            object.__setattr__(self, attr_name, frozen)


class EnclavePlatformEndorsementHandle:
    """Isolated hardware platform quote-signing handle (never holds the root secret)."""

    def __init__(
        self,
        *,
        tenant_id: str,
        platform_id: str,
        vendor_family: str,
        endorsement_epoch: int,
        tcb_svn: int,
        expires_at_ms: int,
        derived_subkey: bytes,
    ) -> None:
        _validate_tenant_id(tenant_id, "tenant_id")
        _validate_id(platform_id, "platform_id")
        if vendor_family not in ALLOWED_VENDOR_FAMILIES:
            raise ValueError(f"vendor_family must be in {sorted(ALLOWED_VENDOR_FAMILIES)}.")
        if not _is_strict_int(endorsement_epoch) or endorsement_epoch <= 0:
            raise ValueError("endorsement_epoch must be a positive strict integer.")
        if not _is_strict_int(tcb_svn) or not (1 <= tcb_svn <= MAX_TCB_SVN):
            raise ValueError(f"tcb_svn must be in 1..{MAX_TCB_SVN}.")
        if not _is_strict_int(expires_at_ms) or expires_at_ms <= 0:
            raise ValueError("expires_at_ms must be a positive strict integer.")
        if not isinstance(derived_subkey, (bytes, bytearray)) or len(derived_subkey) != 64:
            raise ValueError("derived_subkey must be 64 bytes.")

        self._tenant_id = tenant_id
        self._platform_id = platform_id
        self._vendor_family = vendor_family
        self._endorsement_epoch = endorsement_epoch
        self._tcb_svn = tcb_svn
        self._expires_at_ms = expires_at_ms
        self._subkey = bytes(derived_subkey)

    @property
    def platform_id(self) -> str:
        return self._platform_id

    @property
    def vendor_family(self) -> str:
        return self._vendor_family

    @property
    def tcb_svn(self) -> int:
        return self._tcb_svn

    @property
    def endorsement_epoch(self) -> int:
        return self._endorsement_epoch

    @property
    def expires_at_ms(self) -> int:
        return self._expires_at_ms

    def generate_hardware_quote(
        self,
        *,
        challenge_nonce: str,
        pcr0_sha256: str,
        pcr1_sha256: str,
        pcr2_sha256: str,
        mrsigner_sha256: str,
        ephemeral_channel_pubkey_sha256: str,
        workload_manifest_sha256: str,
        quote_timestamp_ms: int,
        debug_mode: bool = False,
    ) -> str:
        """Mint an HKDF-authenticated `eq1.<b64_header>.<b64_mac>` enclave quote bound to channel & nonce."""
        if not isinstance(challenge_nonce, str) or not _NONCE_RE.match(challenge_nonce):
            raise ValueError("challenge_nonce must match ^[A-Za-z0-9_-]{16,128}$.")
        _validate_hex64(pcr0_sha256, "pcr0_sha256")
        _validate_hex64(pcr1_sha256, "pcr1_sha256")
        _validate_hex64(pcr2_sha256, "pcr2_sha256")
        _validate_hex64(mrsigner_sha256, "mrsigner_sha256")
        _validate_hex64(ephemeral_channel_pubkey_sha256, "ephemeral_channel_pubkey_sha256")
        _validate_hex64(workload_manifest_sha256, "workload_manifest_sha256")
        if not isinstance(debug_mode, bool):
            raise TypeError("debug_mode must be a bool.")
        if not _is_strict_int(quote_timestamp_ms) or quote_timestamp_ms <= 0:
            raise ValueError("quote_timestamp_ms must be a positive strict integer.")

        header_doc: dict[str, object] = {
            "challenge_nonce": challenge_nonce,
            "debug_mode": debug_mode,
            "endorsement_epoch": self._endorsement_epoch,
            "ephemeral_channel_pubkey_sha256": ephemeral_channel_pubkey_sha256,
            "mrsigner_sha256": mrsigner_sha256,
            "pcr0_sha256": pcr0_sha256,
            "pcr1_sha256": pcr1_sha256,
            "pcr2_sha256": pcr2_sha256,
            "platform_id": self._platform_id,
            "quote_timestamp_ms": quote_timestamp_ms,
            "tcb_svn": self._tcb_svn,
            "tenant_id": self._tenant_id,
            "vendor_family": self._vendor_family,
            "workload_manifest_sha256": workload_manifest_sha256,
        }
        b64_header = (
            base64.urlsafe_b64encode(
                json.dumps(header_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
            )
            .rstrip(b"=")
            .decode("ascii")
        )
        sig_input = _canonical_quote_signing_input(b64_header=b64_header, header_doc=header_doc)
        mac = hmac.new(self._subkey, sig_input, hashlib.sha512).digest()
        b64_mac = base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")
        return f"eq1.{b64_header}.{b64_mac}"


@dataclass(frozen=True)
class EnclaveAttestationChallenge:
    """Single-use freshness & MITM channel-binding challenge for remote enclave attestation."""

    challenge_id: str
    challenge_nonce: str
    tenant_id: str
    policy_id: str
    expected_channel_pubkey_sha256: str
    expected_workload_manifest_sha256: str
    issued_at_ms: int
    expires_at_ms: int


@dataclass(frozen=True)
class VerifiedEnclaveAttestation:
    """Verified remote enclave quote decision and single-use `security:enclave-attestation-v1` proof."""

    tenant_id: str
    policy_id: str
    platform_id: str
    vendor_family: str
    tcb_svn: int
    min_tcb_svn_enforced: int
    debug_mode: bool
    pcr0_sha256: str
    pcr1_sha256: str
    pcr2_sha256: str
    mrsigner_sha256: str
    ephemeral_channel_pubkey_sha256: str
    workload_manifest_sha256: str
    audit_seq: int
    sealed_attestation_proof: str


class _MutablePolicyRecord:
    def __init__(self, policy: EnclaveMeasurementPolicy) -> None:
        self.policy = policy
        self.effective_min_tcb_svn: int = policy.min_tcb_svn


class _MutablePlatformRecord:
    def __init__(
        self,
        *,
        vendor_family: str,
        endorsement_epoch: int,
        max_expires_at_ms: int,
        latest_tcb_svn: int,
    ) -> None:
        self.vendor_family = vendor_family
        self.max_expires_at_ms = max_expires_at_ms
        self.latest_tcb_svn = latest_tcb_svn
        self.handle_expirations: dict[tuple[int, int], int] = {(endorsement_epoch, latest_tcb_svn): max_expires_at_ms}
        self.revoked: bool = False


class CryptographicEnclaveAttestationVerifier:
    """Verifies remote TEE hardware quotes, PCR allowlists, debug bans, TCB floors & channel bindings."""

    OP_COST_MICROS = 35

    def __init__(
        self,
        *,
        hardware_root_secret: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        clock: Callable[[], int | float] | None = None,
    ) -> None:
        if not isinstance(hardware_root_secret, (bytes, bytearray)) or len(hardware_root_secret) < 64:
            raise ValueError("hardware_root_secret must be at least 64 random bytes.")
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
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None.")

        self._hw_secret = bytes(hardware_root_secret)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold = threshold_custody
        self._clock = clock

        self._lock = threading.Lock()
        self._last_now_ms: int = 0
        self._endorsement_epoch: int = 1
        self._min_accepted_epoch: int = 1
        self._registered_secrets: list[str] = []
        self._policies: OrderedDict[str, OrderedDict[str, _MutablePolicyRecord]] = OrderedDict()
        self._platforms: OrderedDict[str, OrderedDict[str, _MutablePlatformRecord]] = OrderedDict()
        self._challenges: OrderedDict[str, OrderedDict[str, tuple[EnclaveAttestationChallenge, bool]]] = OrderedDict()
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
            raise KeyLifecycleError("CryptographicEnclaveAttestationVerifier requires an ACTIVE key in CryptoAgileKeyRing.")

    def rotate_endorsement_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        with self._lock:
            self._endorsement_epoch += 1
            if invalidate_previous_epochs:
                self._min_accepted_epoch = self._endorsement_epoch
            return self._endorsement_epoch

    def issue_platform_signing_handle(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        platform_id: str,
        vendor_family: str,
        tcb_svn: int,
        ttl_ms: int = 300_000,
    ) -> EnclavePlatformEndorsementHandle:
        """Issue an isolated HKDF-SHA512 hardware endorsement handle permanently bound to `vendor_family`."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(platform_id, "platform_id")
        if not isinstance(vendor_family, str) or vendor_family not in ALLOWED_VENDOR_FAMILIES:
            raise ValueError(f"vendor_family must be one of {sorted(ALLOWED_VENDOR_FAMILIES)}.")
        if not _is_strict_int(tcb_svn) or not (1 <= tcb_svn <= MAX_TCB_SVN):
            raise ValueError(f"tcb_svn must be a strict integer in 1..{MAX_TCB_SVN}.")
        if not _is_strict_int(ttl_ms) or not (1_000 <= ttl_ms <= 86_400_000):
            raise ValueError("ttl_ms must be a strict integer in 1_000..86_400_000.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="enclave:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_enclave_buckets(
                ([claims.subject, platform_id, vendor_family],),
                registered_secrets=secrets_snap,
                context_label="enclave platform endorsement",
            )

            canon_pid = platform_id.lower()
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                epoch = self._endorsement_epoch
                p_map = self._platforms.get(claims.tenant_id)
                if p_map is None:
                    if len(self._platforms) >= MAX_TRACKED_TENANTS:
                        raise RemoteEnclaveAttestationError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                    p_map = OrderedDict()
                    self._platforms[claims.tenant_id] = p_map

                existing = p_map.get(canon_pid)
                if existing is not None:
                    if existing.revoked:
                        raise RemoteEnclaveAttestationError(
                            f"Enclave platform '{platform_id}' is revoked in tenant '{claims.tenant_id}'."
                        )
                    if existing.vendor_family != vendor_family:
                        raise RemoteEnclaveAttestationError(
                            f"Enclave platform '{platform_id}' is permanently bound to '{existing.vendor_family}', "
                            f"cannot re-bind to '{vendor_family}'."
                        )
                    if tcb_svn < existing.latest_tcb_svn:
                        raise EnclaveTcbRollbackError(
                            f"Cannot downgrade endorsed TCB SVN on platform '{platform_id}' "
                            f"({tcb_svn} < {existing.latest_tcb_svn})!"
                        )
                    exp_ms = now_ms + ttl_ms
                    existing.max_expires_at_ms = max(existing.max_expires_at_ms, exp_ms)
                    existing.latest_tcb_svn = max(existing.latest_tcb_svn, tcb_svn)
                    prev_h_exp = existing.handle_expirations.get((epoch, tcb_svn), 0)
                    existing.handle_expirations[(epoch, tcb_svn)] = max(prev_h_exp, exp_ms)
                else:
                    if len(p_map) >= MAX_PLATFORMS_PER_TENANT:
                        for pid_k, p_rec in list(p_map.items()):
                            if not p_rec.revoked and now_ms >= p_rec.max_expires_at_ms:
                                p_map.pop(pid_k, None)
                    if len(p_map) >= MAX_PLATFORMS_PER_TENANT:
                        raise RemoteEnclaveAttestationError(
                            f"Per-tenant enclave platform limit ({MAX_PLATFORMS_PER_TENANT}) reached."
                        )
                    exp_ms = now_ms + ttl_ms
                    p_map[canon_pid] = _MutablePlatformRecord(
                        vendor_family=vendor_family,
                        endorsement_epoch=epoch,
                        max_expires_at_ms=exp_ms,
                        latest_tcb_svn=tcb_svn,
                    )

                derived = _derive_platform_endorsement_subkey(
                    hardware_root_secret=self._hw_secret,
                    tenant_id=claims.tenant_id,
                    canonical_platform_id=canon_pid,
                    vendor_family=vendor_family,
                    endorsement_epoch=epoch,
                    tcb_svn=tcb_svn,
                )
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="ENCLAVE_PLATFORM_ENDORSED",
                    details={
                        "endorsement_epoch": epoch,
                        "expires_at_ms": exp_ms,
                        "platform_id": platform_id,
                        "tcb_svn": tcb_svn,
                        "vendor_family": vendor_family,
                    },
                )
            settle(self.OP_COST_MICROS)
            return EnclavePlatformEndorsementHandle(
                tenant_id=claims.tenant_id,
                platform_id=platform_id,
                vendor_family=vendor_family,
                endorsement_epoch=epoch,
                tcb_svn=tcb_svn,
                expires_at_ms=exp_ms,
                derived_subkey=derived,
            )

    def revoke_platform_id(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        platform_id: str,
        reason: str = "Enclave hardware platform decommissioned or compromised",
    ) -> None:
        """Tenant-isolated revocation of a compromised or retired enclave platform ID."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(platform_id, "platform_id")
        clean_reason = _validate_clean_str(reason, "reason", max_len=256)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="enclave:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_enclave_buckets(
                ([claims.subject, platform_id, clean_reason],),
                registered_secrets=secrets_snap,
                context_label="enclave platform revocation",
            )
            canon_pid = platform_id.lower()
            with self._lock:
                p_map = self._platforms.get(claims.tenant_id)
                rec = None if p_map is None else p_map.get(canon_pid)
                if rec is None:
                    raise RemoteEnclaveAttestationError(
                        f"Unknown enclave platform '{platform_id}' in tenant '{claims.tenant_id}'."
                    )
                rec.revoked = True
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="ENCLAVE_PLATFORM_REVOKED",
                    details={
                        "platform_id": platform_id,
                        "reason": clean_reason,
                    },
                )
            settle(self.OP_COST_MICROS)

    def register_measurement_policy(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy: EnclaveMeasurementPolicy,
    ) -> EnclaveMeasurementPolicy:
        """Register or monotonically tighten an `EnclaveMeasurementPolicy` (cannot lower TCB floor or widen PCRs!)."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(policy, EnclaveMeasurementPolicy):
            raise TypeError("policy must be an EnclaveMeasurementPolicy.")
        if policy.tenant_id != expected_tenant_id:
            raise RemoteEnclaveAttestationError("policy.tenant_id must match expected_tenant_id.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="enclave:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_enclave_buckets(
                ([claims.subject, policy.policy_id, policy.vendor_family],),
                registered_secrets=secrets_snap,
                context_label="enclave measurement policy",
            )

            with self._lock:
                pol_map = self._policies.get(claims.tenant_id)
                if pol_map is None:
                    if len(self._policies) >= MAX_TRACKED_TENANTS:
                        raise RemoteEnclaveAttestationError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                    pol_map = OrderedDict()
                    self._policies[claims.tenant_id] = pol_map

                existing = pol_map.get(policy.policy_id)
                if existing is not None:
                    if existing.policy.vendor_family != policy.vendor_family:
                        raise RemoteEnclaveAttestationError(
                            f"Policy '{policy.policy_id}' cannot switch vendor_family from "
                            f"'{existing.policy.vendor_family}' to '{policy.vendor_family}'."
                        )
                    if policy.min_tcb_svn < existing.effective_min_tcb_svn:
                        raise EnclaveTcbRollbackError(
                            f"Cannot downgrade min_tcb_svn on '{policy.policy_id}' ({policy.min_tcb_svn} < "
                            f"{existing.effective_min_tcb_svn}) without Shamir break-glass quorum!"
                        )
                    if policy.allow_debug_mode and not existing.policy.allow_debug_mode:
                        raise EnclaveDebugModeForbiddenError(
                            f"Cannot relax allow_debug_mode=False -> True on existing policy '{policy.policy_id}'!"
                        )
                    if (
                        not (policy.allowed_pcr0_sha256 <= existing.policy.allowed_pcr0_sha256)
                        or not (policy.allowed_pcr1_sha256 <= existing.policy.allowed_pcr1_sha256)
                        or not (policy.allowed_pcr2_sha256 <= existing.policy.allowed_pcr2_sha256)
                        or not (policy.allowed_mrsigner_sha256 <= existing.policy.allowed_mrsigner_sha256)
                    ):
                        raise EnclaveMeasurementMismatchError(
                            f"Cannot widen PCR0/PCR1/PCR2/MRSIGNER allowlists on existing policy '{policy.policy_id}'!"
                        )
                    if policy.max_quote_age_ms > existing.policy.max_quote_age_ms:
                        raise RemoteEnclaveAttestationError(
                            f"Cannot relax max_quote_age_ms ({policy.max_quote_age_ms} > "
                            f"{existing.policy.max_quote_age_ms}) on existing policy '{policy.policy_id}'!"
                        )
                    existing.policy = policy
                    existing.effective_min_tcb_svn = max(existing.effective_min_tcb_svn, policy.min_tcb_svn)
                else:
                    if len(pol_map) >= MAX_POLICIES_PER_TENANT:
                        raise RemoteEnclaveAttestationError(
                            f"Per-tenant enclave policy limit ({MAX_POLICIES_PER_TENANT}) reached."
                        )
                    pol_map[policy.policy_id] = _MutablePolicyRecord(policy)

                eff_svn = pol_map[policy.policy_id].effective_min_tcb_svn
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="ENCLAVE_MEASUREMENT_POLICY_REGISTERED",
                    details={
                        "allow_debug_mode": policy.allow_debug_mode,
                        "effective_min_tcb_svn": eff_svn,
                        "max_quote_age_ms": policy.max_quote_age_ms,
                        "policy_id": policy.policy_id,
                        "vendor_family": policy.vendor_family,
                    },
                )
            settle(self.OP_COST_MICROS)
            return policy

    def advance_min_tcb_svn_floor(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy_id: str,
        new_min_tcb_svn: int,
    ) -> int:
        """Monotonically ratchet `effective_min_tcb_svn` upward in response to TCB/microcode CVEs."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(policy_id, "policy_id")
        if not _is_strict_int(new_min_tcb_svn) or not (1 <= new_min_tcb_svn <= MAX_TCB_SVN):
            raise ValueError(f"new_min_tcb_svn must be a strict integer in 1..{MAX_TCB_SVN}.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="enclave:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_enclave_buckets(
                ([claims.subject, policy_id],),
                registered_secrets=secrets_snap,
                context_label="enclave TCB floor ratchet",
            )
            with self._lock:
                pol_map = self._policies.get(claims.tenant_id)
                rec = None if pol_map is None else pol_map.get(policy_id)
                if rec is None:
                    raise RemoteEnclaveAttestationError(
                        f"Measurement policy '{policy_id}' not found in tenant '{claims.tenant_id}'."
                    )
                if new_min_tcb_svn < rec.effective_min_tcb_svn:
                    raise EnclaveTcbRollbackError(
                        f"TCB SVN floor is strictly monotonic ({new_min_tcb_svn} < {rec.effective_min_tcb_svn}); "
                        f"use Shamir break-glass quorum for emergency floor override."
                    )
                prev_svn = rec.effective_min_tcb_svn
                rec.effective_min_tcb_svn = new_min_tcb_svn
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="ENCLAVE_TCB_SVN_FLOOR_RATCHETED",
                    details={
                        "new_min_tcb_svn": new_min_tcb_svn,
                        "policy_id": policy_id,
                        "previous_min_tcb_svn": prev_svn,
                    },
                )
            settle(self.OP_COST_MICROS)
            return new_min_tcb_svn

    def override_tcb_floor_with_break_glass(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy_id: str,
        override_min_tcb_svn: int,
        sealed_break_glass_receipt: str,
        min_threshold_k: int = 2,
    ) -> int:
        """Emergency `(k, n)` Shamir break-glass override of `effective_min_tcb_svn` (two-phase non-burn!)."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(policy_id, "policy_id")
        if not _is_strict_int(override_min_tcb_svn) or not (1 <= override_min_tcb_svn <= MAX_TCB_SVN):
            raise ValueError(f"override_min_tcb_svn must be a strict integer in 1..{MAX_TCB_SVN}.")
        if not _is_strict_int(min_threshold_k) or min_threshold_k < 2:
            raise ValueError("min_threshold_k must be a strict integer >= 2.")
        if not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
            raise RemoteEnclaveAttestationError("sealed_break_glass_receipt is required for TCB floor override.")
        if self._threshold is None:
            raise RemoteEnclaveAttestationError("No ThresholdCustodyCeremonyBroker configured for break-glass override.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="enclave:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_enclave_buckets(
                ([claims.subject, policy_id],),
                registered_secrets=secrets_snap,
                context_label="enclave TCB break-glass override",
            )
            with self._lock:
                pol_map = self._policies.get(claims.tenant_id)
                rec = None if pol_map is None else pol_map.get(policy_id)
                if rec is None:
                    raise RemoteEnclaveAttestationError(
                        f"Measurement policy '{policy_id}' not found in tenant '{claims.tenant_id}'."
                    )
                snap_svn = rec.effective_min_tcb_svn

            expected_payload: dict[str, object] = {
                "override_min_tcb_svn": override_min_tcb_svn,
                "policy_id": policy_id,
                "previous_min_tcb_svn": snap_svn,
                "tenant_id": claims.tenant_id,
            }
            try:
                self._threshold.verify_break_glass_receipt(
                    sealed_break_glass_receipt=sealed_break_glass_receipt,
                    expected_tenant_id=claims.tenant_id,
                    expected_action_name=ENCLAVE_TCB_FLOOR_OVERRIDE_ACTION,
                    expected_action_payload=expected_payload,
                    min_threshold_k=min_threshold_k,
                    consume_once=False,
                )
            except BreakGlassReceiptError as exc:
                raise RemoteEnclaveAttestationError(f"Invalid Shamir break-glass TCB override receipt: {exc}") from exc

            with self._lock:
                pol_map2 = self._policies.get(claims.tenant_id)
                rec2 = None if pol_map2 is None else pol_map2.get(policy_id)
                if rec2 is None or rec2.effective_min_tcb_svn != snap_svn:
                    raise RemoteEnclaveAttestationError("Concurrent TCB SVN floor mutation conflict; retry sequentially.")
                try:
                    self._threshold.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=claims.tenant_id,
                        expected_action_name=ENCLAVE_TCB_FLOOR_OVERRIDE_ACTION,
                        expected_action_payload=expected_payload,
                        min_threshold_k=min_threshold_k,
                        consume_once=True,
                    )
                except BreakGlassReceiptError as exc:
                    raise RemoteEnclaveAttestationError(f"Shamir break-glass TCB override receipt replay: {exc}") from exc

                rec2.effective_min_tcb_svn = override_min_tcb_svn
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="ENCLAVE_TCB_FLOOR_OVERRIDDEN_BREAK_GLASS",
                    details={
                        "override_min_tcb_svn": override_min_tcb_svn,
                        "policy_id": policy_id,
                        "previous_min_tcb_svn": snap_svn,
                    },
                )
            settle(self.OP_COST_MICROS)
            return override_min_tcb_svn

    def issue_attestation_challenge(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy_id: str,
        expected_channel_pubkey_sha256: str,
        expected_workload_manifest_sha256: str,
        ttl_ms: int = 30_000,
    ) -> EnclaveAttestationChallenge:
        """Issue a single-use challenge binding fresh nonce + ephemeral channel pubkey + workload digest."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(policy_id, "policy_id")
        _validate_hex64(expected_channel_pubkey_sha256, "expected_channel_pubkey_sha256")
        _validate_hex64(expected_workload_manifest_sha256, "expected_workload_manifest_sha256")
        if not _is_strict_int(ttl_ms) or not (1_000 <= ttl_ms <= 300_000):
            raise ValueError("ttl_ms must be a strict integer in 1_000..300_000.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="enclave:attest",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_enclave_buckets(
                ([claims.subject, policy_id],),
                registered_secrets=secrets_snap,
                context_label="enclave attestation challenge",
            )

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                pol_map = self._policies.get(claims.tenant_id)
                if pol_map is None or policy_id not in pol_map:
                    raise RemoteEnclaveAttestationError(
                        f"Measurement policy '{policy_id}' is not registered in tenant '{claims.tenant_id}'."
                    )
                c_map = self._challenges.get(claims.tenant_id)
                if c_map is None:
                    if len(self._challenges) >= MAX_TRACKED_TENANTS:
                        raise RemoteEnclaveAttestationError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                    c_map = OrderedDict()
                    self._challenges[claims.tenant_id] = c_map

                # Reclaim expired or already-consumed challenges before checking active cap!
                for cid, (ch_obj, used) in list(c_map.items()):
                    if used or now_ms >= ch_obj.expires_at_ms:
                        c_map.pop(cid, None)
                if len(c_map) >= MAX_ACTIVE_CHALLENGES_PER_TENANT:
                    raise RemoteEnclaveAttestationError(
                        f"Maximum active enclave attestation challenges ({MAX_ACTIVE_CHALLENGES_PER_TENANT}) reached."
                    )

                challenge_id = f"echal-{secrets.token_hex(12)}"
                challenge_nonce = secrets.token_urlsafe(24)
                chall = EnclaveAttestationChallenge(
                    challenge_id=challenge_id,
                    challenge_nonce=challenge_nonce,
                    tenant_id=claims.tenant_id,
                    policy_id=policy_id,
                    expected_channel_pubkey_sha256=expected_channel_pubkey_sha256,
                    expected_workload_manifest_sha256=expected_workload_manifest_sha256,
                    issued_at_ms=now_ms,
                    expires_at_ms=now_ms + ttl_ms,
                )
                c_map[challenge_id] = (chall, False)
            settle(self.OP_COST_MICROS)
            return chall

    def verify_remote_enclave_quote(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        challenge_id: str,
        raw_quote: str,
    ) -> VerifiedEnclaveAttestation:
        """Verify hardware quote MAC, PCR0/1/2/MRSIGNER, debug ban, TCB SVN floor, and channel binding."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(challenge_id, "challenge_id")
        if not isinstance(raw_quote, str) or not raw_quote or len(raw_quote) > 16_384 or not raw_quote.isascii():
            raise RemoteEnclaveAttestationError("raw_quote must be a non-empty bounded ASCII string.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="enclave:attest",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)

            parts = raw_quote.split(".")
            if len(parts) != 3 or parts[0] != "eq1":
                raise RemoteEnclaveAttestationError("Enclave quote must have canonical 'eq1.<header>.<mac>' format.")
            _, b64_header, b64_mac = parts
            header_bytes = _urlsafe_b64_decode_canonical(b64_header, label="quote header")
            provided_mac = _urlsafe_b64_decode_canonical(b64_mac, label="quote mac")
            if len(provided_mac) != 64:
                raise RemoteEnclaveAttestationError("Enclave quote HMAC-SHA512 must be 64 bytes.")

            try:
                raw_header_str = header_bytes.decode("utf-8")
                _precheck_json_nesting_depth(raw_header_str, 16)
                header_doc = json.loads(raw_header_str, object_pairs_hook=_reject_duplicate_json_keys)
            except (FirewallBlockedError, ValueError, UnicodeDecodeError) as exc:
                raise RemoteEnclaveAttestationError(f"Malformed enclave quote JSON header: {exc}") from exc

            if not isinstance(header_doc, dict) or frozenset(header_doc.keys()) != _QUOTE_HEADER_KEYS:
                raise RemoteEnclaveAttestationError("Enclave quote header keys do not match canonical schema.")

            q_tenant = header_doc["tenant_id"]
            q_platform = header_doc["platform_id"]
            q_vendor = header_doc["vendor_family"]
            q_epoch = header_doc["endorsement_epoch"]
            q_svn = header_doc["tcb_svn"]
            q_debug = header_doc["debug_mode"]
            q_pcr0 = header_doc["pcr0_sha256"]
            q_pcr1 = header_doc["pcr1_sha256"]
            q_pcr2 = header_doc["pcr2_sha256"]
            q_mrsigner = header_doc["mrsigner_sha256"]
            q_nonce = header_doc["challenge_nonce"]
            q_chan = header_doc["ephemeral_channel_pubkey_sha256"]
            q_work = header_doc["workload_manifest_sha256"]
            q_ts = header_doc["quote_timestamp_ms"]

            if (
                q_tenant != claims.tenant_id
                or not isinstance(q_platform, str)
                or not _ID_RE.match(q_platform)
                or not isinstance(q_vendor, str)
                or q_vendor not in ALLOWED_VENDOR_FAMILIES
                or not _is_strict_int(q_epoch)
                or int(q_epoch) <= 0
                or not _is_strict_int(q_svn)
                or not (1 <= int(q_svn) <= MAX_TCB_SVN)
                or not isinstance(q_debug, bool)
                or not _is_hex64(q_pcr0)
                or not _is_hex64(q_pcr1)
                or not _is_hex64(q_pcr2)
                or not _is_hex64(q_mrsigner)
                or not isinstance(q_nonce, str)
                or not _NONCE_RE.match(q_nonce)
                or not _is_hex64(q_chan)
                or not _is_hex64(q_work)
                or not _is_strict_int(q_ts)
                or int(q_ts) <= 0
            ):
                raise RemoteEnclaveAttestationError("Enclave quote header field type/format validation failed.")

            _scan_enclave_buckets(
                ([claims.subject, challenge_id, q_platform, q_vendor],),
                registered_secrets=secrets_snap,
                context_label="enclave quote verification",
            )

            # Re-derive isolated HKDF subkey for exact (tenant, platform_id.lower(), vendor, epoch, tcb_svn)
            # and verify MAC BEFORE touching challenge consumption!
            canon_pid = q_platform.lower()
            expected_subkey = _derive_platform_endorsement_subkey(
                hardware_root_secret=self._hw_secret,
                tenant_id=claims.tenant_id,
                canonical_platform_id=canon_pid,
                vendor_family=q_vendor,
                endorsement_epoch=int(q_epoch),
                tcb_svn=int(q_svn),
            )
            sig_input = _canonical_quote_signing_input(b64_header=b64_header, header_doc=header_doc)
            expected_mac = hmac.new(expected_subkey, sig_input, hashlib.sha512).digest()
            if not hmac.compare_digest(provided_mac, expected_mac):
                self._containment.record_tenant_anomaly(claims.tenant_id, f"ForgedEnclaveQuoteMac:{q_platform}")
                raise RemoteEnclaveAttestationError("Enclave quote hardware HMAC-SHA512 authentication failed.")

            anomaly_reason: str | None = None
            anomaly_exc: RemoteEnclaveAttestationError | None = None

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                c_map = self._challenges.get(claims.tenant_id)
                c_entry = None if c_map is None else c_map.get(challenge_id)
                if c_entry is None:
                    raise RemoteEnclaveAttestationError(f"Unknown or expired attestation challenge '{challenge_id}'.")
                chall, already_used = c_entry
                if already_used:
                    raise RemoteEnclaveAttestationError(f"Attestation challenge '{challenge_id}' was already consumed.")
                if now_ms >= chall.expires_at_ms:
                    c_map.pop(challenge_id, None)
                    raise RemoteEnclaveAttestationError(f"Attestation challenge '{challenge_id}' has expired.")
                if not hmac.compare_digest(q_nonce, chall.challenge_nonce):
                    # Do NOT burn challenge on mismatched nonce so a network MITM cannot DoS an in-flight challenge!
                    raise RemoteEnclaveAttestationError("Enclave quote challenge_nonce mismatch.")

                p_map = self._platforms.get(claims.tenant_id)
                plat_rec = None if p_map is None else p_map.get(canon_pid)
                if plat_rec is None or plat_rec.vendor_family != q_vendor:
                    raise RemoteEnclaveAttestationError(
                        f"Enclave platform '{q_platform}' is not endorsed for vendor '{q_vendor}'."
                    )
                handle_exp_ms = plat_rec.handle_expirations.get((int(q_epoch), int(q_svn)))
                if plat_rec.revoked:
                    anomaly_reason = f"RevokedEnclavePlatform:{q_platform}"
                    anomaly_exc = RemoteEnclaveAttestationError(f"Enclave platform '{q_platform}' is revoked.")
                elif (
                    int(q_epoch) < self._min_accepted_epoch
                    or handle_exp_ms is None
                    or now_ms >= handle_exp_ms
                    or now_ms >= plat_rec.max_expires_at_ms
                ):
                    raise RemoteEnclaveAttestationError(
                        f"Enclave platform '{q_platform}' endorsement epoch or TTL has expired."
                    )
                elif int(q_svn) < plat_rec.latest_tcb_svn:
                    anomaly_reason = f"EnclavePlatformTcbDowngrade:{q_platform}:{q_svn}<{plat_rec.latest_tcb_svn}"
                    anomaly_exc = EnclaveTcbRollbackError(
                        f"Enclave quote TCB SVN ({q_svn}) is older than platform's latest endorsed SVN ({plat_rec.latest_tcb_svn})!"
                    )
                else:
                    pol_map = self._policies.get(claims.tenant_id)
                    pol_rec = None if pol_map is None else pol_map.get(chall.policy_id)
                    if pol_rec is None:
                        raise RemoteEnclaveAttestationError(f"Measurement policy '{chall.policy_id}' not found.")
                    pol = pol_rec.policy
                    eff_min_svn = pol_rec.effective_min_tcb_svn

                    if q_vendor != pol.vendor_family:
                        anomaly_reason = f"EnclaveVendorMismatch:{q_vendor}!={pol.vendor_family}"
                        anomaly_exc = EnclaveMeasurementMismatchError("Quote vendor_family does not match policy.")
                    elif (
                        int(q_ts) < (chall.issued_at_ms - CLOCK_SKEW_TOLERANCE_MS)
                        or int(q_ts) > (now_ms + CLOCK_SKEW_TOLERANCE_MS)
                        or (now_ms - int(q_ts)) > pol.max_quote_age_ms
                    ):
                        raise RemoteEnclaveAttestationError("Enclave quote timestamp outside allowed freshness window.")
                    elif q_debug and not pol.allow_debug_mode:
                        anomaly_reason = f"EnclaveDebugModeBlocked:{q_platform}"
                        anomaly_exc = EnclaveDebugModeForbiddenError(
                            f"Production policy '{pol.policy_id}' forbids debug_mode=True enclave quotes!"
                        )
                    elif int(q_svn) < eff_min_svn:
                        anomaly_reason = f"EnclaveTcbRollback:{q_platform}:svn={q_svn}<{eff_min_svn}"
                        anomaly_exc = EnclaveTcbRollbackError(
                            f"Enclave TCB SVN ({q_svn}) is below monotonic floor ({eff_min_svn}) on '{pol.policy_id}'!"
                        )
                    elif (
                        not _constant_time_hash_in_set(str(q_pcr0), pol.allowed_pcr0_sha256)
                        or not _constant_time_hash_in_set(str(q_pcr1), pol.allowed_pcr1_sha256)
                        or not _constant_time_hash_in_set(str(q_pcr2), pol.allowed_pcr2_sha256)
                        or not _constant_time_hash_in_set(str(q_mrsigner), pol.allowed_mrsigner_sha256)
                    ):
                        anomaly_reason = f"EnclavePcrMeasurementMismatch:{q_platform}"
                        anomaly_exc = EnclaveMeasurementMismatchError(
                            f"Enclave quote PCR0/PCR1/PCR2/MRSIGNER digest rejected by policy '{pol.policy_id}'!"
                        )
                    elif not hmac.compare_digest(
                        str(q_chan), chall.expected_channel_pubkey_sha256
                    ) or not hmac.compare_digest(str(q_work), chall.expected_workload_manifest_sha256):
                        anomaly_reason = f"EnclaveChannelSpliceBlocked:{q_platform}"
                        anomaly_exc = EnclaveChannelBindingError(
                            "Enclave quote ephemeral_channel_pubkey_sha256 or workload_manifest_sha256 mismatch!"
                        )

                if anomaly_exc is None:
                    assert c_map is not None
                    c_map[challenge_id] = (chall, True)
                    proof_nonce = secrets.token_hex(16)
                    entry = self._audit.append(
                        tenant_id=claims.tenant_id,
                        actor=claims.subject,
                        action="REMOTE_ENCLAVE_QUOTE_ATTESTED",
                        details={
                            "challenge_id": challenge_id,
                            "debug_mode": q_debug,
                            "endorsement_epoch": int(q_epoch),
                            "ephemeral_channel_pubkey_sha256": q_chan,
                            "min_tcb_svn_enforced": eff_min_svn,
                            "mrsigner_sha256": q_mrsigner,
                            "pcr0_sha256": q_pcr0,
                            "pcr1_sha256": q_pcr1,
                            "pcr2_sha256": q_pcr2,
                            "platform_id": q_platform,
                            "policy_id": pol.policy_id,
                            "proof_nonce": proof_nonce,
                            "tcb_svn": int(q_svn),
                            "vendor_family": q_vendor,
                            "workload_manifest_sha256": q_work,
                        },
                    )
                    proof_doc = {
                        "actor_subject": claims.subject,
                        "audit_entry_hash": entry.entry_hash,
                        "audit_seq": entry.seq,
                        "challenge_id": challenge_id,
                        "debug_mode": q_debug,
                        "endorsement_epoch": int(q_epoch),
                        "ephemeral_channel_pubkey_sha256": q_chan,
                        "issued_at_ms": now_ms,
                        "min_tcb_svn_enforced": eff_min_svn,
                        "mrsigner_sha256": q_mrsigner,
                        "pcr0_sha256": q_pcr0,
                        "pcr1_sha256": q_pcr1,
                        "pcr2_sha256": q_pcr2,
                        "platform_id": q_platform,
                        "policy_id": pol.policy_id,
                        "proof_nonce": proof_nonce,
                        "tcb_svn": int(q_svn),
                        "tenant_id": claims.tenant_id,
                        "vendor_family": q_vendor,
                        "workload_manifest_sha256": q_work,
                    }
                    sealed_proof = self._keyring.seal(
                        purpose=ENCLAVE_ATTESTATION_PROOF_PURPOSE,
                        payload=json.dumps(
                            proof_doc,
                            separators=(",", ":"),
                            sort_keys=True,
                            allow_nan=False,
                        ).encode("utf-8"),
                    )
                    settle(self.OP_COST_MICROS)
                    return VerifiedEnclaveAttestation(
                        tenant_id=claims.tenant_id,
                        policy_id=pol.policy_id,
                        platform_id=q_platform,
                        vendor_family=q_vendor,
                        tcb_svn=int(q_svn),
                        min_tcb_svn_enforced=eff_min_svn,
                        debug_mode=q_debug,
                        pcr0_sha256=str(q_pcr0),
                        pcr1_sha256=str(q_pcr1),
                        pcr2_sha256=str(q_pcr2),
                        mrsigner_sha256=str(q_mrsigner),
                        ephemeral_channel_pubkey_sha256=str(q_chan),
                        workload_manifest_sha256=str(q_work),
                        audit_seq=entry.seq,
                        sealed_attestation_proof=sealed_proof,
                    )

            assert anomaly_reason is not None and anomaly_exc is not None
            self._containment.record_tenant_anomaly(claims.tenant_id, anomaly_reason)
            raise anomaly_exc

    def verify_enclave_attestation_proof(
        self,
        *,
        sealed_attestation_proof: str,
        expected_tenant_id: str,
        expected_policy_id: str | None = None,
        expected_channel_pubkey_sha256: str | None = None,
        expected_workload_manifest_sha256: str | None = None,
        expected_actor_subject: str | None = None,
        forbid_debug_mode: bool = False,
        enforce_live_tcb_and_revocation: bool = True,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `security:enclave-attestation-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        if expected_policy_id is not None:
            _validate_id(expected_policy_id, "expected_policy_id")
        if expected_channel_pubkey_sha256 is not None:
            _validate_hex64(expected_channel_pubkey_sha256, "expected_channel_pubkey_sha256")
        if expected_workload_manifest_sha256 is not None:
            _validate_hex64(expected_workload_manifest_sha256, "expected_workload_manifest_sha256")
        if expected_actor_subject is not None:
            _validate_clean_str(expected_actor_subject, "expected_actor_subject", max_len=128)
        if (
            not isinstance(forbid_debug_mode, bool)
            or not isinstance(enforce_live_tcb_and_revocation, bool)
            or not isinstance(consume_once, bool)
        ):
            raise TypeError("forbid_debug_mode, enforce_live_tcb_and_revocation, and consume_once must be bools.")
        if (
            not isinstance(sealed_attestation_proof, str)
            or not sealed_attestation_proof
            or len(sealed_attestation_proof) > 16_384
        ):
            raise EnclaveAttestationProofError("sealed_attestation_proof must be a non-empty bounded string.")

        self._ensure_active_key()
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_attestation_proof,
                expected_purpose=ENCLAVE_ATTESTATION_PROOF_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 32)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, ValueError, UnicodeDecodeError) as exc:
            raise EnclaveAttestationProofError(f"Invalid or forged enclave attestation proof: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("tenant_id") != expected_tenant_id:
            raise EnclaveAttestationProofError("Enclave attestation proof tenant_id mismatch.")
        if expected_policy_id is not None and doc.get("policy_id") != expected_policy_id:
            raise EnclaveAttestationProofError("Enclave attestation proof policy_id mismatch.")
        if expected_actor_subject is not None and doc.get("actor_subject") != expected_actor_subject:
            raise EnclaveAttestationProofError("Enclave attestation proof actor_subject mismatch.")
        if forbid_debug_mode and bool(doc.get("debug_mode")):
            raise EnclaveDebugModeForbiddenError(
                "Debug-mode enclave attestation proof rejected for production governed tool execution!"
            )
        if expected_channel_pubkey_sha256 is not None and not hmac.compare_digest(
            str(doc.get("ephemeral_channel_pubkey_sha256", "")), expected_channel_pubkey_sha256
        ):
            raise EnclaveAttestationProofError("Enclave attestation proof ephemeral_channel_pubkey_sha256 mismatch.")
        if expected_workload_manifest_sha256 is not None and not hmac.compare_digest(
            str(doc.get("workload_manifest_sha256", "")), expected_workload_manifest_sha256
        ):
            raise EnclaveAttestationProofError("Enclave attestation proof workload_manifest_sha256 mismatch.")

        audit_seq = doc.get("audit_seq")
        audit_hash = doc.get("audit_entry_hash")
        proof_nonce = doc.get("proof_nonce")
        platform_id = doc.get("platform_id")
        policy_id = doc.get("policy_id")
        tcb_svn = doc.get("tcb_svn")
        endorsement_epoch = doc.get("endorsement_epoch")
        issued_at_ms = doc.get("issued_at_ms")
        if (
            not _is_strict_int(audit_seq)
            or int(audit_seq) <= 0
            or not _is_hex64(audit_hash)
            or not isinstance(proof_nonce, str)
            or len(proof_nonce) < 16
            or not isinstance(platform_id, str)
            or not isinstance(policy_id, str)
            or not _is_strict_int(tcb_svn)
            or not _is_strict_int(endorsement_epoch)
            or int(endorsement_epoch) <= 0
            or not _is_strict_int(issued_at_ms)
            or int(issued_at_ms) <= 0
        ):
            raise EnclaveAttestationProofError("Enclave attestation proof missing required anchor fields.")

        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise EnclaveAttestationProofError(f"Audit ledger tamper detected during enclave proof check: {exc}") from exc
        idx = int(audit_seq) - 1
        if idx < 0 or idx >= len(entries):
            raise EnclaveAttestationProofError("Enclave attestation proof audit_seq not present in ledger.")
        ledger_entry = entries[idx]
        if (
            ledger_entry.seq != int(audit_seq)
            or not hmac.compare_digest(ledger_entry.entry_hash, str(audit_hash))
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.actor != doc.get("actor_subject")
            or ledger_entry.action != "REMOTE_ENCLAVE_QUOTE_ATTESTED"
        ):
            raise EnclaveAttestationProofError("Enclave attestation proof does not match ledger entry header.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 32)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ValueError) as exc:
            raise EnclaveAttestationProofError(f"Invalid anchored ledger details on enclave proof: {exc}") from exc

        if (
            ledger_details.get("proof_nonce") != proof_nonce
            or ledger_details.get("challenge_id") != doc.get("challenge_id")
            or ledger_details.get("policy_id") != policy_id
            or ledger_details.get("platform_id") != platform_id
            or ledger_details.get("vendor_family") != doc.get("vendor_family")
            or ledger_details.get("endorsement_epoch") != endorsement_epoch
            or ledger_details.get("tcb_svn") != tcb_svn
            or ledger_details.get("min_tcb_svn_enforced") != doc.get("min_tcb_svn_enforced")
            or ledger_details.get("debug_mode") is not doc.get("debug_mode")
            or ledger_details.get("pcr0_sha256") != doc.get("pcr0_sha256")
            or ledger_details.get("pcr1_sha256") != doc.get("pcr1_sha256")
            or ledger_details.get("pcr2_sha256") != doc.get("pcr2_sha256")
            or ledger_details.get("mrsigner_sha256") != doc.get("mrsigner_sha256")
            or ledger_details.get("ephemeral_channel_pubkey_sha256") != doc.get("ephemeral_channel_pubkey_sha256")
            or ledger_details.get("workload_manifest_sha256") != doc.get("workload_manifest_sha256")
        ):
            raise EnclaveAttestationProofError("Enclave attestation proof details do not match anchored ledger payload.")

        seq_int = int(audit_seq)
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if enforce_live_tcb_and_revocation:
                if int(endorsement_epoch) < self._min_accepted_epoch:
                    raise EnclaveAttestationProofError(
                        "Enclave attestation proof invalidated by hardware endorsement epoch rotation."
                    )
                p_map = self._platforms.get(expected_tenant_id)
                plat_rec = None if p_map is None else p_map.get(platform_id.lower())
                if plat_rec is None or plat_rec.revoked:
                    raise EnclaveAttestationProofError(
                        f"Enclave platform '{platform_id}' was revoked after attestation proof issuance."
                    )
                h_exp = plat_rec.handle_expirations.get((int(endorsement_epoch), int(tcb_svn)))
                if h_exp is None or now_ms >= h_exp or now_ms >= plat_rec.max_expires_at_ms:
                    raise EnclaveAttestationProofError(
                        f"Enclave platform '{platform_id}' endorsement TTL expired after proof issuance."
                    )
                if int(tcb_svn) < plat_rec.latest_tcb_svn:
                    raise EnclaveTcbRollbackError(
                        f"Enclave attestation proof TCB SVN ({tcb_svn}) superseded by platform SVN ({plat_rec.latest_tcb_svn})!"
                    )
                pol_map = self._policies.get(expected_tenant_id)
                pol_rec = None if pol_map is None else pol_map.get(policy_id)
                if pol_rec is None or int(tcb_svn) < pol_rec.effective_min_tcb_svn:
                    raise EnclaveTcbRollbackError(
                        f"Enclave attestation proof TCB SVN ({tcb_svn}) is invalidated by ratcheted policy floor!"
                    )
                live_pol = pol_rec.policy
                if (now_ms - int(issued_at_ms)) > live_pol.max_quote_age_ms:
                    raise EnclaveAttestationProofError(
                        "Enclave attestation proof exceeded live policy max_quote_age_ms freshness window."
                    )
                if bool(doc.get("debug_mode")) and not live_pol.allow_debug_mode:
                    raise EnclaveDebugModeForbiddenError(
                        f"Enclave attestation proof debug_mode=True invalidated by live policy '{policy_id}'!"
                    )
                if (
                    not _constant_time_hash_in_set(str(doc.get("pcr0_sha256", "")), live_pol.allowed_pcr0_sha256)
                    or not _constant_time_hash_in_set(str(doc.get("pcr1_sha256", "")), live_pol.allowed_pcr1_sha256)
                    or not _constant_time_hash_in_set(str(doc.get("pcr2_sha256", "")), live_pol.allowed_pcr2_sha256)
                    or not _constant_time_hash_in_set(
                        str(doc.get("mrsigner_sha256", "")), live_pol.allowed_mrsigner_sha256
                    )
                ):
                    raise EnclaveMeasurementMismatchError(
                        f"Enclave attestation proof PCR/MRSIGNER measurements invalidated by narrowed policy '{policy_id}'!"
                    )

            if seq_int <= self._evicted_proof_seq_watermark or seq_int in self._consumed_proof_seqs:
                raise EnclaveAttestationProofError("Replay blocked: enclave attestation proof already consumed.")
            if consume_once:
                if len(self._consumed_proof_seqs) >= 8_192:
                    evicted_seq = min(self._consumed_proof_seqs)
                    del self._consumed_proof_seqs[evicted_seq]
                    if evicted_seq > self._evicted_proof_seq_watermark:
                        self._evicted_proof_seq_watermark = evicted_seq
                self._consumed_proof_seqs[seq_int] = now_ms

        return MappingProxyType(dict(doc))
